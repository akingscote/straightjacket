"""Identity-checked protocol-1 control adapter; never falls back to legacy resume."""

import logging
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
from psycopg.types.json import Jsonb

from .auth import Kubernetes
from .kafka import stop_event
from .store import Conflict, Store

GROUP = "/apis/sandbox.straightjacket.dev/v1alpha1"
ANNOTATION = "sandbox.straightjacket.dev/coordination-protocol"
LOG = logging.getLogger(__name__)


def fresh(runtime: dict[str, Any], pod_uid: str, node: str, sandbox: str) -> bool:
    try:
        observed = datetime.fromisoformat(runtime["observedAt"].replace("Z", "+00:00"))
        age = (datetime.now(UTC) - observed).total_seconds()
    except (KeyError, ValueError, TypeError):
        return False
    return (
        0 <= age <= 30
        and runtime.get("podUID") == pod_uid
        and runtime.get("nodeName") == node
        and runtime.get("sandboxID") == sandbox
        and runtime.get("state") in ("running", "paused")
    )


class ControlClient:
    def __init__(self, kube: Kubernetes, cluster_uid: str, actor: str) -> None:
        self.kube, self.cluster_uid, self.actor = kube, cluster_uid, actor

    def items(self, path: str) -> list[dict[str, Any]]:
        result = []
        continuation = ""
        for _ in range(5):
            page = self.kube.request(
                "GET",
                path
                + "?"
                + urlencode(
                    {
                        "limit": 200,
                        "continue": continuation,
                    }
                ),
            )
            result.extend(page["items"])
            continuation = page.get("metadata", {}).get("continue", "")
            if not continuation:
                return result
        raise Conflict("Controller discovery exceeds its bounded inventory.")

    def capability(self) -> None:
        cluster = self.kube.request("GET", "/api/v1/namespaces/kube-system")
        if cluster["metadata"]["uid"] != self.cluster_uid:
            raise Conflict("Cluster identity changed; refusing lifecycle action.")
        for name in ("sandboxcontrols", "sandboxoperations"):
            crd = self.kube.request(
                "GET",
                "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/"
                + name
                + ".sandbox.straightjacket.dev",
            )
            if crd["metadata"].get("annotations", {}).get(ANNOTATION) != "1":
                raise Conflict("Controller ownership protocol is unavailable.")
        daemon = self.kube.request(
            "GET", "/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/sandbox-controller"
        )
        status = daemon.get("status", {})
        desired = status.get("desiredNumberScheduled", 0)
        if (
            desired < 1
            or status.get("observedGeneration", 0) < daemon["metadata"]["generation"]
            or status.get("updatedNumberScheduled") != desired
            or status.get("numberReady") != desired
            or daemon["spec"]["template"]["metadata"].get("annotations", {}).get(ANNOTATION) != "1"
        ):
            raise Conflict("Controller rollout is incomplete; no coordinated actions.")
        owned = [
            pod
            for pod in self.items("/api/v1/namespaces/straightjacket-runtime/pods")
            if any(
                owner.get("uid") == daemon["metadata"]["uid"]
                for owner in pod["metadata"].get("ownerReferences", [])
            )
        ]
        if len(owned) != desired or any(
            pod["metadata"].get("deletionTimestamp")
            or pod["metadata"].get("annotations", {}).get(ANNOTATION) != "1"
            for pod in owned
        ):
            raise Conflict("Mixed/terminating controller versions prevent coordinated actions.")

    def control(self, target: dict[str, Any], *, actionable: bool = True) -> dict[str, Any]:
        namespace, name, uid = target["namespace"], target["pod_name"], target["pod_uid"]
        pod = self.kube.request("GET", f"/api/v1/namespaces/{namespace}/pods/{name}")
        if (
            pod["metadata"]["uid"] != uid
            or pod["metadata"].get("deletionTimestamp")
            or pod["spec"].get("runtimeClassName") != "gvisor"
            or pod.get("status", {}).get("phase") != "Running"
        ):
            raise Conflict("Exact enrolled gVisor Pod is absent, replaced or not running.")
        matches = [
            ledger
            for ledger in self.items(f"{GROUP}/namespaces/{namespace}/sandboxcontrols")
            if ledger["spec"] == {"podName": name, "podUID": uid}
        ]
        if len(matches) != 1 or matches[0]["metadata"].get("deletionTimestamp"):
            raise Conflict("Exact controller-owned ledger is absent or ambiguous.")
        ledger = matches[0]
        status = ledger.get("status", {})
        if (
            status.get("protocolVersion") != 1
            or status.get("nodeName") != pod["spec"].get("nodeName")
            or not fresh(
                status.get("runtime", {}),
                uid,
                status.get("nodeName", ""),
                status.get("sandboxID", ""),
            )
        ):
            raise Conflict("Native runtime identity/observation is missing or stale.")
        if actionable and (status.get("ownership") != "known" or status.get("pendingAction")):
            raise Conflict("Unknown or unresolved ownership prevents a lifecycle request.")
        return ledger

    def plan(self, action: dict[str, Any]) -> dict[str, Any]:
        self.capability()
        intent = action["data"]
        ledger = self.control(intent["target"])
        status = ledger["status"]
        coordination: dict[str, Any] = {
            "protocolVersion": 1,
            "controlUID": ledger["metadata"]["uid"],
            "bindingGeneration": status["bindingGeneration"],
            "expectedRevision": status["revision"],
            "decisionID": action["id"],
            "incidentID": action["incident_id"],
            "requestedBy": self.actor,
        }
        if action["kind"] == "resume":
            hold = intent["hold"]
            if (
                ledger["metadata"]["uid"] != hold["controlUID"]
                or status["bindingGeneration"] != hold["bindingGeneration"]
                or status["runtime"]["state"] != "paused"
                or not any(
                    item["id"] == hold["holdID"]
                    and item["requestedBy"] == self.actor
                    and item["kind"] == "coordinated"
                    and item["state"] == "active"
                    and item.get("incidentID") == action["incident_id"]
                    for item in status["holds"]
                )
            ):
                raise Conflict("Release does not match this incident's active owned hold.")
            coordination["releaseHoldID"] = hold["holdID"]
        return {
            "apiVersion": "sandbox.straightjacket.dev/v1alpha1",
            "kind": "SandboxOperation",
            "metadata": {
                "name": "engine-" + action["id"][:48],
                "namespace": intent["target"]["namespace"],
            },
            "spec": {
                "podName": intent["target"]["pod_name"],
                "podUID": intent["target"]["pod_uid"],
                "action": action["kind"],
                "coordination": coordination,
            },
        }

    def reconcile(self, operation: dict[str, Any], *, may_create: bool) -> dict[str, Any]:
        meta = operation["metadata"]
        path = f"{GROUP}/namespaces/{meta['namespace']}/sandboxoperations"
        try:
            current = self.kube.request("GET", path + "/" + meta["name"])
        except httpx.HTTPStatusError as error:
            if error.response.status_code != 404:
                raise
            if not may_create:
                raise Conflict(
                    "Decision changed before operation creation; refusing a new write."
                ) from error
            self.capability()
            # The controller revalidates the immutable runtime binding and revision at execution.
            current = self.kube.request("POST", path, operation)
        if current["spec"] != operation["spec"]:
            raise Conflict("Deterministic operation name collides with another request.")
        return current

    def outcome(self, action: dict[str, Any], operation: dict[str, Any]) -> dict[str, Any] | None:
        status = operation.get("status", {})
        if status.get("phase") not in ("Succeeded", "Failed"):
            return None
        if status["phase"] == "Failed":
            return {"state": "unknown", "operation": status, "hold": None}
        target = action["data"]["target"]
        ledger = self.control(target)
        coordination = operation["spec"]["coordination"]
        if (
            ledger["metadata"]["uid"] != coordination["controlUID"]
            or ledger["status"]["bindingGeneration"] != coordination["bindingGeneration"]
            or status.get("controlUID") != coordination["controlUID"]
        ):
            raise Conflict("Operation result belongs to a different runtime ledger.")
        runtime = ledger["status"]["runtime"]
        observation = {
            "runtime": runtime,
            "ownership": ledger["status"]["ownership"],
            "holds": ledger["status"]["holds"],
        }
        if action["kind"] == "pause":
            hold_id = status.get("holdID")
            if (
                status.get("effect") != "hold-acquired"
                or hold_id != operation["metadata"]["uid"]
                or runtime["state"] != "paused"
                or not any(
                    h["id"] == hold_id and h["requestedBy"] == self.actor and h["state"] == "active"
                    for h in ledger["status"]["holds"]
                )
            ):
                raise Conflict("Pause was not confirmed by fresh owned runtime state.")
            hold = {
                "holdID": hold_id,
                "controlUID": ledger["metadata"]["uid"],
                "bindingGeneration": ledger["status"]["bindingGeneration"],
                "runtime": runtime,
            }
            return {
                "state": "paused",
                "operation": status,
                "hold": hold,
                "runtime": runtime,
                "observation": observation,
            }
        if status.get("effect") not in ("hold-released-still-paused", "resumed") or any(
            h["id"] == coordination["releaseHoldID"] for h in ledger["status"]["holds"]
        ):
            raise Conflict("This hold's release has not been confirmed.")
        remaining = ledger["status"]["holds"]
        if runtime["state"] != ("paused" if remaining else "running"):
            raise Conflict("Fresh state does not match remaining ownership.")
        return {
            "state": "released_still_held" if remaining else "resumed",
            "operation": status,
            "hold": None,
            "runtime": runtime,
            "observation": observation,
        }


def step(store: Store, client: ControlClient) -> bool:
    with store.connect() as db:
        action = db.execute(
            "SELECT * FROM actions WHERE state='pending' ORDER BY created_at "
            "LIMIT 1 FOR UPDATE SKIP LOCKED"
        ).fetchone()
        if not action:
            return False
        row = db.execute(
            "SELECT * FROM incidents WHERE id=%s FOR UPDATE", (action["incident_id"],)
        ).fetchone()
        assert row is not None
        age = (datetime.now(UTC) - action["created_at"]).total_seconds()
        permitted = (
            store.settings.control_enabled
            and row["data"]["finding"]["cluster_uid"] == store.settings.cluster_uid
            and row["data"]["mode"] == "live"
            and any(t.model_dump() == action["data"]["target"] for t in store.settings.targets)
            and (action["kind"] != "resume" or not row["data"]["human_veto"])
        )
        intent = action["data"]
        if not permitted or age > 300:
            result = {
                "state": "unknown",
                "reason": "Expired or no longer authorized action.",
                "hold": row["data"]["hold"],
            }
        elif "operation" not in intent:
            if row["revision"] != intent["expected_incident_revision"]:
                result = {
                    "state": "unknown",
                    "reason": "Incident changed before action preparation.",
                    "hold": row["data"]["hold"],
                }
            else:
                try:
                    intent["operation"] = client.plan(action)
                except Conflict as error:
                    result = {"state": "unknown", "reason": str(error), "hold": row["data"]["hold"]}
                except httpx.HTTPStatusError:
                    result = {
                        "state": "unknown",
                        "reason": "Controller discovery unavailable.",
                        "hold": row["data"]["hold"],
                    }
                else:
                    db.execute(
                        "UPDATE actions SET data=%s,updated_at=now() WHERE id=%s",
                        (Jsonb(intent), action["id"]),
                    )
                    return True  # Commit the exact intent before any external write.
        else:
            try:
                current = client.reconcile(
                    intent["operation"],
                    may_create=permitted
                    and row["revision"] == intent["expected_incident_revision"],
                )
                if action.get("result") and action["result"].get("operation_uid") not in (
                    None,
                    current["metadata"]["uid"],
                ):
                    raise Conflict("Accepted operation was replaced.")
                outcome = client.outcome(action, current)
                if outcome is None:
                    db.execute(
                        "UPDATE actions SET result=%s,updated_at=now() WHERE id=%s",
                        (Jsonb({"operation_uid": current["metadata"]["uid"]}), action["id"]),
                    )
                    return True
                result = outcome
            except Conflict as error:
                result = {"state": "unknown", "reason": str(error), "hold": row["data"]["hold"]}
        revision = row["revision"] + 1
        data = row["data"]
        if result.get("state") != "unknown":
            data["hold"] = result["hold"]
        data["control_result"] = result
        if "observation" in result:
            db.execute(
                "INSERT INTO control_observations(incident_id,data) VALUES(%s,%s) "
                "ON CONFLICT(incident_id) DO UPDATE SET data=EXCLUDED.data,checked_at=now()",
                (row["id"], Jsonb(result["observation"])),
            )
        db.execute(
            "UPDATE actions SET state='completed',result=%s,updated_at=now() WHERE id=%s",
            (Jsonb(result), action["id"]),
        )
        db.execute(
            "UPDATE incidents SET revision=%s,state=%s,data=%s,updated_at=now() WHERE id=%s",
            (revision, result["state"], Jsonb(data), row["id"]),
        )
        store.transition(db, row["id"], revision, client.actor, result["state"], result)
        if action["kind"] == "pause" and result["state"] == "paused":
            store.request_assessment(db, row["id"], revision, data)
        return True


def observe(store: Store, client: ControlClient) -> None:
    with store.connect() as db:
        rows = db.execute(
            "SELECT i.id,i.data->'target' AS target FROM incidents i "
            "LEFT JOIN control_observations o ON o.incident_id=i.id "
            "WHERE i.data->'hold' != 'null'::jsonb "
            "ORDER BY o.checked_at NULLS FIRST LIMIT 20"
        ).fetchall()
    for row in rows:
        try:
            ledger = client.control(row["target"], actionable=False)
            value = {
                "runtime": ledger["status"]["runtime"],
                "ownership": ledger["status"]["ownership"],
                "holds": ledger["status"]["holds"],
            }
        except (Conflict, httpx.HTTPError):
            value = {"runtime": {"state": "unknown"}, "ownership": "unknown", "holds": None}
        with store.connect() as db:
            db.execute(
                "INSERT INTO control_observations(incident_id,data) VALUES(%s,%s) "
                "ON CONFLICT(incident_id) DO UPDATE SET data=EXCLUDED.data,checked_at=now()",
                (row["id"], Jsonb(value)),
            )


def run_actions(store: Store) -> None:
    if not store.settings.control_enabled or store.settings.control_actor is None:
        raise ValueError("Workload control is disabled; do not start a control adapter.")
    if store.settings.placement == "colocated":
        kube = Kubernetes()
    else:
        directory = Path(os.environ.get("ENGINE_TARGET_DIRECTORY", "/target"))
        if (directory / "cluster_uid").read_text().strip() != store.settings.cluster_uid or (
            directory / "actor"
        ).read_text().strip() != store.settings.control_actor:
            raise PermissionError("Target credential belongs to another cluster or consumer.")
        kube = Kubernetes(
            server=(directory / "server").read_text().strip(),
            ca_file=directory / "ca.crt",
            token_file=directory / "token",
        )
    client = ControlClient(kube, store.settings.cluster_uid, store.settings.control_actor)
    stop = stop_event()
    next_observation = 0.0
    while not stop.is_set():
        try:
            active = step(store, client)
            if time.monotonic() >= next_observation:
                observe(store, client)
                next_observation = time.monotonic() + 5
        except httpx.HTTPError:
            LOG.error(
                "Controller transport unavailable; durable intents retained, no inverse action."
            )
            active = False
        stop.wait(1 if active else 5)
