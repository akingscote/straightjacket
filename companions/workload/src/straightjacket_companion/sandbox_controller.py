"""Reviewed companion client for the node-local gVisor sandbox controller."""

import json
import re
import secrets
import tempfile
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

from straightjacket_companion.commands import dns_label
from straightjacket_companion.live import Connection, Live
from straightjacket_companion.processes import OperationError

API = "/apis/sandbox.straightjacket.dev/v1alpha1"
CRD = (
    "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/"
    "sandboxoperations.sandbox.straightjacket.dev"
)
DAEMONSET = "/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/sandbox-controller"
CONTROLLER_PODS = "/api/v1/namespaces/straightjacket-runtime/pods"
PROTOCOL_ANNOTATION = "sandbox.straightjacket.dev/coordination-protocol"
CONTROL_CRD = CRD.replace("sandboxoperations.", "sandboxcontrols.")


class SandboxOperationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    namespace: str = Field(min_length=1, max_length=63)
    pod: str = Field(min_length=1, max_length=253)
    pod_uid: str = Field(min_length=1, max_length=100)
    action: Literal["pause", "resume", "snapshot"]

    @model_validator(mode="after")
    def valid(self) -> "SandboxOperationInput":
        dns_label(self.namespace, "Namespace")
        if not re.fullmatch(r"[a-z0-9](?:[-.a-z0-9]*[a-z0-9])?", self.pod):
            raise ValueError("Pod must be a Kubernetes DNS subdomain.")
        return self


class SandboxOperationApplyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan: str = Field(min_length=1, max_length=100)
    confirmed: bool = Field(strict=True)


class SnapshotDownloadInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prefix: str = Field(min_length=1, max_length=512)


@dataclass(frozen=True)
class SnapshotStorage:
    endpoint: str
    account: str
    container: str
    subscription: str

    def arguments(self) -> list[str]:
        return [
            "--account-name",
            self.account,
            "--subscription",
            self.subscription,
            "--container-name",
            self.container,
            "--auth-mode",
            "login",
            "--only-show-errors",
        ]


@dataclass
class Plan:
    id: str
    owner: str
    connection: str
    crd_uid: str
    crd_version: str
    daemon_uid: str
    daemon_generation: int
    pod_uid: str
    node: str
    operation: dict[str, Any]
    created: float


class SandboxController:
    def __init__(self, live: Live, system_namespaces: frozenset[str] | list[str]) -> None:
        self.live = live
        self.system_namespaces = frozenset(system_namespaces)
        self.plans: dict[str, Plan] = {}

    async def resources(
        self, connection: Connection
    ) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
        await self.live.check_identity(connection)
        try:
            crd = await self.live.raw(connection, CRD)
            daemon = await self.live.raw(connection, DAEMONSET)
        except OperationError as error:
            diagnostic = str(error.detail).lower()
            if (
                "notfound" in diagnostic
                or "not found" in diagnostic
                or "could not find" in diagnostic
            ):
                raise OperationError(
                    "The optional sandbox controller is not deployed on this cluster.", 409
                ) from error
            raise
        controllers, _ = await self.live.items(
            connection, CONTROLLER_PODS, labelSelector="app=sandbox-controller"
        )
        owned = [
            item
            for item in controllers
            if any(
                reference.get("uid") == daemon["metadata"]["uid"]
                for reference in item["metadata"].get("ownerReferences", [])
            )
        ]
        if (
            daemon.get("spec", {})
            .get("template", {})
            .get("metadata", {})
            .get("annotations", {})
            .get(PROTOCOL_ANNOTATION)
        ):
            if daemon.get("status", {}).get("updatedNumberScheduled") != daemon.get(
                "status", {}
            ).get("desiredNumberScheduled") or any(
                pod.get("metadata", {}).get("deletionTimestamp")
                or pod.get("metadata", {}).get("annotations", {}).get(PROTOCOL_ANNOTATION) != "1"
                for pod in owned
            ):
                raise OperationError(
                    "Sandbox ownership upgrade is incomplete; wait for every controller to update.",
                    409,
                )
        return crd, daemon, owned

    @staticmethod
    def ready_pod(pod: dict[str, Any]) -> bool:
        return bool(
            not pod.get("metadata", {}).get("deletionTimestamp")
            and pod.get("status", {}).get("phase") == "Running"
            and any(
                condition.get("type") == "Ready" and condition.get("status") == "True"
                for condition in pod.get("status", {}).get("conditions", [])
            )
        )

    @classmethod
    def controller_ready(cls, daemon: dict[str, Any], controllers: list[dict[str, Any]]) -> bool:
        desired = daemon.get("status", {}).get("desiredNumberScheduled", 0)
        ready = daemon.get("status", {}).get("numberReady", 0)
        running = sum(cls.ready_pod(item) for item in controllers)
        return bool(
            not daemon.get("metadata", {}).get("deletionTimestamp")
            and daemon.get("status", {}).get("observedGeneration")
            == daemon["metadata"].get("generation")
            and desired > 0
            and ready == desired
            and running == desired
        )

    async def availability(self, connection: Connection) -> dict[str, Any]:
        try:
            crd, daemon, controllers = await self.resources(connection)
        except OperationError as error:
            if error.detail == "The optional sandbox controller is not deployed on this cluster.":
                return {"available": False, "message": error.detail}
            raise
        available = self.controller_ready(daemon, controllers)
        protocol = await self.coordination_protocol(connection, crd, daemon)
        return {
            "available": available,
            "message": (
                "" if available else "The sandbox controller is not ready on all workload nodes."
            ),
            **({"coordination_protocol": protocol} if protocol else {}),
        }

    async def coordination_protocol(
        self, connection: Connection, crd: dict[str, Any], daemon: dict[str, Any]
    ) -> int | None:
        annotations = crd.get("metadata", {}).get("annotations", {})
        template = daemon.get("spec", {}).get("template", {}).get("metadata", {})
        markers = (
            annotations.get(PROTOCOL_ANNOTATION),
            template.get("annotations", {}).get(PROTOCOL_ANNOTATION),
        )
        if not any(markers):
            return None
        if markers != ("1", "1"):
            raise OperationError(
                "Sandbox ownership protocol is incompatible or partially upgraded.", 409
            )
        control_crd = await self.live.raw(connection, CONTROL_CRD)
        if control_crd.get("metadata", {}).get("annotations", {}).get(PROTOCOL_ANNOTATION) != "1":
            raise OperationError("The controller ownership ledger protocol is unavailable.", 409)
        return 1

    @staticmethod
    def control_state(control: dict[str, Any]) -> dict[str, Any]:
        metadata, spec = control["metadata"], control["spec"]
        status = control.get("status") or {}
        runtime = status.get("runtime") or {}
        try:
            observed = datetime.fromisoformat(runtime["observedAt"].replace("Z", "+00:00"))
            age = (datetime.now(UTC) - observed).total_seconds()
        except (KeyError, TypeError, ValueError):
            age = -1
        fresh = (
            0 <= age <= 30
            and runtime.get("podUID") == spec["podUID"]
            and runtime.get("nodeName") == status.get("nodeName")
            and runtime.get("sandboxID") == status.get("sandboxID")
        )
        holds = status.get("holds") or []
        unknown = (
            not fresh
            or status.get("protocolVersion") != 1
            or status.get("ownership") != "known"
            or bool(status.get("pendingAction"))
            or bool(metadata.get("deletionTimestamp"))
            or runtime.get("state") not in ("running", "paused")
            or (runtime.get("state") == "paused") != bool(holds)
        )
        protected = any(hold.get("kind") != "manual" for hold in holds)
        refusal = (
            "Ownership is unknown, stale or unresolved; resume and snapshot are refused."
            if unknown
            else (
                "Protected holds must be released by their authenticated owners; "
                "manual resume is refused."
            )
            if protected
            else ""
        )
        return {
            "namespace": metadata["namespace"],
            "pod_uid": spec["podUID"],
            "node": status.get("nodeName", ""),
            "state": runtime.get("state", "unknown") if fresh else "unknown",
            "observed_at": runtime.get("observedAt", ""),
            "message": refusal or runtime.get("message", ""),
            "coordination_protocol": 1,
            "control_uid": metadata["uid"],
            "binding_generation": status.get("bindingGeneration"),
            "ledger_revision": status.get("revision"),
            "holds": holds,
            "resume_allowed": not unknown and not protected,
            "snapshot_allowed": not unknown and not holds,
            "ownership_unknown": unknown,
        }

    async def check_holds(
        self,
        connection: Connection,
        crd: dict[str, Any],
        daemon: dict[str, Any],
        namespace: str,
        pod_uid: str,
        action: str,
    ) -> None:
        if not await self.coordination_protocol(connection, crd, daemon):
            return
        controls, _ = await self.live.items(
            connection, f"{API}/namespaces/{namespace}/sandboxcontrols"
        )
        control = next((value for value in controls if value["spec"]["podUID"] == pod_uid), None)
        if control is None:
            raise OperationError("The controller has not enrolled this exact Pod runtime yet.", 409)
        state = self.control_state(control)
        if (
            state["ownership_unknown"]
            or (action == "resume" and not state["resume_allowed"])
            or (action == "snapshot" and not state["snapshot_allowed"])
        ):
            holders = ", ".join(
                f"{hold.get('kind', 'unknown')}: {hold.get('requestedBy', 'unknown')}"
                for hold in state["holds"]
            )
            raise OperationError(
                (state["message"] or "Resume manual pause holds before taking a snapshot.")
                + (f" Holders: {holders}." if holders else ""),
                409,
            )

    async def states(self, connection: Connection, namespace: str = "") -> list[dict[str, Any]]:
        if namespace:
            dns_label(namespace, "Namespace")
        await self.live.check_identity(connection)
        crd, daemon, _ = await self.resources(connection)
        if await self.coordination_protocol(connection, crd, daemon):
            path = (
                f"{API}/namespaces/{namespace}/sandboxcontrols"
                if namespace
                else API + "/sandboxcontrols"
            )
            controls, _ = await self.live.items(connection, path)
            return [
                self.control_state(control)
                for control in controls
                if control["metadata"]["namespace"] not in self.system_namespaces
            ]
        path = (
            f"{API}/namespaces/{namespace}/sandboxoperations"
            if namespace
            else API + "/sandboxoperations"
        )
        operations, _ = await self.live.items(connection, path)
        latest: dict[tuple[str, str], dict[str, Any]] = {}
        observed_times: dict[tuple[str, str], datetime] = {}
        now = datetime.now(UTC)
        for operation in operations:
            spec, status = operation.get("spec", {}), operation.get("status") or {}
            runtime = status.get("runtime") or {}
            metadata = operation["metadata"]
            if (
                metadata["namespace"] in self.system_namespaces
                or runtime.get("podUID") != spec.get("podUID")
                or runtime.get("sandboxID") != status.get("sandboxID")
                or runtime.get("nodeName") != status.get("nodeName")
                or runtime.get("state") not in ("running", "paused", "unknown")
            ):
                continue
            try:
                observed = datetime.fromisoformat(runtime["observedAt"].replace("Z", "+00:00"))
                age = (now - observed).total_seconds()
            except (KeyError, TypeError, ValueError):
                continue
            key = (metadata["namespace"], spec["podUID"])
            previous = observed_times.get(key)
            if previous and previous >= observed:
                continue
            observed_times[key] = observed
            latest[key] = {
                "namespace": key[0],
                "pod_uid": key[1],
                "node": runtime["nodeName"],
                "state": runtime["state"] if 0 <= age <= 30 else "unknown",
                "observed_at": runtime["observedAt"],
                "message": runtime.get("message", "")
                if 0 <= age <= 30
                else "Runtime observation is stale.",
            }
        return list(latest.values())

    async def plan(self, connection: Connection, value: SandboxOperationInput) -> dict[str, Any]:
        if value.namespace in self.system_namespaces:
            raise OperationError("Sandbox lifecycle operations are workload-only.", 409)
        pod = await self.live.raw(
            connection,
            f"/api/v1/namespaces/{value.namespace}/pods/{value.pod}",
        )
        if (
            pod.get("metadata", {}).get("uid") != value.pod_uid
            or pod.get("spec", {}).get("runtimeClassName") != "gvisor"
            or pod.get("status", {}).get("phase") != "Running"
            or pod.get("metadata", {}).get("deletionTimestamp")
        ):
            raise OperationError(
                "Select the current instance of a running gVisor workload Pod.", 409
            )
        crd, daemon, controllers = await self.resources(connection)
        if not self.controller_ready(daemon, controllers):
            raise OperationError(
                "The sandbox controller is not fully ready on all workload nodes.", 409
            )
        node = pod["spec"].get("nodeName")
        if not node or not any(
            item["spec"].get("nodeName") == node and self.ready_pod(item) for item in controllers
        ):
            raise OperationError("No ready sandbox controller is present on the Pod node.", 409)
        await self.check_holds(
            connection, crd, daemon, value.namespace, value.pod_uid, value.action
        )
        operation = {
            "apiVersion": "sandbox.straightjacket.dev/v1alpha1",
            "kind": "SandboxOperation",
            "metadata": {
                "name": f"sj-{value.action}-{secrets.token_hex(6)}",
                "namespace": value.namespace,
                "labels": {"straightjacket.dev/managed-by": "companion"},
            },
            "spec": {
                "podName": value.pod,
                "podUID": value.pod_uid,
                "action": value.action,
            },
        }
        admitted = await self.write_manifest(connection, operation, dry_run=True)
        warnings = {
            "pause": (
                "The whole Pod sandbox, including every container, will be paused. "
                "It stays paused until you explicitly resume it."
            ),
            "resume": "The controller will resume only the exact Pod UID and sandbox instance.",
            "snapshot": (
                "gVisor briefly pauses and immediately resumes the same sandbox. The three "
                "checkpoint files are sensitive memory/filesystem evidence and upload directly "
                "to private Blob storage. This does not enable restoration from an old snapshot."
            ),
        }
        now = time.monotonic()
        self.plans = {key: plan for key, plan in self.plans.items() if now - plan.created < 120}
        if len(self.plans) >= 20:
            raise OperationError("Too many pending sandbox reviews. Wait two minutes.", 429)
        identifier = secrets.token_urlsafe(24)
        self.plans[identifier] = Plan(
            identifier,
            connection.owner,
            connection.id,
            crd["metadata"]["uid"],
            crd["metadata"]["resourceVersion"],
            daemon["metadata"]["uid"],
            daemon["metadata"]["generation"],
            value.pod_uid,
            node,
            operation,
            now,
        )
        return {
            "id": identifier,
            "context": connection.context,
            "server": connection.server,
            "namespace": value.namespace,
            "pod": value.pod,
            "pod_uid": value.pod_uid,
            "node": node,
            "action": value.action,
            "operation": json.dumps(operation, sort_keys=False),
            "admitted": admitted,
            "warning": warnings[value.action],
            "expires_seconds": 120,
        }

    async def write_manifest(
        self, connection: Connection, operation: dict[str, Any], *, dry_run: bool
    ) -> dict[str, Any]:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            path = Path(handle.name)
            json.dump(operation, handle)
        path.chmod(0o600)
        try:
            output = await self.live.processes.capture(
                [
                    *await self.live.base(connection),
                    "-n",
                    operation["metadata"]["namespace"],
                    "create",
                    *(["--dry-run=server"] if dry_run else []),
                    "-f",
                    str(path),
                    "-o",
                    "json",
                ],
                env=self.live.environment_for(connection.context),
                timeout=45,
            )
        finally:
            path.unlink(missing_ok=True)
        try:
            return json.loads(output)
        except json.JSONDecodeError as error:
            raise OperationError("Kubernetes did not return the admitted operation.") from error

    def take(self, connection: Connection, identifier: str) -> Plan:
        plan = self.plans.get(identifier)
        if (
            plan is None
            or plan.owner != connection.owner
            or plan.connection != connection.id
            or time.monotonic() - plan.created > 120
        ):
            raise OperationError(
                "This sandbox review expired or belongs to another connection. Review again.",
                409,
            )
        del self.plans[identifier]
        return plan

    async def apply(self, connection: Connection, plan: Plan) -> dict[str, Any]:
        crd, daemon, controllers = await self.resources(connection)
        operation = plan.operation
        spec = operation["spec"]
        pod = await self.live.raw(
            connection,
            f"/api/v1/namespaces/{operation['metadata']['namespace']}/pods/{spec['podName']}",
        )
        if (
            crd["metadata"]["uid"] != plan.crd_uid
            or crd["metadata"]["resourceVersion"] != plan.crd_version
            or daemon["metadata"]["uid"] != plan.daemon_uid
            or daemon["metadata"]["generation"] != plan.daemon_generation
            or pod["metadata"].get("uid") != plan.pod_uid
            or pod["metadata"].get("deletionTimestamp")
            or pod.get("status", {}).get("phase") != "Running"
            or pod["spec"].get("nodeName") != plan.node
            or not self.controller_ready(daemon, controllers)
            or pod["spec"].get("runtimeClassName") != "gvisor"
            or not any(
                item["spec"].get("nodeName") == plan.node and self.ready_pod(item)
                for item in controllers
            )
        ):
            raise OperationError(
                "The cluster, Pod or controller changed after review. Nothing was created; "
                "review again.",
                409,
            )
        await self.check_holds(
            connection,
            crd,
            daemon,
            operation["metadata"]["namespace"],
            spec["podUID"],
            spec["action"],
        )
        created = await self.write_manifest(connection, operation, dry_run=False)
        return {
            "namespace": created["metadata"]["namespace"],
            "name": created["metadata"]["name"],
            "uid": created["metadata"].get("uid"),
            "action": spec["action"],
            "status": created.get("status", {"phase": "Pending"}),
        }

    async def operations(
        self, connection: Connection, namespace: str, pod_uid: str | None = None
    ) -> list[dict[str, Any]]:
        dns_label(namespace, "Namespace")
        await self.live.check_identity(connection)
        values, _ = await self.live.items(
            connection, f"{API}/namespaces/{namespace}/sandboxoperations"
        )
        operations = [
            value
            for value in values
            if pod_uid is None or value.get("spec", {}).get("podUID") == pod_uid
        ]
        return [self.public_operation(value) for value in operations]

    async def operation(self, connection: Connection, namespace: str, name: str) -> dict[str, Any]:
        dns_label(namespace, "Namespace")
        if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?", name):
            raise OperationError("Invalid sandbox operation name.", 422)
        await self.live.check_identity(connection)
        return self.public_operation(
            await self.live.raw(
                connection, f"{API}/namespaces/{namespace}/sandboxoperations/{name}"
            )
        )

    @staticmethod
    def public_operation(value: dict[str, Any]) -> dict[str, Any]:
        snapshot = (value.get("status") or {}).get("result", {}).get("snapshot", {})
        artifact = snapshot.get("artifact", {}) if isinstance(snapshot, dict) else {}
        return {
            "name": value["metadata"]["name"],
            "namespace": value["metadata"]["namespace"],
            "uid": value["metadata"].get("uid"),
            "created": value["metadata"].get("creationTimestamp"),
            "spec": value.get("spec", {}),
            "status": value.get("status", {"phase": "Pending"}),
            "downloadable": bool(
                (value.get("status") or {}).get("phase") == "Succeeded"
                and value.get("spec", {}).get("action") == "snapshot"
                and artifact.get("endpoint")
                and artifact.get("container")
                and artifact.get("prefix")
                and artifact.get("files")
            ),
        }

    async def storage(self, connection: Connection) -> SnapshotStorage:
        await self.live.check_identity(connection)
        daemon = await self.live.raw(connection, DAEMONSET)
        storage = {
            entry["name"]: entry.get("value")
            for container_spec in daemon.get("spec", {})
            .get("template", {})
            .get("spec", {})
            .get("containers", [])
            if container_spec.get("name") == "controller"
            for entry in container_spec.get("env", [])
            if entry.get("name")
            in (
                "SNAPSHOT_STORAGE_ENDPOINT",
                "SNAPSHOT_STORAGE_CONTAINER",
                "SNAPSHOT_STORAGE_SUBSCRIPTION",
            )
        }
        endpoint = storage.get("SNAPSHOT_STORAGE_ENDPOINT")
        container = storage.get("SNAPSHOT_STORAGE_CONTAINER")
        subscription = storage.get("SNAPSHOT_STORAGE_SUBSCRIPTION")
        if not isinstance(endpoint, str) or not isinstance(container, str):
            raise OperationError("The controller has no valid snapshot storage configuration.", 409)
        parsed = urlsplit(endpoint)
        account_match = re.fullmatch(r"([a-z0-9]{3,24})\.blob\.core\.windows\.net", parsed.netloc)
        if (
            parsed.scheme != "https"
            or not isinstance(subscription, str)
            or not re.fullmatch(r"[a-fA-F0-9-]{36}", subscription)
            or account_match is None
            or parsed.path
            or parsed.query
            or parsed.fragment
            or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])", container or "")
        ):
            raise OperationError(
                "The controller has an invalid snapshot storage configuration.", 409
            )
        return SnapshotStorage(endpoint, account_match.group(1), container, subscription)

    def snapshot_prefix(self, connection: Connection, prefix: str) -> list[str]:
        prefix_parts = prefix.split("/")
        if (
            len(prefix_parts) != 4
            or prefix_parts[0] != connection.cluster_uid
            or any(
                len(part) > 100 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", part)
                for part in prefix_parts
            )
            or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", prefix_parts[1])
            or prefix_parts[1] in self.system_namespaces
        ):
            raise OperationError("Select a snapshot belonging to this cluster's workloads.", 409)
        return prefix_parts

    async def snapshots(self, connection: Connection, marker: str = "") -> dict[str, Any]:
        storage = await self.storage(connection)
        azure = await self.live.tools.resolve("azure")
        try:
            output = await self.live.processes.capture(
                [
                    azure,
                    "storage",
                    "blob",
                    "list",
                    *storage.arguments(),
                    "--prefix",
                    connection.cluster_uid + "/",
                    "--num-results",
                    "200",
                    "--show-next-marker",
                    *(["--marker=" + marker] if marker else []),
                    "-o",
                    "json",
                ],
                env=self.live.environment,
                timeout=45,
                limit=2 * 1024 * 1024,
            )
        except OperationError as error:
            raise OperationError(
                "Snapshot storage could not be listed. Confirm Storage Blob Data Reader "
                "permission for this Azure login and retry. " + error.detail,
                409,
            ) from error
        try:
            blobs = json.loads(output)
        except (ValueError, UnicodeError) as error:
            raise OperationError("Azure returned an invalid snapshot listing.", 502) from error
        if not isinstance(blobs, list) or not all(isinstance(blob, dict) for blob in blobs):
            raise OperationError("Azure returned an invalid snapshot listing.", 502)
        snapshots = []
        next_marker = ""
        for blob in blobs:
            if "nextMarker" in blob:
                marker_value = blob["nextMarker"]
                if marker_value is not None and (
                    not isinstance(marker_value, str) or len(marker_value) > 8192
                ):
                    raise OperationError("Azure returned an invalid snapshot page marker.", 502)
                next_marker = marker_value or ""
                continue
            name = blob.get("name")
            if not isinstance(name, str):
                raise OperationError("Azure returned a snapshot without a Blob name.", 502)
            if not name.endswith("/manifest.json"):
                continue
            prefix = name.removesuffix("/manifest.json")
            _, namespace, pod_uid, operation_uid = self.snapshot_prefix(connection, prefix)
            properties = blob.get("properties") or {}
            if not isinstance(properties, dict):
                raise OperationError("Azure returned invalid snapshot properties.", 502)
            saved_at = properties.get("lastModified")
            if not isinstance(saved_at, str):
                raise OperationError("Azure returned a snapshot without a saved timestamp.", 502)
            snapshots.append(
                {
                    "prefix": prefix,
                    "namespace": namespace,
                    "pod_uid": pod_uid,
                    "operation_uid": operation_uid,
                    "saved_at": saved_at,
                }
            )
        return {
            "account": storage.account,
            "container": storage.container,
            "items": snapshots,
            "next_marker": next_marker,
        }

    async def download(self, connection: Connection, namespace: str, name: str) -> dict[str, Any]:
        operation = await self.operation(connection, namespace, name)
        if operation["status"].get("phase") != "Succeeded":
            raise OperationError("Only completed snapshots can be downloaded.", 409)
        snapshot = operation["status"].get("result", {}).get("snapshot")
        if not isinstance(snapshot, dict):
            raise OperationError("This operation did not produce a snapshot.", 409)
        artifact = snapshot.get("artifact", {})
        storage = await self.storage(connection)
        prefix = artifact.get("prefix")
        files = artifact.get("files")
        if (
            artifact.get("endpoint") != storage.endpoint
            or artifact.get("container") != storage.container
            or not isinstance(prefix, str)
            or prefix.split("/")
            != [
                connection.cluster_uid,
                namespace,
                operation["spec"].get("podUID"),
                operation["uid"],
            ]
            or not isinstance(files, list)
            or not all(isinstance(item, dict) for item in files)
            or not all(isinstance(item.get("name"), str) for item in files)
            or sorted(item.get("name") for item in files)
            != [
                "checkpoint.img",
                "pages.img",
                "pages_meta.img",
            ]
        ):
            raise OperationError("The operation contains an invalid snapshot manifest.", 409)
        result = await self.snapshot_download(connection, prefix, storage=storage)
        result["operation"] = name
        return result

    async def snapshot_download(
        self, connection: Connection, prefix: str, *, storage: SnapshotStorage | None = None
    ) -> dict[str, Any]:
        parts = self.snapshot_prefix(connection, prefix)
        storage = storage or await self.storage(connection)
        expiry = (
            (datetime.now(UTC) + timedelta(minutes=10))
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )
        azure = await self.live.tools.resolve("azure")
        try:
            await self.live.processes.capture(
                [
                    azure,
                    "storage",
                    "blob",
                    "show",
                    *storage.arguments(),
                    "--name",
                    prefix + "/manifest.json",
                    "-o",
                    "none",
                ],
                env=self.live.environment,
                timeout=30,
                limit=4096,
            )
        except OperationError as error:
            raise OperationError(
                "The completed snapshot cannot be read with this Azure login. "
                "Confirm account-scoped Storage Blob Data Reader permission, allow RBAC "
                "propagation, and retry. " + error.detail,
                409,
            ) from error
        links = []
        for filename in ["manifest.json", "checkpoint.img", "pages.img", "pages_meta.img"]:
            blob = prefix + "/" + filename
            output = await self.live.processes.capture(
                [
                    azure,
                    "storage",
                    "blob",
                    "generate-sas",
                    *storage.arguments(),
                    "--name",
                    blob,
                    "--permissions",
                    "r",
                    "--https-only",
                    "--expiry",
                    expiry,
                    "--as-user",
                    "-o",
                    "tsv",
                ],
                env=self.live.environment,
                timeout=30,
                limit=4096,
            )
            sas = output.decode().strip().lstrip("?")
            if not sas or len(sas) > 2048:
                raise OperationError("Azure did not return a bounded read-only SAS token.", 502)
            links.append(
                {
                    "name": filename,
                    "url": f"{storage.endpoint}/{storage.container}/{quote(blob, safe='/')}?{sas}",
                }
            )
        return {
            "operation": parts[-1],
            "expires_at": expiry,
            "files": links,
            "warning": "Treat URLs and checkpoint files as sensitive. They expire in ten minutes.",
        }
