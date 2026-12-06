import copy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from conftest import ACTOR, batch
from test_incidents import finding

from straightjacket_engine.auth import Kubernetes
from straightjacket_engine.controls import ANNOTATION, ControlClient, step
from straightjacket_engine.models import Decision
from straightjacket_engine.store import Conflict, Store

COORDINATOR = "system:serviceaccount:independent-consumers:processor-a"


class Kube(Kubernetes):
    def __init__(self) -> None:
        self.posts: list[dict[str, Any]] = []
        self.operation: dict[str, Any] | None = None
        self.cluster_uid = "cluster-test"
        self.mixed = False
        self.ledger: dict[str, Any] = {
            "metadata": {"name": "pod-pod-test", "uid": "control-test"},
            "spec": {"podName": "demo", "podUID": "pod-test"},
            "status": {
                "protocolVersion": 1,
                "bindingGeneration": 1,
                "revision": 1,
                "nodeName": "workload-node",
                "sandboxID": "a" * 64,
                "ownership": "known",
                "holds": [],
                "pendingAction": None,
                "runtime": {
                    "state": "running",
                    "podUID": "pod-test",
                    "nodeName": "workload-node",
                    "sandboxID": "a" * 64,
                    "observedAt": datetime.now(UTC).isoformat(),
                },
            },
        }

    def request(self, method: str, path: str, value=None) -> dict[str, Any]:
        if method == "POST":
            assert value is not None
            self.posts.append(copy.deepcopy(value))
            self.operation = copy.deepcopy(value)
            self.operation["metadata"]["uid"] = "operation-uid"
            self.operation["status"] = {"phase": "Pending"}
            return self.operation
        if path == "/api/v1/namespaces/kube-system":
            return {"metadata": {"uid": self.cluster_uid}}
        if "customresourcedefinitions" in path:
            return {"metadata": {"annotations": {ANNOTATION: "1"}}}
        if "daemonsets/sandbox-controller" in path:
            return {
                "metadata": {"uid": "daemon", "generation": 2},
                "spec": {"template": {"metadata": {"annotations": {ANNOTATION: "1"}}}},
                "status": {
                    "desiredNumberScheduled": 1,
                    "numberReady": 1,
                    "updatedNumberScheduled": 1,
                    "observedGeneration": 2,
                },
            }
        if "straightjacket-runtime/pods" in path:
            return {
                "items": [
                    {
                        "metadata": {
                            "ownerReferences": [{"uid": "daemon"}],
                            "annotations": {ANNOTATION: "0" if self.mixed else "1"},
                        }
                    }
                ]
            }
        if "/pods/demo" in path:
            return {
                "metadata": {"uid": "pod-test"},
                "status": {"phase": "Running"},
                "spec": {"runtimeClassName": "gvisor", "nodeName": "workload-node"},
            }
        if "/sandboxcontrols?" in path:
            return {"items": [copy.deepcopy(self.ledger)]}
        if "/sandboxoperations/" in path:
            if self.operation:
                return copy.deepcopy(self.operation)
            response = httpx.Response(404, request=httpx.Request("GET", "https://api" + path))
            raise httpx.HTTPStatusError("Absent", request=response.request, response=response)
        raise AssertionError(path)

    def paused(self) -> None:
        assert self.operation is not None
        coordination = self.operation["spec"]["coordination"]
        status = self.ledger["status"]
        status["revision"] = 2
        status["runtime"]["state"] = "paused"
        status["holds"] = [
            {
                "id": "operation-uid",
                "requestedBy": COORDINATOR,
                "kind": "coordinated",
                "state": "active",
                "incidentID": coordination["incidentID"],
            }
        ]
        self.operation["status"] = {
            "phase": "Succeeded",
            "effect": "hold-acquired",
            "holdID": "operation-uid",
            "controlUID": "control-test",
            "bindingGeneration": 1,
            "ledgerRevision": 2,
            "runtime": copy.deepcopy(status["runtime"]),
        }


def pending(store: Store) -> tuple[Store, str]:
    evidence = []
    for sequence in range(1, 6):
        item = batch(sequence)
        store.ingest(item, ACTOR)
        evidence.append(item.records[0].event_id())
    enabled = Store(replace(store.settings, control_enabled=True))
    candidate = finding(evidence[0]).model_copy(update={"evidence_ids": evidence})
    identifier = enabled.record_finding(candidate)
    return enabled, identifier


def test_intent_commits_before_external_write_and_restart_reuses_exact_operation(
    store: Store,
) -> None:
    enabled, identifier = pending(store)
    kube = Kube()
    client = ControlClient(kube, "cluster-test", COORDINATOR)
    assert step(enabled, client)
    assert kube.posts == []
    with enabled.connect() as db:
        saved = db.execute("SELECT data FROM actions").fetchone()["data"]["operation"]
    assert saved["spec"]["coordination"]["requestedBy"] == COORDINATOR
    step(Store(enabled.settings), client)
    assert len(kube.posts) == 1
    step(Store(enabled.settings), client)
    assert len(kube.posts) == 1
    assert enabled.incident(identifier)["state"] == "pause_requested"
    kube.paused()
    step(Store(enabled.settings), client)
    result = enabled.incident(identifier)
    assert result["state"] == "paused"
    assert result["data"]["hold"]["holdID"] == "operation-uid"
    assert result["current_control"]["fresh"]
    assert result["current_control"]["data"]["runtime"]["state"] == "paused"


@pytest.mark.parametrize("failure", ["mixed", "cluster", "stale"])
def test_unverified_controller_or_binding_never_creates_action(store: Store, failure: str) -> None:
    enabled, identifier = pending(store)
    kube = Kube()
    if failure == "mixed":
        kube.mixed = True
    elif failure == "cluster":
        kube.cluster_uid = "other-cluster"
    else:
        kube.ledger["status"]["runtime"]["observedAt"] = (
            datetime.now(UTC) - timedelta(minutes=5)
        ).isoformat()
    step(enabled, ControlClient(kube, "cluster-test", COORDINATOR))
    assert kube.posts == []
    assert enabled.incident(identifier)["state"] == "unknown"


def test_acknowledgement_after_preparation_cannot_execute_stale_intent(store: Store) -> None:
    enabled, identifier = pending(store)
    kube = Kube()
    client = ControlClient(kube, "cluster-test", COORDINATOR)
    step(enabled, client)
    enabled.decide(
        identifier,
        Decision(expected_revision=1, idempotency_key="ack", action="acknowledge", reason="Review"),
        "operator",
    )
    step(enabled, client)
    assert not kube.posts
    assert enabled.incident(identifier)["state"] == "unknown"


def test_release_is_owned_and_other_holds_remain_paused() -> None:
    kube = Kube()
    status = kube.ledger["status"]
    status["runtime"]["state"] = "paused"
    status["holds"] = [
        {
            "id": "owned",
            "requestedBy": COORDINATOR,
            "kind": "coordinated",
            "state": "active",
            "incidentID": "incident",
        },
        {"id": "manual", "requestedBy": "human", "kind": "manual", "state": "active"},
    ]
    action = {
        "id": "b" * 64,
        "incident_id": "incident",
        "kind": "resume",
        "data": {
            "target": {"namespace": "sample", "pod_name": "demo", "pod_uid": "pod-test"},
            "hold": {"holdID": "owned", "controlUID": "control-test", "bindingGeneration": 1},
        },
    }
    client = ControlClient(kube, "cluster-test", COORDINATOR)
    operation = client.plan(action)
    assert operation["spec"]["coordination"]["releaseHoldID"] == "owned"
    wrong = copy.deepcopy(action)
    wrong["data"]["hold"]["holdID"] = "manual"
    with pytest.raises(Conflict, match="owned hold"):
        client.plan(wrong)
    status["holds"] = status["holds"][1:]
    operation["status"] = {
        "phase": "Succeeded",
        "effect": "hold-released-still-paused",
        "controlUID": "control-test",
    }
    assert client.outcome(action, operation)["state"] == "released_still_held"


def test_human_can_reconsider_review_veto_without_implicit_resume(store: Store) -> None:
    enabled, identifier = pending(store)
    kube = Kube()
    client = ControlClient(kube, "cluster-test", COORDINATOR)
    step(enabled, client)
    step(enabled, client)
    kube.paused()
    step(enabled, client)
    enabled.decide(
        identifier,
        Decision(
            expected_revision=2,
            idempotency_key="retain",
            action="retain",
            reason="Investigating",
        ),
        "operator",
    )
    assert enabled.incident(identifier)["data"]["human_veto"]
    result = enabled.decide(
        identifier,
        Decision(
            expected_revision=3,
            idempotency_key="release",
            action="release-own-hold",
            reason="Explicitly reviewed; release this incident only.",
        ),
        "operator",
    )
    assert result["state"] == "release_requested"
    assert len(kube.posts) == 1
    assert kube.ledger["status"]["runtime"]["state"] == "paused"
