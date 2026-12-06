import copy
from datetime import UTC, datetime, timedelta

import pytest
from live_fakes import SUBSCRIPTIONS, pod_value
from test_live import connect
from test_live import live_client as live_client

from straightjacket_companion.processes import OperationError
from straightjacket_companion.sandbox_controller import (
    API,
    CONTROL_CRD,
    CONTROLLER_PODS,
    CRD,
    PROTOCOL_ANNOTATION,
)


def lifecycle(action: str = "pause") -> dict:
    return {
        "namespace": "workloads",
        "pod": "demo-pod",
        "pod_uid": "demo-pod-uid",
        "action": action,
    }


def ownership(live, monkeypatch, *, holds=None):
    control = {
        "metadata": {"uid": "control-one", "namespace": "workloads", "name": "pod-demo-pod-uid"},
        "spec": {"podName": "demo-pod", "podUID": "demo-pod-uid"},
        "status": {
            "protocolVersion": 1,
            "bindingGeneration": 1,
            "revision": 3,
            "nodeName": "workload-one",
            "sandboxID": "b" * 64,
            "ownership": "known",
            "holds": holds or [],
            "decisions": [],
            "runtime": {
                "state": "paused" if holds else "running",
                "observedAt": datetime.now(UTC).isoformat(),
                "nodeName": "workload-one",
                "sandboxID": "b" * 64,
                "podUID": "demo-pod-uid",
            },
        },
    }
    original = live.processes.resource
    live.processes.sandbox_daemon["spec"]["template"]["metadata"] = {
        "annotations": {PROTOCOL_ANNOTATION: "1"},
    }

    def resource(raw):
        path = raw.split("?", 1)[0]
        if path == CONTROL_CRD:
            return {"metadata": {"annotations": {PROTOCOL_ANNOTATION: "1"}}}
        if path.startswith(API) and path.endswith("/sandboxcontrols"):
            return live.processes.page([copy.deepcopy(control)])
        value = original(raw)
        if path == CRD:
            value["metadata"]["annotations"] = {PROTOCOL_ANNOTATION: "1"}
        if path == CONTROLLER_PODS:
            for pod in value["items"]:
                pod["metadata"]["annotations"] = {PROTOCOL_ANNOTATION: "1"}
        return value

    monkeypatch.setattr(live.processes, "resource", resource)
    return control


def test_ownership_holders_are_visible_and_protected_manual_resume_is_refused(
    live_client, monkeypatch
):
    client, live = live_client
    base = "/api/live/connections/" + connect(client)["id"] + "/sandbox"
    hold = {
        "id": "pause-one",
        "kind": "coordinated",
        "state": "active",
        "requestedBy": "system:serviceaccount:straightjacket-processing:engine-coordinator",
        "incidentID": "incident-one",
    }
    ownership(live, monkeypatch, holds=[hold])
    assert client.get(base + "/availability").json()["coordination_protocol"] == 1
    state = client.get(base + "/states").json()[0]
    assert state["holds"] == [hold]
    assert state["state"] == "paused"
    assert not state["resume_allowed"] and not state["snapshot_allowed"]
    for action in ("resume", "snapshot"):
        result = client.post(base + "/plan", json=lifecycle(action))
        assert result.status_code == 409, result.text
        assert "authenticated owners" in result.json()["detail"]
        assert "engine-coordinator" in result.json()["detail"]
    assert client.post(base + "/plan", json=lifecycle("pause")).status_code == 200
    assert not live.processes.sandbox_operations


def test_hold_acquired_after_manual_review_prevents_submission(live_client, monkeypatch):
    client, live = live_client
    base = "/api/live/connections/" + connect(client)["id"] + "/sandbox"
    control = ownership(live, monkeypatch)
    plan = client.post(base + "/plan", json=lifecycle("resume"))
    assert plan.status_code == 200, plan.text
    control["status"]["holds"] = [
        {
            "id": "hold",
            "kind": "coordinated",
            "state": "active",
            "requestedBy": "engine",
        }
    ]
    result = client.post(base + "/apply", json={"plan": plan.json()["id"], "confirmed": True})
    assert result.status_code == 409
    assert not live.processes.sandbox_operations


@pytest.mark.parametrize(
    "unknown",
    ["stale", "ownership", "pending", "runtime-mismatch", "native-unknown", "external-pause"],
)
def test_unknown_ownership_blocks_unsafe_lifecycle_requests(live_client, monkeypatch, unknown):
    client, live = live_client
    base = "/api/live/connections/" + connect(client)["id"] + "/sandbox"
    control = ownership(live, monkeypatch)
    status = control["status"]
    if unknown == "stale":
        status["runtime"]["observedAt"] = (datetime.now(UTC) - timedelta(seconds=31)).isoformat()
    elif unknown == "ownership":
        status["ownership"] = "unknown"
    elif unknown == "pending":
        status["pendingAction"] = {"action": "resume", "state": "unknown"}
    elif unknown in ("native-unknown", "external-pause"):
        status["runtime"]["state"] = "unknown" if unknown == "native-unknown" else "paused"
    else:
        status["runtime"]["sandboxID"] = "c" * 64
    state = client.get(base + "/states").json()[0]
    assert state["ownership_unknown"] and not state["resume_allowed"]
    assert client.post(base + "/plan", json=lifecycle("resume")).status_code == 409


def test_ordinary_manual_holds_remain_resumable_but_block_snapshots(live_client, monkeypatch):
    client, live = live_client
    base = "/api/live/connections/" + connect(client)["id"] + "/sandbox"
    ownership(
        live,
        monkeypatch,
        holds=[
            {
                "id": "manual-operation",
                "kind": "manual",
                "state": "active",
                "requestedBy": "manual",
            }
        ],
    )
    assert client.post(base + "/plan", json=lifecycle("resume")).status_code == 200
    assert client.post(base + "/plan", json=lifecycle("snapshot")).status_code == 409


def test_partial_protocol_rollout_never_falls_back_to_unqualified_resume(live_client, monkeypatch):
    client, live = live_client
    base = "/api/live/connections/" + connect(client)["id"] + "/sandbox"
    ownership(live, monkeypatch)
    live.processes.sandbox_daemon["status"]["updatedNumberScheduled"] = 0
    result = client.post(base + "/plan", json=lifecycle("resume"))
    assert result.status_code == 409
    assert "upgrade is incomplete" in result.json()["detail"]
    assert not live.processes.sandbox_operations


def test_companion_plans_and_creates_exact_pod_scoped_sandbox_operation(live_client) -> None:
    client, live = live_client
    connection = connect(client)
    base = "/api/live/connections/" + connection["id"] + "/sandbox"
    review = client.post(base + "/plan", json=lifecycle())
    assert review.status_code == 200, review.text
    plan = review.json()
    assert "pauseSeconds" not in plan["operation"]
    assert "until you explicitly resume" in plan["warning"]
    assert (
        client.post(base + "/plan", json={**lifecycle(), "pause_seconds": 600}).status_code == 422
    )
    assert (
        client.post(base + "/apply", json={"plan": plan["id"], "confirmed": False}).status_code
        == 422
    )
    created = client.post(base + "/apply", json={"plan": plan["id"], "confirmed": True})
    assert created.status_code == 201, created.text
    values = client.get(base + "/operations?namespace=workloads&pod_uid=demo-pod-uid").json()
    assert len(values) == 1
    assert values[0]["spec"]["podUID"] == "demo-pod-uid"
    assert values[0]["spec"]["action"] == "pause"
    assert live.processes.sandbox_operations
    assert (
        client.post(
            base + "/plan",
            json={**lifecycle(), "namespace": "kube-system"},
        ).status_code
        == 409
    )


def test_snapshot_download_uses_short_lived_read_only_sas_urls(live_client) -> None:
    client, live = live_client
    connection = connect(client)
    base = "/api/live/connections/" + connection["id"] + "/sandbox"
    review = client.post(base + "/plan", json=lifecycle("snapshot"))
    created = client.post(
        base + "/apply", json={"plan": review.json()["id"], "confirmed": True}
    ).json()
    operation = live.processes.sandbox_operations[0]
    operation["status"] = {
        "phase": "Succeeded",
        "result": {
            "snapshot": {
                "artifact": {
                    "endpoint": "https://ownedstorage.blob.core.windows.net",
                    "container": "sandbox-snapshots",
                    "prefix": "/".join(
                        [
                            live.processes.cluster_uid,
                            "workloads",
                            "demo-pod-uid",
                            operation["metadata"]["uid"],
                        ]
                    ),
                    "files": [
                        {"name": "checkpoint.img"},
                        {"name": "pages.img"},
                        {"name": "pages_meta.img"},
                    ],
                }
            }
        },
    }
    download = client.post(base + f"/operations/workloads/{created['name']}/download")
    assert download.status_code == 200, download.text
    assert download.headers["Cache-Control"] == "no-store"
    value = download.json()
    assert value["operation"] == created["name"]
    assert [item["name"] for item in value["files"]] == [
        "manifest.json",
        "checkpoint.img",
        "pages.img",
        "pages_meta.img",
    ]
    assert all("?sv=synthetic" in item["url"] for item in value["files"])
    assert all(
        "generate-sas" in call or "show" in call
        for call, _ in live.processes.calls
        if "storage" in call
    )
    for call, _ in live.processes.calls:
        if "generate-sas" in call:
            assert "--https-only" in call
            assert call[call.index("--subscription") + 1] == SUBSCRIPTIONS[0]
    live.processes.snapshot_read_failure = True
    rejected = client.post(base + f"/operations/workloads/{created['name']}/download")
    assert rejected.status_code == 409
    assert "Blob Data Reader" in rejected.json()["detail"]
    live.processes.snapshot_read_failure = False
    operation["status"]["result"]["snapshot"]["artifact"]["prefix"] = (
        "another/workloads/pod/operation"
    )
    rejected = client.post(base + f"/operations/workloads/{created['name']}/download")
    assert rejected.status_code == 409
    operation["status"]["phase"] = "Failed"
    assert not client.get(base + "/operations?namespace=workloads").json()[0]["downloadable"]
    assert (
        client.post(base + f"/operations/workloads/{created['name']}/download").status_code == 409
    )


@pytest.mark.parametrize("reason", ["missing", "not-ready"])
def test_unavailable_controller_is_explicit_and_never_accepts_a_plan(
    live_client, monkeypatch, reason
) -> None:
    client, live = live_client
    connection = connect(client)
    base = "/api/live/connections/" + connection["id"] + "/sandbox"
    original = live.processes.resource

    def resource(raw):
        if raw == CRD and reason == "missing":
            raise OperationError("CustomResourceDefinition not found", 404)
        value = original(raw)
        if raw.startswith(CONTROLLER_PODS):
            for pod in value["items"]:
                pod["status"]["conditions"] = [{"type": "Ready", "status": "False"}]
        return value

    monkeypatch.setattr(live.processes, "resource", resource)
    availability = client.get(base + "/availability")
    assert availability.status_code == 200
    assert availability.json()["available"] is False
    assert client.post(base + "/plan", json=lifecycle()).status_code == 409
    assert not live.processes.sandbox_operations


@pytest.mark.parametrize("change", ["node", "terminating", "stopped"])
def test_confirmation_rechecks_target_node_and_running_instance(live_client, change) -> None:
    client, live = live_client
    connection = connect(client)
    base = "/api/live/connections/" + connection["id"] + "/sandbox"
    review = client.post(base + "/plan", json=lifecycle()).json()
    pod = pod_value("demo-pod", "app")
    if change == "node":
        pod["spec"]["nodeName"] = "different-node"
    elif change == "terminating":
        pod["metadata"]["deletionTimestamp"] = "2026-11-21T11:00:00Z"
    else:
        pod["status"]["phase"] = "Succeeded"
    live.processes.created_pods[("workloads", "demo-pod")] = pod
    created = client.post(base + "/apply", json={"plan": review["id"], "confirmed": True})
    assert created.status_code == 409
    assert not live.processes.sandbox_operations


def test_daemon_status_churn_does_not_invalidate_an_unchanged_review(live_client) -> None:
    client, live = live_client
    connection = connect(client)
    base = "/api/live/connections/" + connection["id"] + "/sandbox"
    review = client.post(base + "/plan", json=lifecycle()).json()
    live.processes.sandbox_daemon["metadata"]["resourceVersion"] = "999"
    created = client.post(base + "/apply", json={"plan": review["id"], "confirmed": True})
    assert created.status_code == 201


def test_sandbox_state_is_observed_runtime_not_kubernetes_phase_or_lease_prediction(live_client):
    client, live = live_client
    root = "/api/live/connections/" + connect(client)["id"]
    base = root + "/sandbox"
    review = client.post(base + "/plan", json=lifecycle()).json()
    assert (
        client.post(base + "/apply", json={"plan": review["id"], "confirmed": True}).status_code
        == 201
    )
    operation = live.processes.sandbox_operations[0]
    operation["status"]["result"]["lease"] = {"expiresAt": "2000-01-01T00:00:00Z"}
    response = client.get(base + "/states")
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json()[0]["state"] == "paused"
    assert client.get(root + "/pods").json()[0]["phase"] == "Running"
    operation["status"]["runtime"]["state"] = "running"
    assert client.get(base + "/states?namespace=workloads").json()[0]["state"] == "running"
    operation["status"]["runtime"]["observedAt"] = (
        datetime.now(UTC) - timedelta(seconds=31)
    ).isoformat()
    state = client.get(base + "/states").json()[0]
    assert state["state"] == "unknown" and "stale" in state["message"]
    operation["status"]["runtime"]["podUID"] = "replaced-pod"
    assert client.get(base + "/states").json() == []


def test_ready_controller_has_no_success_boilerplate(live_client):
    client, _ = live_client
    base = "/api/live/connections/" + connect(client)["id"] + "/sandbox"
    response = client.get(base + "/availability").json()
    assert response == {"available": True, "message": ""}


def test_saved_snapshots_survive_pod_and_operation_deletion_and_paginate(live_client):
    client, live = live_client
    base = "/api/live/connections/" + connect(client)["id"] + "/sandbox"
    plan = client.post(base + "/plan", json=lifecycle("snapshot")).json()
    assert (
        client.post(base + "/apply", json={"plan": plan["id"], "confirmed": True}).status_code
        == 201
    )
    live.processes.sandbox_operations.clear()
    live.processes.empty_workloads = True
    live.processes.snapshot_blobs.append(
        {"name": live.processes.cluster_uid + "/workloads/pod/incomplete/checkpoint.img"}
    )
    live.processes.snapshot_page_size = 1
    response = client.get(base + "/snapshots")
    assert response.status_code == 200, response.text
    assert response.headers["Cache-Control"] == "no-store"
    listing = response.json()
    assert listing["account"] == "ownedstorage"
    assert len(listing["items"]) == 1
    snapshot = listing["items"][0]
    assert snapshot["pod_uid"] == "demo-pod-uid"
    page = client.get(base + "/snapshots", params={"marker": listing["next_marker"]}).json()
    assert page["items"] == [] and not page["next_marker"]
    download = client.post(base + "/snapshots/download", json={"prefix": snapshot["prefix"]})
    assert download.status_code == 200, download.text
    assert download.headers["Cache-Control"] == "no-store"
    assert len(download.json()["files"]) == 4
    assert all(
        file["url"].startswith("https://ownedstorage.blob.core.windows.net/sandbox-snapshots/")
        for file in download.json()["files"]
    )
    calls = [call for call, _ in live.processes.calls if call[1:4] == ["storage", "blob", "list"]]
    assert calls[-1][calls[-1].index("--prefix") + 1] == live.processes.cluster_uid + "/"
    assert "--marker=next-1" in calls[-1]


@pytest.mark.parametrize(
    "suffix",
    [
        "another-cluster/workloads/pod/operation",
        "{cluster}/kube-system/pod/operation",
        "{cluster}/workloads/../operation",
    ],
)
def test_saved_snapshot_download_rejects_out_of_scope_paths(live_client, suffix):
    client, live = live_client
    base = "/api/live/connections/" + connect(client)["id"] + "/sandbox"
    response = client.post(
        base + "/snapshots/download",
        json={"prefix": suffix.format(cluster=live.processes.cluster_uid)},
    )
    assert response.status_code == 409
    assert not any("generate-sas" in call for call, _ in live.processes.calls)


def test_snapshot_storage_failures_are_explicit(live_client):
    client, live = live_client
    base = "/api/live/connections/" + connect(client)["id"] + "/sandbox"
    live.processes.snapshot_read_failure = True
    response = client.get(base + "/snapshots")
    assert response.status_code == 409 and "Blob Data Reader" in response.json()["detail"]
