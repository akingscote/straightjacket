import base64
import hashlib
import json
import urllib.error
from concurrent.futures import Future
from datetime import UTC, datetime
from pathlib import Path

import pytest

from straightjacket_sandbox_controller import controller


def test_prefix_uses_stable_safe_identifiers() -> None:
    instance = object.__new__(controller.Controller)
    operation = {
        "metadata": {
            "namespace": "team-a",
            "uid": "operation-uid",
        },
        "spec": {"podUID": "pod-uid"},
    }
    assert instance.prefix(operation, "cluster:uid") == ("cluster_uid/team-a/pod-uid/operation-uid")


@pytest.mark.parametrize("legacy_lease", [False, True])
def test_pause_is_indefinite_across_restart_until_explicit_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, legacy_lease: bool
) -> None:
    monkeypatch.setattr(controller, "STATE_DIRECTORY", tmp_path)
    monkeypatch.setattr(controller, "READY_FILE", tmp_path / "ready")
    sandbox = "b" * 64
    runtime = {"state": "running"}
    actions: list[str] = []
    operations: list[dict] = []

    class Kube:
        def status(self, operation: dict, status: dict) -> None:
            operation.setdefault("status", {}).update(status)

        def request(self, method: str, path: str) -> dict:
            assert (method, path) == ("GET", "/api/v1/namespaces/kube-system")
            return {"metadata": {"uid": "cluster"}}

        def operations(self) -> list:
            return operations

        def pods(self, node: str) -> list:
            return []

    def runsc(self, action: str, target: str) -> None:
        assert target == sandbox
        actions.append(action)
        runtime["state"] = "paused" if action == "pause" else "running"

    monkeypatch.setattr(controller.Controller, "runsc", runsc)
    monkeypatch.setattr(controller.Controller, "state", lambda self, sandbox: runtime["state"])
    monkeypatch.setattr(
        controller.Controller, "identity", lambda self, operation: ({}, sandbox, "", [])
    )

    def restart() -> controller.Controller:
        instance = object.__new__(controller.Controller)
        instance.kube = Kube()
        instance.node = "workload-one"
        instance.system_namespaces = frozenset({"kube-system"})
        instance.sandbox_locks = {}
        instance.inflight = {}
        instance.control_inflight = {}
        instance.last_observation = 0.0
        return instance

    def operation(action: str) -> dict:
        value = {
            "metadata": {
                "uid": str(len(operations)),
                "namespace": "team-a",
                "generation": 1,
            },
            "spec": {"action": action, "podName": "demo", "podUID": "pod-one"},
        }
        operations.append(value)
        return value

    instance = restart()
    instance.process(operation("pause"), "cluster")
    assert runtime["state"] == "paused"
    assert not (tmp_path / "leases").exists()
    instance.process(operation("pause"), "cluster")
    assert actions == ["pause"]
    if legacy_lease:
        path = tmp_path / "leases" / (sandbox + ".json")
        path.parent.mkdir()
        path.write_text(
            json.dumps(
                {
                    "operationUID": "old-operation",
                    "sandboxID": sandbox,
                    "namespace": "team-a",
                    "podName": "demo",
                    "podUID": "pod-one",
                    "expiresAt": "2000-01-01T00:00:00Z",
                }
            )
        )
    monkeypatch.setattr(controller, "utc_now", lambda: datetime(2100, 1, 1, tzinfo=UTC))

    class StopLoop(Exception):
        pass

    def stop(seconds: int) -> None:
        raise StopLoop

    monkeypatch.setattr(controller.time, "sleep", stop)
    instance = restart()
    with pytest.raises(StopLoop):
        instance.loop()
    assert actions == ["pause"] and runtime["state"] == "paused"
    instance.process(operation("resume"), "cluster")
    instance.process(operation("resume"), "cluster")
    assert actions == ["pause", "resume"]
    assert runtime["state"] == "running"


def test_identity_rejects_runc_and_revalidates_cri_runtime(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    instance = object.__new__(controller.Controller)
    instance.node = "workload-one"
    instance.system_namespaces = frozenset({"kube-system"})

    class Kube:
        def __init__(self) -> None:
            self.runtime = "gvisor"

        def pod(self, namespace: str, name: str) -> dict:
            return {
                "metadata": {"uid": "pod-uid", "namespace": namespace, "name": name},
                "spec": {"nodeName": "workload-one", "runtimeClassName": self.runtime},
                "status": {
                    "phase": "Running",
                    "containerStatuses": [
                        {
                            "containerID": "containerd://" + "a" * 64,
                            "state": {"running": {}},
                        }
                    ],
                },
            }

    kube = Kube()
    instance.kube = kube
    operation = {
        "metadata": {"namespace": "team-a"},
        "spec": {"action": "snapshot", "podName": "demo", "podUID": "pod-uid"},
    }
    monkeypatch.setattr(Path, "exists", lambda self: True)
    monkeypatch.setattr(
        controller,
        "host_command",
        lambda args, timeout=120: json.dumps(
            {
                "status": {
                    "labels": {
                        "io.kubernetes.pod.uid": "pod-uid",
                        "io.kubernetes.pod.namespace": "team-a",
                        "io.kubernetes.pod.name": "demo",
                    }
                },
                "info": {
                    "runtimeType": "io.containerd.runsc.v1",
                    "sandboxID": "b" * 64,
                },
            }
        ),
    )
    _, sandbox, _, _ = instance.identity(operation)
    assert sandbox == "b" * 64
    kube.runtime = "runc"
    with pytest.raises(controller.ControllerError, match="runtime"):
        instance.identity(operation)
    with pytest.raises(controller.ControllerError, match="system namespace"):
        instance.identity({**operation, "metadata": {"namespace": "kube-system"}})


def test_snapshot_worker_completion_publishes_status_without_blocking_control_loop() -> None:
    instance = object.__new__(controller.Controller)
    instance.node = "workload-one"
    patches: list[dict] = []

    class Kube:
        def status(self, operation: dict, status: dict) -> None:
            patches.append(status)

    instance.kube = Kube()
    operation = {
        "metadata": {
            "uid": "operation-uid",
            "name": "snapshot-one",
            "namespace": "team-a",
            "generation": 1,
        }
    }
    future: Future[dict] = Future()
    future.set_result({"artifact": {"prefix": "cluster/team-a/pod/operation"}})
    instance.inflight = {
        "operation-uid": (
            future,
            operation,
            "2026-11-20T17:00:00Z",
            "b" * 64,
            ["a" * 64],
        )
    }
    instance.reconcile_snapshots()
    assert patches[0]["phase"] == "Succeeded"
    assert patches[0]["result"]["snapshot"]["artifact"]["prefix"].startswith("cluster/")
    assert instance.inflight == {}


def test_deleted_operation_does_not_permanently_occupy_a_snapshot_slot() -> None:
    instance = object.__new__(controller.Controller)
    instance.node = "workload-one"

    class Kube:
        def status(self, operation: dict, status: dict) -> None:
            raise controller.OperationGone("Operation namespace deleted")

    instance.kube = Kube()
    future: Future[dict] = Future()
    future.set_result({"artifact": {"prefix": "completed"}})
    instance.inflight = {
        "operation": (future, {"metadata": {"generation": 1}}, "start", "sandbox", [])
    }
    instance.reconcile_snapshots()
    assert not instance.inflight


def test_pause_failure_never_automatically_resumes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    instance = object.__new__(controller.Controller)
    instance.node = "workload-one"
    instance.sandbox_locks = {}
    instance.inflight = {}

    class Kube:
        def status(self, operation: dict, status: dict) -> None:
            pass

    instance.kube = Kube()
    monkeypatch.setattr(instance, "identity", lambda operation: ({}, "b" * 64, "", []))
    monkeypatch.setattr(instance, "state", lambda sandbox: "running")
    actions: list[str] = []

    def interrupted(action: str, sandbox: str) -> None:
        actions.append(action)
        raise controller.ControllerError("Runtime timed out after pausing")

    monkeypatch.setattr(instance, "runsc", interrupted)
    with pytest.raises(controller.ControllerError, match="timed out"):
        instance.process(
            {
                "metadata": {"uid": "operation", "namespace": "team-a", "generation": 1},
                "spec": {"action": "pause", "podName": "demo", "podUID": "pod"},
            },
            "cluster",
        )
    assert actions == ["pause"]


def test_snapshot_revalidates_queued_identity_and_resumes_before_upload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    instance = object.__new__(controller.Controller)
    instance.node = "workload-one"
    instance.release = "runsc version release-fixture"
    instance.sandbox_locks = {}
    monkeypatch.setattr(controller, "STATE_DIRECTORY", tmp_path)
    operation = {
        "metadata": {"uid": "operation", "name": "snapshot", "namespace": "team-a"},
        "spec": {"podName": "demo", "podUID": "pod"},
    }
    pod = {"metadata": {"uid": "pod", "name": "demo", "namespace": "team-a"}}
    sandbox = "b" * 64
    runtime = {"state": "running", "sandbox": sandbox}
    events: list[str] = []
    uploaded: dict[str, bytes] = {}
    monkeypatch.setattr(
        instance, "identity", lambda operation: (pod, runtime["sandbox"], "a" * 64, ["a" * 64])
    )
    monkeypatch.setattr(instance, "state", lambda sandbox: runtime["state"])

    def runsc(action: str, sandbox: str, directory: Path | None = None) -> None:
        events.append(action)
        if action == "snapshot":
            assert directory is not None
            for name in controller.EXPECTED_FILES:
                (directory / name).write_bytes(name.encode())
            runtime["state"] = "paused"
        else:
            runtime["state"] = "running"

    class Blob:
        endpoint = "https://fixture.blob.core.windows.net"
        container = "snapshots"

        def request(self, *args, **kwargs):
            return 404, {}, b""

        def upload(self, name: str, source: Path) -> None:
            assert runtime["state"] == "running"
            events.append(name.rsplit("/", 1)[-1])
            uploaded[name.rsplit("/", 1)[-1]] = source.read_bytes()

    instance.blob = Blob()
    monkeypatch.setattr(instance, "runsc", runsc)
    manifest = instance.snapshot(operation, pod, sandbox, "a" * 64, "cluster")
    assert events == ["snapshot", "resume", *controller.EXPECTED_FILES, "manifest.json"]
    assert set(uploaded) == {*controller.EXPECTED_FILES, "manifest.json"}
    assert json.loads(uploaded["manifest.json"]) == manifest
    for item in manifest["artifact"]["files"]:
        assert uploaded[item["name"]] == item["name"].encode()
        assert len(uploaded[item["name"]]) == item["bytes"]
        assert hashlib.sha256(uploaded[item["name"]]).hexdigest() == item["sha256"]
    assert all(len(file["sha256"]) == 64 for file in manifest["artifact"]["files"])
    assert not (tmp_path / "snapshots/operation").exists()
    runtime["state"] = "paused"
    with pytest.raises(controller.ControllerError, match="Resume the paused sandbox"):
        instance.snapshot(operation, pod, sandbox, "a" * 64, "cluster")
    assert runtime["state"] == "paused" and events.count("snapshot") == 1
    runtime["state"] = "running"
    runtime["sandbox"] = "c" * 64
    with pytest.raises(controller.ControllerError, match="changed while"):
        instance.snapshot(operation, pod, sandbox, "a" * 64, "cluster")
    assert events.count("snapshot") == 1
    directory = tmp_path / "snapshots/operation"
    directory.mkdir(parents=True)
    for name in controller.EXPECTED_FILES:
        (directory / name).write_bytes(b"old checkpoint")
    (directory / "identity.json").write_text(json.dumps({"sandboxID": "old-sandbox"}))
    with pytest.raises(controller.ControllerError, match="different sandbox instance"):
        instance.snapshot(operation, pod, sandbox, "a" * 64, "cluster")
    directory.mkdir(parents=True)
    for name in controller.EXPECTED_FILES:
        (directory / name).write_bytes(b"interrupted checkpoint")
    (directory / "identity.json").write_text(
        json.dumps(
            {
                "operationUID": "operation",
                "podUID": "pod",
                "sandboxID": sandbox,
                "containerID": "a" * 64,
            }
        )
    )
    with pytest.raises(controller.ControllerError, match="completion is unconfirmed"):
        instance.snapshot(operation, pod, sandbox, "a" * 64, "cluster")
    assert events.count("snapshot") == 1


def test_failed_upload_is_terminal_and_never_publishes_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    instance = object.__new__(controller.Controller)
    instance.node = "workload-one"
    instance.sandbox_locks = {}
    monkeypatch.setattr(controller, "STATE_DIRECTORY", tmp_path)
    patches: list[dict] = []

    class Kube:
        def status(self, operation: dict, status: dict) -> None:
            patches.append(status)

    instance.kube = Kube()
    operation = {"metadata": {"uid": "operation", "generation": 1}}
    future: Future[dict] = Future()
    directory = tmp_path / "snapshots/operation"
    directory.mkdir(parents=True)
    (directory / "checkpoint.img").write_bytes(b"sensitive")

    def failed(*args):
        raise urllib.error.URLError("upload interrupted")

    monkeypatch.setattr(instance, "_snapshot", failed)
    with pytest.raises(urllib.error.URLError) as error:
        instance.snapshot(operation, {}, "b" * 64, "a" * 64, "cluster")
    future.set_exception(error.value)
    instance.inflight = {"operation": (future, operation, "start", "b" * 64, [])}
    instance.reconcile_snapshots()
    assert patches[0]["phase"] == "Failed"
    assert "upload interrupted" in patches[0]["message"]
    assert not directory.exists()
    assert not instance.inflight


def test_sandbox_actions_cannot_overlap() -> None:
    instance = object.__new__(controller.Controller)
    instance.sandbox_locks = {}
    with instance.runtime_guard("b" * 64):
        with pytest.raises(controller.ControllerError, match="Another lifecycle"):
            with instance.runtime_guard("b" * 64):
                pytest.fail("Conflicting action acquired the sandbox")
        with instance.runtime_guard("c" * 64):
            pass


def test_kubernetes_rereads_rotated_service_account_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import io

    kube = object.__new__(controller.Kubernetes)
    kube.token_path = tmp_path / "token"
    kube.base = "https://fixture.invalid"
    kube.context = None
    tokens: list[str] = []

    def response(request, **kwargs):
        tokens.append(request.get_header("Authorization"))
        return io.BytesIO(b"{}")

    monkeypatch.setattr(controller.urllib.request, "urlopen", response)
    for token in ("first", "rotated"):
        kube.token_path.write_text(token)
        kube.pod("team-a", "demo")
    assert tokens == ["Bearer first", "Bearer rotated"]


def test_block_upload_uses_azure_commit_protocol_and_refuses_changed_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    blob = controller.BlobStore("https://fixture.blob.core.windows.net", "snapshots")
    source = tmp_path / "checkpoint.img"
    source.write_bytes(b"checkpoint contents")
    monkeypatch.setattr(controller, "BLOCK_SIZE", 4)
    blocks: dict[str, bytes] = {}
    committed: bytes | None = None

    def request(method, name, body=b"", headers=None, query=None, expected=None):
        nonlocal committed
        if method == "HEAD":
            assert committed is not None
            return (
                200,
                {
                    "content-length": str(len(committed)),
                    "content-md5": base64.b64encode(
                        hashlib.md5(committed, usedforsecurity=False).digest()
                    ).decode(),
                },
                b"",
            )
        assert query is not None and headers is not None
        assert "x-ms-blob-type" not in headers, (
            "Azure rejects Put Block List with a Blob type header"
        )
        if query["comp"] == "block":
            blocks[query["blockid"]] = body
            return 201, {}, b""
        assert headers["If-None-Match"] == "*"
        if committed is not None:
            return 412, {}, b""
        committed = b"".join(blocks[item.text] for item in controller.ElementTree.fromstring(body))
        return 201, {}, b""

    monkeypatch.setattr(blob, "request", request)
    blob.upload("owned/checkpoint.img", source)
    assert committed == source.read_bytes()
    blob.upload("owned/checkpoint.img", source)
    source.write_bytes(b"different checkpoint")
    with pytest.raises(controller.ControllerError, match="different contents"):
        blob.upload("owned/checkpoint.img", source)


def test_status_update_refreshes_version_but_refuses_a_replaced_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kube = object.__new__(controller.Kubernetes)
    operation = {
        "metadata": {
            "uid": "operation",
            "name": "pause",
            "namespace": "team-a",
            "resourceVersion": "1",
        },
        "spec": {"action": "pause"},
    }
    patches: list[dict] = []
    current = {
        "metadata": {**operation["metadata"], "resourceVersion": "2"},
        "spec": operation["spec"],
    }

    def request(method, path, body=None):
        if method == "PATCH":
            patches.append(body)
        return current

    monkeypatch.setattr(kube, "request", request)
    kube.status(operation, {"phase": "Running"})
    assert patches[0]["metadata"] == {"uid": "operation", "resourceVersion": "2"}
    current["metadata"] = {**current["metadata"], "uid": "replacement"}
    with pytest.raises(controller.ControllerError, match="replaced"):
        kube.status(operation, {"phase": "Succeeded"})
    assert len(patches) == 1


def test_operation_inventory_follows_kubernetes_continuation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kube = object.__new__(controller.Kubernetes)
    paths: list[str] = []

    def request(method, path):
        paths.append(path)
        return {
            "items": [{"metadata": {"uid": str(len(paths))}}],
            "metadata": {"continue": "page-two" if len(paths) == 1 else ""},
        }

    monkeypatch.setattr(kube, "request", request)
    assert [value["metadata"]["uid"] for value in kube.operations()] == ["1", "2"]
    assert "continue=page-two" in paths[1]


def test_runtime_observation_tracks_pause_and_resume_without_changing_pod_phase(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    instance = object.__new__(controller.Controller)
    instance.node = "workload-one"
    instance.system_namespaces = frozenset({"kube-system"})
    instance.sandbox_locks = {}
    runtime = {"state": "paused"}
    observations: list[dict] = []
    sandbox = "b" * 64
    pod = {
        "metadata": {"namespace": "team-a", "uid": "pod-uid"},
        "spec": {"runtimeClassName": "gvisor"},
        "status": {"phase": "Running"},
    }
    operation = {
        "metadata": {"namespace": "team-a", "creationTimestamp": "2026-11-21T12:00:00Z"},
        "spec": {"podUID": "pod-uid", "podName": "demo", "action": "pause"},
        "status": {"phase": "Succeeded", "nodeName": instance.node, "sandboxID": sandbox},
    }

    class Kube:
        def pods(self, node: str) -> list:
            assert node == instance.node
            return [pod]

        def observation(self, target: dict, value: dict) -> None:
            assert target is operation
            observations.append(value)

    instance.kube = Kube()
    monkeypatch.setattr(instance, "state", lambda sandbox: runtime["state"])
    monkeypatch.setattr(instance, "identity", lambda operation, **kwargs: (pod, sandbox, "", []))
    instance.observe([operation])
    assert observations[-1]["state"] == "paused"
    runtime["state"] = "running"
    instance.observe([operation])
    assert observations[-1]["state"] == "running"
    assert pod["status"]["phase"] == "Running"
    pod["metadata"]["uid"] = "replacement-pod"
    instance.observe([operation])
    assert len(observations) == 2
    pod["metadata"]["uid"] = "pod-uid"
    monkeypatch.setattr(instance, "identity", lambda operation, **kwargs: (pod, "c" * 64, "", []))
    instance.observe([operation])
    assert observations[-1]["state"] == "unknown"
    assert "replaced" in observations[-1]["message"]


def test_terminal_runtime_observation_cannot_rewrite_operation_outcome(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kube = object.__new__(controller.Kubernetes)
    current = {
        "metadata": {"uid": "op", "name": "pause", "namespace": "team-a", "resourceVersion": "5"},
        "spec": {"action": "pause"},
        "status": {"phase": "Succeeded", "result": {"state": "paused"}},
    }
    patches: list[dict] = []

    def request(method, path, body=None):
        if method == "PATCH":
            patches.append(body["status"])
        return current

    monkeypatch.setattr(kube, "request", request)
    kube.status(current, {"phase": "Failed"})
    assert not patches
    kube.observation(current, {"state": "running"})
    assert patches == [{"runtime": {"state": "running"}}]
