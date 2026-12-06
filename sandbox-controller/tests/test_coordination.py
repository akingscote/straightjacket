import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest
from test_admission import CONSUMER_A, CONSUMER_B, admitted

from straightjacket_sandbox_controller import controller

SANDBOX = "b" * 64


class API:
    def __init__(self) -> None:
        self.ledger: dict | None = None
        self.fail_write = False

    def control(self, namespace: str, pod_uid: str) -> dict | None:
        return copy.deepcopy(self.ledger)

    def create_control(self, operation: dict) -> dict:
        self.ledger = {
            "metadata": {
                "uid": "control-one",
                "name": "pod-pod-one",
                "namespace": "workloads",
                "resourceVersion": "1",
            },
            "spec": {"podName": "demo", "podUID": "pod-one"},
        }
        return copy.deepcopy(self.ledger)

    def control_status(self, control: dict, status: dict) -> dict:
        if self.fail_write:
            raise controller.KubernetesError("CAS write unavailable", 503)
        assert self.ledger is not None
        if control["metadata"]["resourceVersion"] != self.ledger["metadata"]["resourceVersion"]:
            raise controller.KubernetesError("CAS conflict", 409)
        self.ledger["status"] = copy.deepcopy(status)
        self.ledger["metadata"]["resourceVersion"] = str(
            int(self.ledger["metadata"]["resourceVersion"]) + 1
        )
        return copy.deepcopy(self.ledger)

    def status(self, operation: dict, status: dict) -> None:
        operation.setdefault("status", {}).update(copy.deepcopy(status))


@pytest.fixture
def agent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(controller, "STATE_DIRECTORY", tmp_path)
    instance = object.__new__(controller.Controller)
    instance.kube = API()
    instance.node = "workload-one"
    instance.coordination_enabled = True
    instance.controller_epoch = "epoch-one"
    instance.sandbox_locks = {}
    instance.inflight = {}
    instance.system_namespaces = frozenset({"kube-system"})
    instance.runtime = "running"
    instance.actions = []
    monkeypatch.setattr(instance, "state", lambda sandbox: instance.runtime)
    monkeypatch.setattr(
        instance, "identity", lambda operation, **kwargs: ({}, SANDBOX, "a" * 64, [])
    )

    def native(action, sandbox, *args):
        assert instance.kube.ledger["status"]["pendingAction"], (
            "Native write preceded durable intent"
        )
        instance.actions.append(action)
        instance.runtime = "paused" if action == "pause" else "running"

    monkeypatch.setattr(instance, "runsc", native)
    with instance.runtime_guard(SANDBOX):
        instance.control_for(manual("enroll", "pause"), SANDBOX)
    return instance


def manual(uid: str, action: str) -> dict:
    return {
        "metadata": {"uid": uid, "name": uid, "namespace": "workloads", "generation": 1},
        "spec": {"podName": "demo", "podUID": "pod-one", "action": action},
    }


def coordinated(agent, uid="pause-one", action="pause", *, actor=CONSUMER_A, release=None) -> dict:
    value = manual(uid, action)
    ledger = agent.kube.ledger
    value["spec"]["coordination"] = {
        "protocolVersion": 1,
        "controlUID": ledger["metadata"]["uid"],
        "bindingGeneration": ledger["status"]["bindingGeneration"],
        "expectedRevision": ledger["status"]["revision"],
        "decisionID": uid,
        "incidentID": "incident-one",
        "requestedBy": actor,
    }
    if release is not None:
        value["spec"]["coordination"]["releaseHoldID"] = release
    return value


def test_persisted_hold_precedes_native_pause_and_duplicate_decision_is_idempotent(agent):
    value = coordinated(agent)
    agent.process(value, "cluster")
    assert value["status"]["effect"] == "hold-acquired"
    assert value["status"]["holdID"] == value["metadata"]["uid"]
    ledger = agent.kube.ledger
    assert ledger["status"]["holds"][0]["state"] == "active"
    assert ledger["status"]["revision"] == 3
    duplicate = copy.deepcopy(value)
    duplicate.pop("status")
    duplicate["metadata"]["uid"] = "duplicate-operation"
    duplicate["metadata"]["name"] = "duplicate-operation"
    agent.process(duplicate, "cluster")
    assert duplicate["status"]["holdID"] == "pause-one"
    assert agent.actions == ["pause"]
    assert agent.kube.ledger["status"]["revision"] == 3
    duplicate.pop("status")
    duplicate["spec"]["action"] = "resume"
    duplicate["spec"]["coordination"]["releaseHoldID"] = "pause-one"
    with pytest.raises(controller.ControllerError, match="different request"):
        agent.process(duplicate, "cluster")


def test_two_consumers_share_a_decision_id_but_can_release_only_their_own_holds(agent):
    for uid, actor in (("first", CONSUMER_A), ("second", CONSUMER_B)):
        operation = coordinated(agent, uid, actor=actor)
        operation["spec"]["coordination"]["decisionID"] = "shared-decision-id"
        assert admitted(actor, "sandboxoperations", "CREATE", operation)
        agent.process(operation, "cluster")
        assert operation["status"]["holdID"] == uid
    assert {
        (hold["id"], hold["requestedBy"], hold["decisionID"])
        for hold in agent.kube.ledger["status"]["holds"]
    } == {
        ("first", CONSUMER_A, "shared-decision-id"),
        ("second", CONSUMER_B, "shared-decision-id"),
    }
    for actor, other_hold in ((CONSUMER_A, "second"), (CONSUMER_B, "first")):
        operation = coordinated(agent, "steal", "resume", actor=actor, release=other_hold)
        assert admitted(actor, "sandboxoperations", "CREATE", operation)
        with pytest.raises(controller.ControllerError, match="another actor"):
            agent.process(operation, "cluster")
    release = coordinated(agent, "release-first", "resume", release="first")
    agent.process(release, "cluster")
    assert release["status"]["effect"] == "hold-released-still-paused"
    assert release["status"]["runtime"]["state"] == "paused"
    assert agent.actions == ["pause"]
    final = coordinated(agent, "release-second", "resume", actor=CONSUMER_B, release="second")
    agent.process(final, "cluster")
    assert final["status"]["effect"] == "resumed"
    assert final["status"]["runtime"]["state"] == "running"
    assert agent.actions == ["pause", "resume"]


@pytest.mark.parametrize("actor", [CONSUMER_A, CONSUMER_B])
def test_manual_holds_are_not_consumer_releasable_and_legacy_resume_cannot_bypass(agent, actor):
    agent.process(manual("manual-pause", "pause"), "cluster")
    agent.process(coordinated(agent, actor=actor), "cluster")
    with pytest.raises(controller.ControllerError, match="Protected pause holds"):
        agent.process(manual("manual-resume", "resume"), "cluster")
    with pytest.raises(controller.ControllerError, match="another actor"):
        agent.process(
            coordinated(agent, "steal-manual", "resume", actor=actor, release="manual-pause"),
            "cluster",
        )
    release = coordinated(agent, "release", "resume", actor=actor, release="pause-one")
    agent.process(release, "cluster")
    assert release["status"]["effect"] == "hold-released-still-paused"
    assert agent.kube.ledger["status"]["holds"][0]["id"] == "manual-pause"
    agent.process(manual("manual-resume-two", "resume"), "cluster")
    assert not agent.kube.ledger["status"]["holds"]
    assert agent.actions == ["pause", "resume"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("protocolVersion", 2),
        ("controlUID", "replaced"),
        ("bindingGeneration", 2),
        ("expectedRevision", 0),
    ],
)
def test_stale_protocol_and_identity_cannot_issue_native_actions(agent, field, value):
    operation = coordinated(agent)
    operation["spec"]["coordination"][field] = value
    with pytest.raises(controller.ControllerError, match="protocol|binding|revision"):
        agent.process(operation, "cluster")
    assert not agent.actions


def test_failed_api_commit_never_issues_native_pause(agent):
    operation = coordinated(agent)
    original = agent.kube.control_status

    def fail_intent(control, status):
        if status.get("pendingAction"):
            raise controller.KubernetesError("CAS conflict", 409)
        return original(control, status)

    agent.kube.control_status = fail_intent
    with pytest.raises(controller.KubernetesError, match="CAS conflict"):
        agent.process(operation, "cluster")
    assert not agent.actions
    assert not agent.kube.ledger["status"]["holds"]


def test_native_failure_is_unknown_retains_hold_and_never_resumes(agent, monkeypatch):
    def uncertain(action, sandbox):
        agent.actions.append(action)
        agent.runtime = "paused"
        raise controller.ControllerError("Native timeout")

    monkeypatch.setattr(agent, "runsc", uncertain)
    operation = coordinated(agent)
    with pytest.raises(controller.ControllerError, match="Native timeout"):
        agent.process(operation, "cluster")
    ledger = agent.kube.ledger["status"]
    assert ledger["holds"][0]["state"] == "unknown"
    assert ledger["runtime"]["state"] == "unknown"
    assert ledger["ownership"] == "unknown"
    with pytest.raises(controller.ControllerError, match="unknown"):
        agent.process(manual("resume", "resume"), "cluster")
    assert agent.actions == ["pause"]


@pytest.mark.parametrize(
    "action,after_native", [("pause", False), ("pause", True), ("resume", False), ("resume", True)]
)
def test_crash_recovery_reconciles_pause_but_never_initiates_resume(
    agent, monkeypatch, action, after_native
):
    if action == "resume":
        agent.process(coordinated(agent), "cluster")
    operation = coordinated(
        agent, "interrupted", action, release="pause-one" if action == "resume" else None
    )
    native = agent.runsc

    class PowerLoss(BaseException):
        pass

    def crash(action, sandbox):
        if after_native:
            native(action, sandbox)
        raise PowerLoss()

    monkeypatch.setattr(agent, "runsc", crash)
    with pytest.raises(PowerLoss):
        agent.process(operation, "cluster")
    assert agent.kube.ledger["status"]["pendingAction"]
    agent.controller_epoch = "restarted"
    monkeypatch.setattr(agent, "runsc", native)
    before = len(agent.actions)
    with agent.runtime_guard(SANDBOX):
        ledger = agent.control_for(operation, SANDBOX)
        agent.recover_control(operation, ledger)
    if action == "pause":
        assert agent.kube.ledger["status"]["holds"][0]["state"] == "active"
        assert agent.runtime == "paused"
    elif after_native:
        assert not agent.kube.ledger["status"]["holds"]
        assert agent.runtime == "running"
    else:
        assert agent.kube.ledger["status"]["ownership"] == "unknown"
        assert agent.runtime == "paused"
    if action == "resume" or after_native:
        assert len(agent.actions) == before


def test_lost_ledger_and_external_pause_never_grant_resume_authority(agent):
    agent.process(coordinated(agent), "cluster")
    agent.kube.ledger = None
    with pytest.raises(controller.ControllerError, match="absent"):
        agent.process(
            {
                **manual("retry", "resume"),
                "spec": {
                    **manual("retry", "resume")["spec"],
                    "coordination": {"protocolVersion": 1},
                },
            },
            "cluster",
        )
    with pytest.raises(controller.ControllerError, match="unknown"):
        agent.process(manual("legacy", "resume"), "cluster")
    assert agent.kube.ledger["status"]["holds"][0]["kind"] == "unknown"
    assert agent.actions == ["pause"]


def test_external_pause_and_replacement_runtime_are_unknown(agent):
    agent.runtime = "paused"
    with pytest.raises(controller.ControllerError, match="unknown"):
        agent.process(manual("resume-external", "resume"), "cluster")
    assert not agent.actions
    with (
        agent.runtime_guard("c" * 64),
        pytest.raises(controller.ControllerError, match="fresh enrollment"),
    ):
        agent.control_for(manual("replacement", "pause"), "c" * 64)
    assert agent.kube.ledger["status"]["sandboxID"] == SANDBOX


def test_snapshot_refuses_protected_holds_even_if_runtime_unexpectedly_runs(agent):
    agent.process(coordinated(agent), "cluster")
    agent.runtime = "running"
    with (
        agent.runtime_guard(SANDBOX),
        pytest.raises(controller.ControllerError, match="Snapshot cannot bypass"),
    ):
        agent.snapshot_intent(manual("snapshot", "snapshot"), SANDBOX)
    assert agent.actions == ["pause"]


def test_native_fence_excludes_separate_process_and_native_children_inherit_it(agent):
    code = """
import sys
from pathlib import Path
from straightjacket_sandbox_controller import controller as c
c.STATE_DIRECTORY = Path(sys.argv[1])
a = object.__new__(c.Controller)
a.sandbox_locks = {}
try:
    with a.runtime_guard(sys.argv[2]):
        pass
except c.ControllerBusy:
    sys.exit(37)
"""
    with agent.runtime_guard(SANDBOX):
        assert controller.NATIVE_LOCK.descriptors
        result = subprocess.run(
            [sys.executable, "-c", code, str(controller.STATE_DIRECTORY), SANDBOX],
            check=False,
            capture_output=True,
        )
        assert result.returncode == 37, result.stderr.decode()
    result = subprocess.run(
        [sys.executable, "-c", code, str(controller.STATE_DIRECTORY), SANDBOX],
        check=False,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode()


def test_native_child_retains_fence_after_controller_closes_its_descriptor(agent):
    child = None
    try:
        with agent.runtime_guard(SANDBOX):
            child = subprocess.Popen(
                [sys.executable, "-c", "import time; print('ready', flush=True); time.sleep(30)"],
                pass_fds=controller.NATIVE_LOCK.descriptors,
                stdout=subprocess.PIPE,
                text=True,
            )
            assert child.stdout.readline().strip() == "ready"
        with pytest.raises(controller.ControllerBusy, match="Another node controller"):
            with agent.runtime_guard(SANDBOX):
                pytest.fail("A surviving native command lost the process fence")
    finally:
        if child is not None:
            child.terminate()
            child.wait(timeout=5)
            child.stdout.close()
    with agent.runtime_guard(SANDBOX):
        pass


def test_snapshot_directory_and_upload_are_fenced_between_controller_instances(agent, monkeypatch):
    other = object.__new__(controller.Controller)
    other.sandbox_locks = {}
    operation = manual("snapshot-one", "snapshot")
    directory = controller.STATE_DIRECTORY / "snapshots/snapshot-one"

    def snapshot(*args):
        directory.mkdir(parents=True)
        checkpoint = directory / "checkpoint.img"
        checkpoint.write_bytes(b"owned checkpoint")
        with pytest.raises(controller.ControllerBusy):
            other.snapshot(operation, {}, SANDBOX, "a" * 64, "cluster")
        assert checkpoint.read_bytes() == b"owned checkpoint"
        return {"artifact": "owned"}

    monkeypatch.setattr(agent, "_snapshot", snapshot)
    assert agent.snapshot(operation, {}, SANDBOX, "a" * 64, "cluster") == {"artifact": "owned"}


def test_resume_failure_retains_unresolved_hold_without_restart_retry(agent, monkeypatch):
    agent.process(coordinated(agent), "cluster")
    request = coordinated(agent, "release", "resume", release="pause-one")

    def fail(action, sandbox):
        agent.actions.append(action)
        raise controller.ControllerError("Resume RPC timed out")

    monkeypatch.setattr(agent, "runsc", fail)
    with pytest.raises(controller.ControllerError, match="timed out"):
        agent.process(request, "cluster")
    assert agent.kube.ledger["status"]["holds"][0]["state"] == "unknown"
    assert request["status"]["effect"] == "unknown"
    with agent.runtime_guard(SANDBOX):
        agent.recover_control(request, agent.kube.ledger)
    assert agent.actions == ["pause", "resume"]
    assert agent.kube.ledger["status"]["ownership"] == "unknown"
    assert agent.kube.ledger["status"]["pendingAction"]["state"] == "unknown"


def test_snapshot_crash_fence_prevents_later_actions_and_no_restart_auto_resume(agent):
    with agent.runtime_guard(SANDBOX):
        agent.snapshot_intent(manual("snapshot", "snapshot"), SANDBOX)
    agent.runtime = "paused"
    with agent.runtime_guard(SANDBOX):
        agent.recover_control(manual("snapshot", "snapshot"), agent.kube.ledger)
    assert agent.kube.ledger["status"]["ownership"] == "unknown"
    assert agent.kube.ledger["status"]["pendingAction"]["action"] == "snapshot"
    with pytest.raises(controller.ControllerError, match="unknown"):
        agent.process(manual("resume", "resume"), "cluster")
    assert not agent.actions


def test_decision_limit_reserves_capacity_to_release_existing_holds(agent):
    agent.process(coordinated(agent), "cluster")
    receipt = agent.kube.ledger["status"]["decisions"][0]
    agent.kube.ledger["status"]["decisions"].extend(
        {**receipt, "decisionID": f"history-{index}"} for index in range(254)
    )
    with pytest.raises(controller.ControllerError, match="reserved"):
        agent.process(coordinated(agent, "another-pause"), "cluster")
    release = coordinated(agent, "release", "resume", release="pause-one")
    agent.process(release, "cluster")
    assert release["status"]["effect"] == "resumed"
    assert len(agent.kube.ledger["status"]["decisions"]) == 256
    assert not agent.kube.ledger["status"]["holds"]
    assert agent.actions == ["pause", "resume"]


@pytest.mark.parametrize("protected", [False, True])
def test_only_absent_fully_released_bindings_are_garbage_collected(agent, monkeypatch, protected):
    if protected:
        agent.process(coordinated(agent), "cluster")
    deleted = []
    monkeypatch.setattr(
        agent.kube, "items", lambda path: [copy.deepcopy(agent.kube.ledger)], raising=False
    )
    monkeypatch.setattr(
        agent.kube,
        "pod",
        lambda namespace, name: {"metadata": {"uid": "replacement"}},
        raising=False,
    )
    monkeypatch.setattr(
        agent.kube, "delete_control", lambda value: deleted.append(value), raising=False
    )
    agent.prune_unheld_controls()
    assert bool(deleted) is not protected
    assert not agent.actions if not protected else agent.actions == ["pause"]


def test_kubernetes_control_status_uses_uid_and_resource_version_preconditions(monkeypatch):
    kube = object.__new__(controller.Kubernetes)
    calls = []
    monkeypatch.setattr(kube, "request", lambda *args: calls.append(args) or {})
    kube.control_status(
        {
            "metadata": {
                "uid": "ledger",
                "name": "pod-pod",
                "namespace": "workloads",
                "resourceVersion": "7",
            },
            "spec": {"podUID": "pod", "podName": "demo"},
        },
        {"revision": 4},
    )
    method, path, body = calls[0]
    assert method == "PUT" and path.endswith("/sandboxcontrols/pod-pod/status")
    assert body["metadata"]["resourceVersion"] == "7"
    assert body["metadata"]["uid"] == "ledger"
    assert json.dumps(body)


def test_protocol_disabled_never_silently_executes_a_coordinated_request(agent):
    operation = coordinated(agent)
    agent.coordination_enabled = False
    with pytest.raises(controller.ControllerError, match="does not support"):
        agent.process(operation, "cluster")
    assert not agent.actions
