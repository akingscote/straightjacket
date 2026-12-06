import copy
from concurrent.futures import ThreadPoolExecutor
from threading import Event, Lock

import pytest

from straightjacket_sandbox_controller import controller


@pytest.fixture
def worker(tmp_path, monkeypatch):
    instance = object.__new__(controller.Controller)
    instance.node = "workload-one"
    instance.control_workers = ThreadPoolExecutor(max_workers=controller.MAX_CONTROL_WORKERS)
    instance.control_inflight = {}
    instance.sandbox_locks = {}
    failures = []

    class Kube:
        def status(self, operation, status):
            failures.append((operation["metadata"]["uid"], status))

    instance.kube = Kube()
    monkeypatch.setattr(controller, "STATE_DIRECTORY", tmp_path)
    try:
        yield instance, failures
    finally:
        instance.control_workers.shutdown(wait=True, cancel_futures=True)


def operation(uid, sandbox):
    return {
        "metadata": {"uid": uid, "namespace": "demo"},
        "spec": {"action": "pause", "podUID": uid, "podName": uid},
        "sandbox": sandbox,
    }


def test_distinct_sandboxes_overlap_but_same_sandbox_keeps_its_fence(worker, monkeypatch):
    instance, failures = worker
    entered, release = Event(), Event()
    lock = Lock()
    active = set()

    def process(value, cluster):
        value["status"] = {"phase": "Running"}
        with instance.runtime_guard(value["sandbox"]):
            with lock:
                active.add(value["metadata"]["uid"])
                if len(active) == 2:
                    entered.set()
            if not release.wait(5):
                raise RuntimeError("test release timed out")

    monkeypatch.setattr(instance, "process", process)
    first, second = operation("first", "a" * 64), operation("second", "b" * 64)
    try:
        assert instance.queue_control(first, "cluster")
        assert instance.queue_control(second, "cluster")
        assert entered.wait(3), "independent sandbox controls were serialized"
        assert not instance.queue_control(first, "cluster"), "duplicate operation queued"
        assert instance.queue_control(operation("same-sandbox", "a" * 64), "cluster")
        instance.control_inflight["same-sandbox"].result(timeout=3)
        assert "same-sandbox" not in active
        assert not failures
    finally:
        release.set()
    for future in instance.control_inflight.values():
        future.result(timeout=3)
    instance.reconcile_controls()
    assert not instance.control_inflight
    assert "status" not in first, "worker mutated shared inventory object"


def test_worker_capacity_and_failures_are_explicit_without_resume(worker, monkeypatch):
    instance, failures = worker
    release = Event()
    actions = []

    def process(value, cluster):
        actions.append(value["spec"]["action"])
        if not release.wait(5):
            raise RuntimeError("test release timed out")
        raise controller.ControllerError("native action failed; ownership uncertain")

    monkeypatch.setattr(instance, "process", process)
    try:
        for index in range(controller.MAX_CONTROL_WORKERS):
            assert instance.queue_control(operation(str(index), "a" * 64), "cluster")
        assert not instance.queue_control(operation("overflow", "b" * 64), "cluster")
        invalid = copy.deepcopy(operation("snapshot", "b" * 64))
        invalid["spec"]["action"] = "snapshot"
        with pytest.raises(controller.ControllerError, match="Only pause/resume"):
            instance.queue_control(invalid, "cluster")
    finally:
        release.set()
    for future in instance.control_inflight.values():
        future.result(timeout=3)
    instance.reconcile_controls()
    assert len(failures) == controller.MAX_CONTROL_WORKERS
    assert all(status["phase"] == "Failed" for _, status in failures)
    assert set(actions) == {"pause"}
    assert not instance.control_inflight
