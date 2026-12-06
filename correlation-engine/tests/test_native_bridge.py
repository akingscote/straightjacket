import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import ACTOR
from straightjacket_telemetry.session import Observation
from test_bridge import receipt

from straightjacket_engine.bridge import batch_for
from straightjacket_engine.models import NATIVE_SOURCES, normalize
from straightjacket_engine.native_bridge import Journal, container_logs, guest, run_native_bridge
from straightjacket_engine.store import Store

TARGET = {"namespace": "sample", "pod": "demo", "pod_uid": "pod-test"}
EVENT = {
    "kind": "guest-syscall",
    "origin": {"stream_id": "session-one", "agent_epoch": "agent-one", "sequence": 1},
    "targets": [TARGET],
}


def journal(path: Path, **options) -> Journal:
    return Journal(path, "broker-test", "cluster-test", "broker-test", [TARGET], **options)


def test_native_pending_batch_and_positions_survive_restart(tmp_path: Path) -> None:
    state = journal(tmp_path)
    state.append("activity", EVENT, "native-one")
    pending = state.batch("activity")
    assert pending is not None
    with pytest.raises(RuntimeError, match="Another native bridge"):
        journal(tmp_path)
    state.close()
    recovered = journal(tmp_path)
    try:
        assert recovered.batch("activity") == pending
        recovered.append("activity", EVENT, "native-one")
        with pytest.raises(ValueError, match="conflicting content"):
            recovered.append("activity", EVENT | {"unexpected": True}, "native-one")
        with pytest.raises(ValueError, match="acknowledgement"):
            recovered.accepted(pending, receipt(pending) | {"sequence": "2"})
        assert recovered.cursors.sequence("activity") == "0"
        recovered.accepted(pending, receipt(pending))
        recovered.append("activity", EVENT, "native-one")
        assert recovered.batch("activity") is None
        assert recovered.cursors.sequence("activity") == "1"
    finally:
        recovered.close()
    with pytest.raises(ValueError, match="different Pod instances"):
        Journal(
            tmp_path,
            "broker-test",
            "cluster-test",
            "broker-test",
            [TARGET | {"pod_uid": "replacement"}],
        )


def test_full_journal_retains_unacknowledged_work(tmp_path: Path) -> None:
    state = journal(tmp_path, max_records=1)
    try:
        state.append("activity", EVENT)
        with pytest.raises(RuntimeError, match="budget exhausted"):
            state.append("activity", EVENT)
        pending = state.batch("activity")
        assert pending is not None and len(pending.records) == 1
        assert state.cursors.sequence("activity") == "0"
    finally:
        state.close()


def test_drain_delivers_pending_evidence_without_the_original_workload_cluster(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = journal(tmp_path)
    state.append("activity", EVENT, "native-one")
    pending = state.batch("activity")
    state.close()
    received = []

    class Kube:
        def __init__(self, binary, context, kubeconfig):
            assert context == "engine"
            self.cluster_uid = "engine-test"

        async def connect(self):
            pass

    class Endpoint:
        def __init__(self, *args):
            pass

        async def submit(self, value):
            received.append(value)
            return receipt(value)

        async def close(self):
            pass

    async def binary():
        return "unused"

    monkeypatch.setattr("straightjacket_engine.native_bridge.Kubernetes", Kube)
    monkeypatch.setattr("straightjacket_engine.native_bridge.Endpoint", Endpoint)
    monkeypatch.setattr("straightjacket_engine.native_bridge.kubectl", binary)
    asyncio.run(
        run_native_bridge(
            context="unavailable-workload",
            kubeconfig=None,
            cluster_uid="cluster-test",
            engine_context="engine",
            engine_kubeconfig=None,
            engine_cluster_uid="engine-test",
            broker_id="broker-test",
            producer="broker-test",
            state=tmp_path,
            url="https://127.0.0.1:18443",
            ca=tmp_path / "fake-ca",
            targets=[TARGET],
            duration=1,
            drain_only=True,
        )
    )
    assert received == [pending]
    recovered = journal(tmp_path)
    try:
        assert recovered.batch("activity") is None
        assert recovered.cursors.sequence("activity") == "1"
    finally:
        recovered.close()


@pytest.mark.parametrize(
    "source,signal",
    [
        ("activity", "guest_syscall"),
        ("runtime", "runtime_diagnostic"),
        ("tetragon", "log"),
        ("application", "log"),
    ],
)
def test_native_sources_reach_durable_outbox_without_network_misattribution(
    store: Store,
    source: str,
    signal: str,
) -> None:
    value = batch_for(
        {
            "schema_version": 1,
            "broker_id": "broker-test",
            "cluster_uid": "cluster-test",
            "source": source,
            "sequence": "1",
            "event": EVENT,
        },
        "broker-test",
        "0",
    )
    store.ingest(value, ACTOR)
    assert store.ingest(value, ACTOR)["sequence"] == "1"
    with store.connect() as db:
        event = db.execute("SELECT data FROM outbox").fetchone()["data"]
        assert event["signal"] == signal
        assert event["source_position"]["kind"] == "adapter"
        assert event["source_position"]["native"] == EVENT["origin"]
        assert event["capture_id"] == "session-one"
        assert event["agent_epoch"] == "agent-one"
        assert event["source_position"]["adapter_epoch"] is None
        assert "verdict" not in event["facts"]
        assert event["entities"][0]["pod_uid"] == "pod-test"


def test_loss_is_retained_and_not_confused_with_journal_position(tmp_path: Path) -> None:
    state = journal(tmp_path)
    try:
        for source in NATIVE_SOURCES:
            state.append(
                source,
                {
                    "kind": "replay-loss",
                    "origin": {"sequence": None, "stream_id": "capture"},
                    "count": 12,
                    "through_sequence": 400,
                },
            )
            pending = state.batch(source)
            assert pending is not None
            assert pending.last_sequence == "1"
            event = normalize(pending.records[0], "live", "reference")
            assert event["signal"] == "coverage"
            assert event["facts"]["count"] == 12
            assert event["completeness"]["state"] == "partial"
    finally:
        state.close()


def test_sdk_membership_cleanup_and_native_provenance(tmp_path: Path) -> None:
    class Session:
        snapshot = {"policy": {"revision": "installed"}}
        closed = False

        async def open(self):
            return self.snapshot

        async def close(self):
            self.closed = True

        async def events(self):
            yield Observation(
                {"kind": "guest-syscall", "sysno": 42},
                7,
                "2026-01-01T00:00:00Z",
                "capture-id",
                "node-epoch",
            )

    session = Session()

    class Kube:
        cluster_uid = "cluster-test"

        async def session(self, *args, **kwargs):
            return session

    state = journal(tmp_path)
    try:
        with pytest.raises(RuntimeError, match="capture ended"):
            asyncio.run(guest(Kube(), state, "fake-context", TARGET, "activity"))
        assert session.closed
        pending = state.batch("activity")
        assert pending is not None
        origin = pending.records[0].event["origin"]
        assert origin["sequence"] == 7
        assert origin["stream_id"] == "capture-id"
        assert origin["agent_epoch"] == "node-epoch"
        assert pending.records[0].event["capture_policy"] == {"revision": "installed"}
        canonical = normalize(pending.records[0], "live", "reference")
        assert "details" not in canonical["source_position"]["native"]
        assert canonical["facts"]["origin"]["details"]["sysno"] == 42
    finally:
        state.close()


@pytest.mark.parametrize("replaced", [False, True])
def test_tetragon_reconnect_is_bounded_deduplicated_and_never_takes_over_a_replacement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    replaced: bool,
) -> None:
    pod = {
        "metadata": {"namespace": "kube-system", "name": "tetragon-test", "uid": "host-agent"},
        "spec": {"nodeName": "node-one"},
        "status": {
            "containerStatuses": [
                {
                    "name": "export-stdout",
                    "containerID": "containerd://" + "a" * 64,
                    "restartCount": 0,
                    "state": {"running": {}},
                }
            ]
        },
    }

    async def raw(path):
        return pod

    async def check():
        return None

    calls = []

    async def logs(arguments):
        calls.append(arguments)
        if len(calls) == 1:
            assert "tailLines=0" in arguments[-1]
        else:
            assert "sinceTime=" in arguments[-1] and "tailLines=" not in arguments[-1]
        yield b'2026-01-01T00:00:00Z {"process_exec":{"process":{"pid":123}}}\n'
        yield b'2026-01-01T00:00:00Z {"process_exec":{"process":{"pid":123}}}\n'
        if replaced:
            pod["metadata"]["uid"] = "replacement-agent"

    monkeypatch.setattr("straightjacket_engine.native_bridge.lines", logs)
    kube = SimpleNamespace(base=["unused"], raw=raw, check_identity=check)
    state = journal(tmp_path)
    try:
        with pytest.raises(ExceptionGroup) as error:
            asyncio.run(container_logs(kube, state, pod, "export-stdout", "tetragon"))
        assert ("identity changed" if replaced else "reconnect budget") in str(
            error.value.exceptions[0]
        )
        pending = state.batch("tetragon")
        assert pending is not None
        event = pending.records[1].event
        assert event["origin"]["node"] == "node-one"
        assert event["details"]["process_exec"]["process"]["pid"] == 123
        assert event["targets"] == []
        assert len(calls) == (1 if replaced else 4)
        assert sum(r.event["kind"] == "tetragon-event" for r in pending.records) == 2
        assert sum(r.event["kind"] == "gap" for r in pending.records) == (0 if replaced else 3)
    finally:
        state.close()


@pytest.mark.parametrize("fail", [False, True])
@pytest.mark.parametrize("requested_stop", [False, True])
def test_bounded_run_drains_or_preserves_pending_input_and_closes_every_consumer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail: bool, requested_stop: bool
) -> None:
    closed = []
    received = []
    attached = set()
    stop = asyncio.Event()
    workload = {
        "metadata": {"namespace": "sample", "name": "demo", "uid": "pod-test"},
        "spec": {"nodeName": "node-one", "containers": [{"name": "ubuntu"}]},
    }
    host = {
        "metadata": {
            "namespace": "kube-system",
            "name": "tetragon-one",
            "uid": "host-agent",
            "ownerReferences": [{"kind": "DaemonSet", "uid": "daemon-one"}],
        },
        "spec": {"nodeName": "node-one"},
        "status": {
            "containerStatuses": [
                {
                    "name": "export-stdout",
                    "containerID": "containerd://" + "a" * 64,
                    "restartCount": 0,
                    "state": {"running": {}},
                }
            ]
        },
    }

    class Kube:
        def __init__(self, binary, context, kubeconfig):
            self.cluster_uid = "engine-test" if context == "engine" else "cluster-test"

        async def connect(self):
            pass

        async def target(self, *args):
            return {}

        async def raw(self, path):
            if "/daemonsets/" in path:
                return {"metadata": {"uid": "daemon-one"}, "status": {"desiredNumberScheduled": 1}}
            if path.startswith("/api/v1/namespaces/kube-system/pods?"):
                return {"items": [host]}
            return workload

    class Endpoint:
        def __init__(self, *args):
            pass

        async def submit(self, batch):
            received.append(batch)
            if fail:
                await asyncio.Event().wait()
            return receipt(batch)

        async def close(self):
            closed.append("endpoint")

    async def binary():
        return "unused"

    async def collect(kube, state, *args):
        source = args[-1]
        try:
            state.append(source, {"kind": "coverage", "origin": {"attached": source}})
            attached.add(source)
            if requested_stop and attached == set(NATIVE_SOURCES):
                stop.set()
            await asyncio.sleep(0)
            if fail and source == "activity":
                raise RuntimeError("native policy changed")
            await asyncio.Event().wait()
        finally:
            closed.append(source)

    monkeypatch.setattr("straightjacket_engine.native_bridge.Kubernetes", Kube)
    monkeypatch.setattr("straightjacket_engine.native_bridge.Endpoint", Endpoint)
    monkeypatch.setattr("straightjacket_engine.native_bridge.kubectl", binary)
    monkeypatch.setattr("straightjacket_engine.native_bridge.guest", collect)
    monkeypatch.setattr("straightjacket_engine.native_bridge.container_logs", collect)
    operation = run_native_bridge(
        context="workload",
        kubeconfig=None,
        cluster_uid="cluster-test",
        engine_context="engine",
        engine_kubeconfig=None,
        engine_cluster_uid="engine-test",
        broker_id="broker-test",
        producer="broker-test",
        state=tmp_path,
        url="https://127.0.0.1:18443",
        ca=tmp_path / "fake-ca",
        targets=[TARGET],
        duration=900 if requested_stop else 1,
        stop_event=stop if requested_stop else None,
    )
    if fail:
        with pytest.raises(ExceptionGroup):
            asyncio.run(asyncio.wait_for(operation, timeout=3))
    else:
        asyncio.run(asyncio.wait_for(operation, timeout=3))
    assert set(closed) == {*NATIVE_SOURCES, "endpoint"}
    reopened = journal(tmp_path)
    try:
        if not fail:
            assert all(reopened.batch(source) is None for source in NATIVE_SOURCES)
            assert all(
                any(
                    record.event.get("reason") == "bounded-consumer-stopped"
                    for batch in received
                    if batch.source == source
                    for record in batch.records
                )
                for source in NATIVE_SOURCES
            )
        else:
            assert any(reopened.batch(source) is not None for source in NATIVE_SOURCES)
    finally:
        reopened.close()


def test_native_sources_progress_independently_without_reordering_their_cursors(
    tmp_path: Path,
) -> None:
    from straightjacket_engine.native_bridge import deliver

    state = journal(tmp_path)
    for source in NATIVE_SOURCES:
        for _ in range(65 if source == "activity" else 1):
            state.append(source, {"kind": "health", "origin": {}})
    completed = set()
    sequences = []

    async def run():
        others = asyncio.Event()
        finished = asyncio.Event()
        finished.set()

        class Endpoint:
            async def submit(self, batch):
                if batch.source == "activity":
                    await others.wait()
                    sequences.append((batch.previous_sequence, batch.last_sequence))
                else:
                    completed.add(batch.source)
                    if completed == set(NATIVE_SOURCES) - {"activity"}:
                        others.set()
                return receipt(batch)

        await asyncio.wait_for(deliver(state, Endpoint(), finished), timeout=2)

    try:
        asyncio.run(run())
        assert sequences == [("0", "64"), ("64", "65")]
        assert all(state.batch(source) is None for source in NATIVE_SOURCES)
    finally:
        state.close()
