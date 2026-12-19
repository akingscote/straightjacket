import asyncio
import json
import sqlite3
from types import SimpleNamespace

import pytest

from straightjacket_telemetry.network_broker import Broker
from straightjacket_telemetry.network_store import Store
from straightjacket_telemetry.subscriptions import Selector, coverage

pytest.importorskip("confluent_kafka")

from straightjacket_telemetry import signal_export as export  # noqa: E402

CID = "1" * 64
SANDBOX = "2" * 64
POD = {
    "metadata": {"namespace": "team", "name": "worker", "uid": "original"},
    "spec": {"nodeName": "node"},
    "status": {
        "containerStatuses": [
            {"name": "agent", "state": {"running": {}}, "containerID": "containerd://" + CID},
            {"name": "helper", "state": {"running": {}}, "containerID": "containerd://" + "a" * 64},
        ]
    },
}


def test_export_network_commits_position_only_after_receipt_and_reports_gaps(tmp_path, monkeypatch):
    async def run():
        store = Store(tmp_path / "broker", "lab", record_limit=2, reserve=0)
        broker = Broker(store)
        await broker.start()
        monkeypatch.setattr(export, "default_directory", lambda _: store.directory)
        args = SimpleNamespace(
            state=tmp_path / "state",
            cluster_uid="lab",
            broker_id=store.broker_id,
            kafka_cluster_id="signals",
            topic_id="topic",
        )
        sent = []

        async def sender(value):
            sent.append(value)
            if len(sent) == 2:
                raise RuntimeError("unconfirmed")

        try:
            for i in range(3):
                await broker.publish(
                    "network", {"kind": "flow", "targets": [{"pod_uid": "original"}], "index": i}
                )
            with pytest.raises(ExceptionGroup) as failure:
                await export.network(args, SimpleNamespace(send=sender), ["network"])
            assert "unconfirmed" in repr(failure.value)
            assert coverage(sent[0]) == {"kind": "replay-loss", "first": "1", "last": "2"}
            assert sent[0]["event"]["event"] == {"kind": "replay-loss", "first": 1, "last": 2}
            assert sent[1]["mode"] == "replay" and Selector(pod_uid="original").matches(sent[1])
            db = sqlite3.connect(args.state / "positions.sqlite")
            try:
                assert db.execute("SELECT seq FROM cursors").fetchone() == (2,)
            finally:
                db.close()
            assert not broker.members
        finally:
            await broker.close()
            store.close()

    asyncio.run(run())


def test_guest_attribution_uses_native_container_not_attachment_container():
    class Session:
        snapshot = {"sandbox": SANDBOX}
        policy_revision = "policy"
        closed = False

        async def open(self):
            return self.snapshot

        async def events(self):
            yield SimpleNamespace(
                session_id="stream",
                agent_epoch="agent",
                sequence=42,
                message={"kind": "guest-syscall", "context_data": {"container_id": "a" * 64}},
                received_at="time",
            )

        async def close(self):
            self.closed = True

    session = Session()

    async def opened(*_args, **_kwargs):
        return session

    async def run():
        kube = SimpleNamespace(session=opened, cluster_uid="lab")
        return [x async for x in export.guest(kube, "activity", POD)]

    (record,) = asyncio.run(run())
    assert session.closed and record["event"]["capture_policy"] == "policy"
    assert Selector(workload="team/worker", container="helper", sandbox_id=SANDBOX).matches(record)
    assert not Selector(container_id=CID).matches(record)


def test_log_export_validates_container_and_keeps_system_readers_out_of_workload_scope(monkeypatch):
    async def read(_):
        return POD

    async def records(args):
        assert "tailLines=0" in args[-1]
        yield b'2026-12-01T10:00:00Z {"line":1}\n'

    monkeypatch.setattr(export, "lines", records)

    async def run(name):
        kube = SimpleNamespace(cluster_uid="lab", raw=read, base=["kubectl"])
        return [x async for x in export.logs(kube, name, POD, "agent")]

    (app,) = asyncio.run(run("application"))
    (host,) = asyncio.run(run("tetragon"))
    assert Selector(container_id=CID).matches(app)
    assert not Selector(container_id=CID).matches(host)
    assert host["event"]["details"] == json.loads(app["event"]["details"])
