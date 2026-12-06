import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from straightjacket_engine.bridge import batch_for
from straightjacket_engine.config import Producer, Settings, Target
from straightjacket_engine.models import Batch
from straightjacket_engine.store import Store

ACTOR = "system:serviceaccount:straightjacket-processing:engine-bridge"


@pytest.fixture
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Store]:
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    import pgserver

    server = pgserver.get_server(tmp_path / "postgres", cleanup_mode="stop")
    try:
        settings = Settings(
            database_url=server.get_uri(),
            cluster_uid="cluster-test",
            engine_cluster_uid="engine-test",
            evidence_directory=tmp_path / "evidence",
            producers=(
                Producer(
                    producer_id="broker-test",
                    cluster_uid="cluster-test",
                    broker_id="broker-test",
                    actor=ACTOR,
                    mode="live",
                ),
            ),
            targets=(Target(namespace="sample", pod_uid="pod-test", pod_name="demo"),),
        )
        result = Store(settings)
        result.migrate()
        with result.connect() as db:
            assert db.execute("SHOW listen_addresses").fetchone()["listen_addresses"] == ""
        yield result
    finally:
        server.cleanup()


def batch(sequence: int = 1, **event_changes: object) -> Batch:
    record = {
        "schema_version": 1,
        "broker_id": "broker-test",
        "cluster_uid": "cluster-test",
        "source": "network",
        "sequence": sequence,
        "agent_epoch": "epoch-test",
        "received_at_ns": str(time.time_ns()),
        "event": {
            "kind": "flow",
            "details": {"verdict": "DROPPED"},
            "targets": [
                {"namespace": "sample", "pod_uid": "pod-test", "pod": "demo", "side": "source"}
            ],
            **event_changes,
        },
    }
    return batch_for(record, "broker-test", str(sequence - 1))
