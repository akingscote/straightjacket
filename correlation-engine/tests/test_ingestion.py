import hashlib
from dataclasses import replace

import pytest
from conftest import ACTOR, batch
from psycopg.conninfo import make_conninfo
from pydantic import ValidationError

from straightjacket_engine.bridge import batch_for, batch_for_records
from straightjacket_engine.deployment import ACCOUNTS, initialize_database
from straightjacket_engine.models import Batch, encoded, normalize
from straightjacket_engine.store import CapacityError, Conflict, Store


def test_durable_receipt_duplicate_and_conflicting_reuse(store: Store) -> None:
    original = batch()
    receipt = store.ingest(original, ACTOR)
    assert store.ingest(original, ACTOR) == receipt
    changed = original.model_dump()
    changed["records"][0]["event"]["details"]["verdict"] = "FORWARDED"
    with pytest.raises(Conflict, match="different content"):
        store.ingest(Batch.model_validate(changed), ACTOR)
    with store.connect() as db:
        assert db.execute("SELECT count(*) AS n FROM events").fetchone()["n"] == 1
        assert db.execute("SELECT count(*) AS n FROM outbox").fetchone()["n"] == 1
    assert store.checkpoint("broker-test", ACTOR)["sources"][0]["sequence"] == "1"


def test_telemetry_upgrade_backfills_scalars_without_rewriting_observations(store: Store) -> None:
    with store.connect() as db:
        db.execute("DROP VIEW engine_telemetry_metrics")
        db.execute(
            "ALTER TABLE events DROP COLUMN telemetry_source,"
            "DROP COLUMN telemetry_broker_id,DROP COLUMN telemetry_mode,"
            "DROP COLUMN telemetry_coverage"
        )
    store.ingest(batch(), ACTOR)
    with store.connect() as db:
        before = db.execute(
            "SELECT id,source_digest,data,raw_ref,created_at FROM events"
        ).fetchone()
        db.execute("INSERT INTO query_receipts(event_id) VALUES(%s)", (before["id"],))
    store.migrate()
    store.migrate()
    with store.connect() as db:
        assert (
            db.execute("SELECT id,source_digest,data,raw_ref,created_at FROM events").fetchone()
            == before
        )
        assert db.execute(
            "SELECT source,broker_id,mode,accepted,projected,coverage_records "
            "FROM engine_telemetry_metrics"
        ).fetchone() == {
            "source": "network",
            "broker_id": "broker-test",
            "mode": "live",
            "accepted": 1,
            "projected": 1,
            "coverage_records": 0,
        }
    store.ingest(batch(2, kind="gap", reason="source-attachment"), ACTOR)
    with store.connect() as db:
        assert db.execute(
            "SELECT accepted,projected,coverage_records FROM engine_telemetry_metrics"
        ).fetchone() == {"accepted": 2, "projected": 1, "coverage_records": 1}


def test_storage_failure_does_not_advance_cursor(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failed(_content: list[bytes]) -> list[str]:
        raise OSError("disk full")

    monkeypatch.setattr(store.evidence, "put_many", failed)
    with pytest.raises(OSError, match="disk full"):
        store.ingest(batch(), ACTOR)
    assert store.checkpoint("broker-test", ACTOR)["sources"] == []
    with store.connect() as db:
        assert db.execute("SELECT count(*) AS n FROM outbox").fetchone()["n"] == 0


def test_pending_outbox_never_evicted_to_accept_more(store: Store) -> None:
    limited = Store(replace(store.settings, max_pending=1))
    limited.ingest(batch(), ACTOR)
    with pytest.raises(CapacityError):
        limited.ingest(batch(2), ACTOR)
    assert limited.checkpoint("broker-test", ACTOR)["sources"][0]["sequence"] == "1"


def test_gap_is_preserved_before_progress_crosses_it(store: Store) -> None:
    loss = batch_for(
        {
            "schema_version": 1,
            "broker_id": "broker-test",
            "cluster_uid": "cluster-test",
            "source": "network",
            "sequence": None,
            "event": {"kind": "replay-loss", "first": 1, "last": 12},
        },
        "broker-test",
        "0",
    )
    receipt = store.ingest(loss, ACTOR)
    assert receipt["sequence"] == "12"
    with store.connect() as db:
        value = db.execute("SELECT data FROM events").fetchone()["data"]
        assert value["signal"] == "coverage"
        assert value["facts"]["last"] == 12
        assert value["completeness"]["state"] == "partial"
    store.ingest(batch(13), ACTOR)


@pytest.mark.parametrize(
    "kind,signal",
    [("health", "metric"), ("session", "control"), ("collector-loss", "coverage")],
)
def test_health_and_session_status_are_not_fabricated_loss_reports(kind: str, signal: str) -> None:
    event = normalize(batch(kind=kind).records[0], "live", "reference")
    assert event["signal"] == signal
    assert event["completeness"]["state"] != "complete"
    assert ("source-coverage-event" in event["completeness"]["reasons"]) == (signal == "coverage")


def test_error_retention_uses_configured_row_budget_and_allows_duplicate_recovery(
    store: Store,
) -> None:
    limited = Store(replace(store.settings, max_events=1))
    with limited.connect() as db:
        limited.error(db, "flink", "First error", "first")
    with limited.connect() as db:
        limited.error(db, "flink", "First error", "first")
    with pytest.raises(CapacityError, match="Error retention exhausted"), limited.connect() as db:
        limited.error(db, "flink", "Second error", "second")
    with limited.connect() as db:
        assert db.execute("SELECT count(*) AS n FROM errors").fetchone()["n"] == 1


def test_identity_and_actor_fail_closed(store: Store) -> None:
    with pytest.raises(PermissionError):
        store.ingest(batch(), "system:serviceaccount:straightjacket-processing:engine-reader")
    with pytest.raises(Conflict, match="cursor"):
        store.ingest(batch(2), ACTOR)
    invalid = batch().model_dump()
    invalid["records"][0]["cluster_uid"] = "another-cluster"
    with pytest.raises(ValidationError, match="identity"):
        Batch.model_validate(invalid)


def test_raw_evidence_integrity_is_checked(store: Store) -> None:
    store.ingest(batch(), ACTOR)
    with store.connect() as db:
        reference = db.execute("SELECT raw_ref FROM events").fetchone()["raw_ref"]
    assert b"DROPPED" in store.evidence.read(reference)
    store.evidence.path(reference).write_bytes(b"tampered")
    with pytest.raises(ValueError, match="integrity"):
        store.evidence.read(reference)
    with pytest.raises(ValueError, match="reference"):
        store.evidence.read("../../other-file")


def test_evidence_inventory_is_seeded_once_and_retains_existing_files(
    store: Store,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    legacy = b"retained prior-release evidence"
    store.evidence.path(hashlib.sha256(legacy).hexdigest()).write_bytes(legacy)
    store.ingest(batch(), ACTOR)

    def no_scan():
        raise AssertionError(
            "Per-event evidence inventory would regress network-filesystem scaling"
        )

    monkeypatch.setattr(store.evidence, "inventory", no_scan)
    store.ingest(batch(2), ACTOR)
    restarted = Store(store.settings)
    monkeypatch.setattr(restarted.evidence, "inventory", no_scan)
    restarted.ingest(batch(3), ACTOR)
    with store.connect() as db:
        indexed = db.execute(
            "SELECT sum(bytes) AS bytes,count(*) AS n FROM evidence_objects"
        ).fetchone()
        usage = db.execute("SELECT bytes FROM evidence_usage").fetchone()
        assert indexed["n"] == 4
        assert usage["bytes"] == indexed["bytes"]
        assert usage["bytes"] == sum(p.stat().st_size for p in store.evidence.directory.iterdir())


def test_failed_file_publish_keeps_reservation_and_retry_does_not_double_charge(
    store: Store,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    value = batch()

    def fail(source, destination):
        raise OSError("simulated storage publication failure")

    with monkeypatch.context() as patch:
        patch.setattr("straightjacket_engine.evidence.os.replace", fail)
        with pytest.raises(OSError, match="publication failure"):
            store.ingest(value, ACTOR)
    assert store.checkpoint("broker-test", ACTOR)["sources"] == []
    with store.connect() as db:
        reserved = db.execute("SELECT bytes FROM evidence_usage").fetchone()["bytes"]
    store.ingest(value, ACTOR)
    with store.connect() as db:
        assert db.execute("SELECT bytes FROM evidence_usage").fetchone()["bytes"] == reserved
        assert db.execute("SELECT count(*) AS n FROM evidence_objects").fetchone()["n"] == 1
    assert not list(store.evidence.directory.glob(".pending-*"))


def test_evidence_quota_refuses_new_content_without_pruning_existing_reservations(
    store: Store,
) -> None:
    limited = Store(replace(store.settings, max_evidence_bytes=3))
    reference = limited.evidence.put(b"one")
    with pytest.raises(OSError, match="budget exhausted"):
        limited.evidence.put(b"two")
    assert limited.evidence.read(reference) == b"one"
    assert limited.evidence.put(b"one") == reference
    with store.connect() as db:
        assert db.execute("SELECT bytes FROM evidence_usage").fetchone()["bytes"] == 3


def test_real_ingress_role_can_reserve_and_update_evidence_usage(store: Store) -> None:
    initialize_database(store, {name: {"database": "test-only"} for name in ACCOUNTS})
    restricted = Store(
        replace(
            store.settings,
            database_url=make_conninfo(
                store.settings.database_url,
                user="engine-ingress",
            ),
        )
    )
    restricted.ingest(batch(), ACTOR)
    restricted.ingest(batch(2), ACTOR)
    with restricted.connect() as db:
        assert db.execute("SELECT count(*) AS n FROM evidence_objects").fetchone()["n"] == 2
        assert db.execute("SELECT bytes FROM evidence_usage").fetchone()["bytes"] > 0
    with store.connect() as db:
        assert not db.execute(
            "SELECT has_table_privilege('engine-operator','events','SELECT') AS permitted"
        ).fetchone()["permitted"]


def test_batch_pack_preserves_individual_evidence_and_recovers_failed_metadata(
    store: Store,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    records = [batch(sequence).records[0] for sequence in (1, 2, 3)]
    value = batch_for_records(records, "broker-test", "0")

    def unavailable(locations):
        raise OSError("location metadata unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(store.evidence, "link", unavailable)
        with pytest.raises(OSError, match="location metadata"):
            store.ingest(value, ACTOR)
    assert store.checkpoint("broker-test", ACTOR)["sources"] == []
    assert len(list(store.evidence.directory.iterdir())) == 1
    store.ingest(value, ACTOR)
    with store.connect() as db:
        objects = db.execute("SELECT id,raw_ref FROM events").fetchall()
        assert db.execute("SELECT count(*) AS n FROM evidence_objects").fetchone()["n"] == 1
        assert db.execute("SELECT count(*) AS n FROM evidence_locations").fetchone()["n"] == 3
    for record in records:
        reference = next(row["raw_ref"] for row in objects if row["id"] == record.event_id())
        assert store.evidence.read(reference) == encoded(record.model_dump())
    initialize_database(store, {name: {"database": "test-only"} for name in ACCOUNTS})
    reader = Store(
        replace(
            store.settings,
            database_url=make_conninfo(store.settings.database_url, user="engine-operator"),
        ),
        evidence_read_only=True,
    )
    assert reader.evidence.read(objects[0]["raw_ref"]) == store.evidence.read(objects[0]["raw_ref"])
