import asyncio
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import psycopg
import pytest
from test_grafana_dashboards import install

from straightjacket_engine.node_metrics import (
    IdentityChanged,
    duration,
    identify,
    quantity,
    record,
    samples,
)


def node():
    return {
        "metadata": {
            "name": "node-one",
            "uid": "node-uid-one",
            "creationTimestamp": "2026-01-01T00:00:00Z",
            "labels": {"agentpool": "system"},
        },
        "status": {
            "allocatable": {"cpu": "1900m", "memory": "3Gi"},
            "conditions": [
                {"type": "Ready", "status": "True"},
                {"type": "DiskPressure", "status": "False"},
            ],
        },
    }


def metric(at):
    return {
        "metadata": {"name": "node-one"},
        "timestamp": at.isoformat(),
        "window": "20.001s",
        "usage": {"cpu": "250000000n", "memory": "1024000Ki"},
    }


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("250m", ".25"),
        ("2Gi", "2147483648"),
        ("1e3", "1000"),
        ("1.5Mi", "1572864"),
        ("1E", "1000000000000000000"),
        ("1Ei", "1152921504606846976"),
    ],
)
def test_kubernetes_quantities_keep_the_actual_units(value, expected):
    assert quantity(value) == Decimal(expected)


@pytest.mark.parametrize(
    ("value", "expected"), [("1m0.239s", 60.239), ("20.001s", 20.001), ("2m500ms", 120.5)]
)
def test_metric_windows_accept_kubernetes_compound_durations(value, expected):
    assert duration(value) == expected


@pytest.mark.parametrize("value", ["0s", "-1m", "2h", "1mgarbage"])
def test_metric_windows_reject_invalid_or_unbounded_values(value):
    with pytest.raises(ValueError):
        duration(value)


def test_samples_preserve_missing_metrics_conditions_and_real_sampling_time():
    at = datetime.now(UTC)
    actual = samples([node()], [metric(at)], at)[0]
    assert actual["cpu_cores"] == 0.25 and actual["memory_bytes"] == 1048576000
    assert actual["cpu_allocatable"] == 1.9
    assert actual["ready"] is True and actual["disk_pressure"] is False
    assert actual["memory_pressure"] is None
    assert actual["metrics_at"] == at and actual["window_seconds"] == 20.001
    missing = samples([node()], [], at)[0]
    assert missing["cpu_cores"] is None and missing["memory_bytes"] is None
    with pytest.raises(ValueError, match="identity"):
        samples([node()], [metric(datetime(2025, 1, 1, tzinfo=UTC))], at)
    with pytest.raises(ValueError, match="collector time"):
        samples([node()], [metric(at + timedelta(minutes=5))], at)


def test_latest_usage_expires_and_failure_cannot_masquerade_as_current_health(store):
    install(store)
    at = datetime.now(UTC)
    with store.connect() as db:
        record(db, "engine", at, samples([node()], [metric(at)], at), continuous=False)
        db.execute("SET ROLE grafana")
        row = db.execute("SELECT * FROM engine_grafana_nodes").fetchone()
        assert row["cpu_cores"] == 0.25 and row["freshness"] == "fresh"
        assert row["collection"] == "snapshot"
    with store.connect() as db:
        record(db, "engine", at + timedelta(seconds=1), None, continuous=True)
        db.execute("SET ROLE grafana")
        row = db.execute("SELECT * FROM engine_grafana_nodes").fetchone()
        assert row["freshness"] == "unavailable" and row["cpu_cores"] is None
        assert row["ready"] is None
        assert (
            db.execute("SELECT count(*) AS n FROM engine_grafana_node_minutes").fetchone()["n"] == 1
        )
    with store.connect() as db:
        record(
            db, "workload", at - timedelta(minutes=10), samples([node()], [], at), continuous=False
        )
        db.execute("SET ROLE grafana")
        row = db.execute("SELECT * FROM engine_grafana_nodes WHERE cluster='workload'").fetchone()
        assert row["freshness"] == "stale" and row["cpu_cores"] is None
        assert row["ready"] is None


def test_removed_nodes_and_older_poll_results_do_not_reappear_as_current(store):
    install(store)
    at = datetime.now(UTC)
    first = node()
    second = node() | {
        "metadata": {**node()["metadata"], "name": "node-two", "uid": "node-two-uid"}
    }
    with store.connect() as db:
        record(db, "engine", at, samples([first, second], [], at), continuous=True)
        record(db, "engine", at + timedelta(seconds=1), samples([second], [], at), continuous=True)
        record(db, "engine", at, None, continuous=True)
        db.execute("SET ROLE grafana")
        assert db.execute("SELECT node_name FROM engine_grafana_nodes").fetchall() == [
            {"node_name": "node-two"}
        ]
        assert (
            db.execute("SELECT state FROM engine_grafana_node_collection").fetchone()["state"]
            == "partial"
        )


def test_metric_writer_and_viewer_have_no_raw_event_privileges(store):
    install(store)
    at = datetime.now(UTC)
    with store.connect() as db:
        db.execute('CREATE ROLE "engine-node-metrics"')
        db.execute('GRANT SELECT,INSERT,DELETE ON engine_node_samples TO "engine-node-metrics"')
        db.execute('GRANT SELECT,INSERT,UPDATE ON engine_node_polls TO "engine-node-metrics"')
        db.execute('SET ROLE "engine-node-metrics"')
        record(db, "engine", at, samples([node()], [metric(at)], at), continuous=True)
    for role, table in (("engine-node-metrics", "events"), ("grafana", "engine_node_samples")):
        with store.connect() as db:
            db.execute(f'SET ROLE "{role}"')
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute("SELECT * FROM " + table)


def test_identity_mismatch_is_fatal_not_a_retryable_metrics_gap():
    class Kube:
        async def raw(self, path):
            assert path == "/api/v1/namespaces/kube-system"
            return {"metadata": {"uid": "different"}}

    with pytest.raises(IdentityChanged):
        asyncio.run(identify(Kube(), "expected"))
