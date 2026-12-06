from pathlib import Path

import psycopg
import pytest

from straightjacket_engine import deployment
from straightjacket_engine.store import Store


def test_grafana_can_read_counts_but_not_raw_observations_or_case_payloads(store: Store) -> None:
    with store.connect() as db:
        db.execute("CREATE ROLE grafana")
        db.execute("GRANT SELECT ON incidents,outbox,errors TO grafana")
        db.execute(Path(deployment.__file__).with_name("grafana_access.sql").read_text())
        permissions = db.execute(
            "SELECT has_table_privilege('grafana','events','SELECT') AS events,"
            "has_table_privilege('grafana','outbox','SELECT') AS outbox,"
            "has_table_privilege('grafana','incidents','SELECT') AS incidents"
        ).fetchone()
        assert permissions == {"events": False, "outbox": False, "incidents": False}
        db.execute("SET ROLE grafana")
        metrics = db.execute("SELECT metric,value FROM engine_operational_metrics").fetchall()
        assert {row["metric"] for row in metrics} == {
            "incidents",
            "pending_outbox",
            "pipeline_errors",
            "pending_actions",
            "query_projections",
        }
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            db.execute("SELECT data FROM outbox")


def test_operator_can_read_source_progress_without_raw_event_authority(store: Store) -> None:
    with store.connect() as db:
        db.execute('CREATE ROLE "engine-operator"')
        db.execute('CREATE ROLE "engine-ingress"')
        db.execute(Path(deployment.__file__).with_name("telemetry_access.sql").read_text())
        db.execute('SET ROLE "engine-operator"')
        assert db.execute("SELECT * FROM engine_telemetry_metrics").fetchall() == []
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            db.execute("SELECT data FROM events")
