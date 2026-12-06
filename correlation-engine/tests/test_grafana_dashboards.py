import json
import re
from pathlib import Path

import psycopg
import pytest
from conftest import ACTOR, batch
from psycopg.types.json import Jsonb
from test_deployment import IMAGE, configuration

from straightjacket_engine import deployment
from straightjacket_engine.deployment import render
from straightjacket_engine.grafana import dashboards, provisioning
from straightjacket_engine.store import Store


def install(store):
    with store.connect() as db:
        db.execute("CREATE ROLE grafana")
        db.execute(Path(deployment.__file__).with_name("grafana_access.sql").read_text())


def test_aggregate_views_separate_payloads_modes_and_measured_latency(store: Store):
    store.ingest(batch(), ACTOR)
    with store.connect() as db:
        row = db.execute("SELECT id,data FROM events").fetchone()
        data = row["data"]
        data["observed_time_ns"] = "1767225600000000000"
        db.execute("UPDATE events SET data=%s,created_at='2026-01-01T00:00:02Z'", (Jsonb(data),))
        db.execute("UPDATE outbox SET published_at='2026-01-01T00:00:03Z'")
        db.execute(
            "INSERT INTO query_receipts(event_id,projected_at) VALUES(%s,'2026-01-01T00:00:05Z')",
            (row["id"],),
        )
        data = {
            **data,
            "mode": "replay",
            "facts": {"kind": "health", "dropped": 7},
            "signal": "metric",
            "source_position": {"source": "http", "broker_id": "private-journal"},
        }
        db.execute(
            "INSERT INTO events(id,source_digest,data,raw_ref,created_at) "
            "VALUES('replay','fixture',%s,'private-reference','2026-01-01T00:00:03Z')",
            (Jsonb(data),),
        )
    install(store)
    with store.connect() as db:
        db.execute("SET ROLE grafana")
        rows = db.execute("SELECT * FROM engine_grafana_sources ORDER BY mode").fetchall()
        assert [(r["mode"], r["received"], r["payload_records"], r["waiting"]) for r in rows] == [
            ("live", 1, 1, 0),
            ("replay", 1, 0, 1),
        ]
        minute = db.execute(
            "SELECT * FROM engine_grafana_signal_minutes WHERE mode='live'"
        ).fetchone()
        assert minute["latency_samples"] == 1
        assert minute["query_p95_seconds"] == pytest.approx(5)
        assert minute["ingress_p95_seconds"] == pytest.approx(2)
        assert minute["processing_p95_seconds"] == pytest.approx(3)
        assert (
            db.execute("SELECT * FROM engine_grafana_counter_minutes").fetchone()[
                "largest_reported_counter"
            ]
            == 7
        )
        assert "private-journal" not in str(rows) and "private-reference" not in str(rows)


def test_coverage_reports_are_not_summed_loss_counters_and_missing_is_not_zero(store: Store):
    store.ingest(batch(1, kind="gap", reason="attachment-unknown"), ACTOR)
    store.ingest(batch(2, kind="health", collector_dropped=0), ACTOR)
    install(store)
    with store.connect() as db:
        db.execute("SET ROLE grafana")
        notices = db.execute("SELECT notice,reports FROM engine_grafana_notice_minutes").fetchall()
        assert notices == [{"notice": "gap", "reports": 1}]
        assert db.execute("SELECT * FROM engine_grafana_counter_minutes").fetchall() == []
        assert (
            db.execute("SELECT payload_records FROM engine_grafana_sources").fetchone()[
                "payload_records"
            ]
            == 0
        )


def test_loss_counter_samples_are_peaks_not_summed_cumulative_values(store: Store):
    with store.connect() as db:
        for index, value in enumerate((0, 3, 3, 5)):
            data = {
                "mode": "live",
                "source_position": {"source": "packets"},
                "facts": {
                    "kind": "health",
                    "kernel_socket_drops": value,
                    "collector_dropped": "not-a-number",
                },
            }
            db.execute(
                "INSERT INTO events(id,source_digest,data,raw_ref) "
                "VALUES(%s,'fixture',%s,'private')",
                (str(index), Jsonb(data)),
            )
    install(store)
    with store.connect() as db:
        db.execute("SET ROLE grafana")
        rows = db.execute(
            "SELECT counter,sum(samples) AS samples,max(largest_reported_counter) AS peak "
            "FROM engine_grafana_counter_minutes GROUP BY counter"
        ).fetchall()
        assert rows == [{"counter": "packet_socket_drops", "samples": 4, "peak": 5}]


def test_installation_is_repeatable_and_does_not_inherit_raw_default_grants(store: Store):
    with store.connect() as db:
        db.execute("CREATE ROLE grafana")
        db.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO grafana")
        source = Path(deployment.__file__).with_name("grafana_access.sql").read_text()
        db.execute(source)
        db.execute(source)
        for relation in (
            "engine_grafana_observations",
            "engine_grafana_event_projection",
            "engine_metric_events",
            "engine_network_metrics",
            "engine_network_metric_projection",
            "engine_node_samples",
            "engine_node_polls",
        ):
            assert (
                db.execute(
                    "SELECT has_table_privilege('grafana',%s,'SELECT') AS permitted", (relation,)
                ).fetchone()["permitted"]
                is False
            )


def test_metrics_follow_committed_receipts_and_publication_without_double_counting(store: Store):
    install(store)
    value = batch()
    store.ingest(value, ACTOR)
    store.ingest(value, ACTOR)
    with store.connect() as db:
        row = db.execute("SELECT id FROM events").fetchone()
        assert db.execute("SELECT count(*) AS n FROM engine_metric_events").fetchone()["n"] == 1
        metric = db.execute("SELECT waiting,unpublished FROM engine_grafana_sources").fetchone()
        assert metric == {"waiting": 1, "unpublished": 1}
        db.execute("INSERT INTO query_receipts(event_id) VALUES(%s)", (row["id"],))
        db.execute("UPDATE outbox SET published_at=now() WHERE topic='sj.observations.v1'")
        assert db.execute("SELECT waiting,unpublished FROM engine_grafana_sources").fetchone() == {
            "waiting": 0,
            "unpublished": 0,
        }
        db.execute("DELETE FROM query_receipts WHERE event_id=%s", (row["id"],))
        assert db.execute("SELECT waiting FROM engine_grafana_sources").fetchone()["waiting"] == 1
        db.execute("DELETE FROM events WHERE id=%s", (row["id"],))
        assert db.execute("SELECT count(*) AS n FROM engine_metric_events").fetchone()["n"] == 0


def test_existing_writer_needs_no_metric_table_or_function_privileges(store: Store):
    install(store)
    with store.connect() as db:
        db.execute("CREATE ROLE metric_test_writer")
        db.execute("GRANT USAGE ON SCHEMA public TO metric_test_writer")
        db.execute("GRANT INSERT ON events,query_receipts TO metric_test_writer")
        db.execute("SET ROLE metric_test_writer")
        db.execute(
            "INSERT INTO events(id,source_digest,data,raw_ref) "
            "VALUES('writer','digest',%s,'private')",
            (
                Jsonb(
                    {
                        "source_position": {"source": "network"},
                        "mode": "live",
                        "facts": {"kind": "flow"},
                    }
                ),
            ),
        )
        db.execute("INSERT INTO query_receipts(event_id) VALUES('writer')")
        db.execute("RESET ROLE")
        assert db.execute("SELECT received,queryable FROM engine_grafana_sources").fetchone() == {
            "received": 1,
            "queryable": 1,
        }


def test_negative_clock_samples_are_reported_not_used_as_successful_latency(store: Store):
    store.ingest(batch(), ACTOR)
    with store.connect() as db:
        row = db.execute("SELECT id,data FROM events").fetchone()
        data = row["data"] | {"observed_time_ns": "1767225605000000000"}
        db.execute("UPDATE events SET data=%s,created_at='2026-01-01T00:00:01Z'", (Jsonb(data),))
        db.execute(
            "INSERT INTO query_receipts(event_id,projected_at) VALUES(%s,'2026-01-01T00:00:03Z')",
            (row["id"],),
        )
    install(store)
    with store.connect() as db:
        db.execute("SET ROLE grafana")
        row = db.execute("SELECT * FROM engine_grafana_signal_minutes").fetchone()
        assert row["clock_anomalies"] == 1 and row["latency_samples"] == 0
        assert row["query_p95_seconds"] is None and row["ingress_p95_seconds"] is None


def test_report_view_never_exposes_arbitrary_error_text_or_component_names(store: Store):
    with store.connect() as db:
        db.execute(
            "INSERT INTO errors(id,component,reason) VALUES ('one','flink','Flink report: "
            "source_coverage_event.'),('two','private-component','sensitive operator input')"
        )
    install(store)
    with store.connect() as db:
        db.execute("SET ROLE grafana")
        rows = db.execute(
            "SELECT component,category,reports FROM engine_grafana_report_minutes ORDER BY "
            "component"
        ).fetchall()
        assert rows == [
            {"component": "flink", "category": "Source coverage", "reports": 1},
            {"component": "other", "category": "Other retained report", "reports": 1},
        ]
    for relation in (
        "events",
        "outbox",
        "incidents",
        "errors",
        "engine_grafana_observations",
        "engine_grafana_event_projection",
        "engine_metric_events",
    ):
        with store.connect() as db:
            db.execute("SET ROLE grafana")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute("SELECT * FROM " + relation)


def expand(query):
    query = query.replace("${mode:sqlstring}", "'live'")
    query = query.replace("${cluster:sqlstring}", "'workload','engine'")
    query = query.replace(
        "${source:sqlstring}",
        "'network','activity','runtime','tetragon','application','http','dns','packets'",
    )
    query = query.replace("$__interval", "'1m'")
    query = query.replace(
        "$__timeGroupAlias(bucket,'1m')", "date_trunc('minute',bucket) AS \"time\""
    )
    return query.replace(
        "$__timeFilter(bucket)", "bucket >= '2000-01-01' AND bucket <= '2100-01-01'"
    )


def test_every_provisioned_query_runs_as_the_read_only_grafana_role(store: Store):
    store.ingest(batch(), ACTOR)
    install(store)
    with store.connect() as db:
        db.execute("SET ROLE grafana")
        for dashboard in dashboards().values():
            for panel in dashboard["panels"]:
                for target in panel.get("targets", []):
                    query = target["rawSql"]
                    assert re.search(r"\bFROM engine_grafana_", query)
                    db.execute(expand(query)).fetchall()
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            db.execute("INSERT INTO errors VALUES('bad','grafana','not allowed',now())")


def test_dashboard_provisioning_is_persistent_scoped_and_preserves_user_dashboards():
    resources = render(IMAGE, IMAGE, configuration())
    maps = {
        item["metadata"]["name"]: item["data"] for item in resources if item["kind"] == "ConfigMap"
    }
    files = maps["engine-grafana-dashboards"]
    assert set(files) == {
        "sj-overview.json",
        "sj-delivery.json",
        "sj-coverage.json",
        "sj-review.json",
        "sj-network.json",
        "sj-nodes.json",
    }
    assert sum(len(value.encode()) for value in files.values()) < 1_000_000
    for value in files.values():
        dashboard = json.loads(value)
        assert dashboard["time"] == {
            "from": "now-1h" if dashboard["uid"] == "sj-nodes" else "now-7d",
            "to": "now",
        }
        assert dashboard["refresh"] == "1m"
        if dashboard["uid"] != "sj-nodes":
            assert dashboard["templating"]["list"][0]["current"]["value"] == "live"
        ids = [panel["id"] for panel in dashboard["panels"]]
        assert len(set(ids)) == len(ids)
    provider = provisioning()["providers"][0]
    assert provider["disableDeletion"] is True and provider["allowUiUpdates"] is False
    assert provider["folderUid"] == "straightjacket"
    grafana = next(
        item
        for item in resources
        if item["kind"] == "StatefulSet" and item["metadata"]["name"] == "grafana"
    )
    spec = grafana["spec"]["template"]["spec"]
    container = spec["containers"][0]
    assert any(
        e["name"] == "GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH"
        and e["value"].endswith("/sj-overview.json")
        for e in container["env"]
    )
    assert any(
        v.get("persistentVolumeClaim", {}).get("claimName") == "engine-grafana"
        for v in spec["volumes"]
    )
    assert all(
        mount["readOnly"]
        for mount in container["volumeMounts"]
        if mount["mountPath"].startswith("/etc/grafana")
    )
