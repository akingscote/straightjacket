from pathlib import Path

import psycopg
import pytest
from psycopg.types.json import Jsonb
from test_grafana_dashboards import install

from straightjacket_engine import deployment


def insert(db, identifier, source, details, mode="live"):
    data = {
        "mode": mode,
        "source_position": {"source": source},
        "facts": {"kind": "dns" if source == "dns" else "flow", "details": details},
    }
    db.execute(
        "INSERT INTO events(id,source_digest,data,raw_ref) VALUES(%s,'fixture',%s,'private')",
        (identifier, Jsonb(data)),
    )


def test_rankings_separate_dns_requests_replies_transports_and_actual_drop_verdicts(store):
    install(store)
    with store.connect() as db:
        dns = {
            "verdict": "FORWARDED",
            "event_type": "REQUEST",
            "dns": {"query": "Example.COM."},
        }
        insert(db, "dns-1", "dns", dns)
        insert(db, "dns-2", "dns", dns | {"event_type": "RESPONSE"})
        insert(db, "dns-3", "dns", dns | {"verdict": "DROPPED"})
        insert(db, "dns-4", "dns", dns | {"dns": {"query": "missing.invalid", "rcode": 3}})
        insert(db, "dns-replay", "dns", dns, mode="replay")
        flow = {
            "verdict": "DROPPED",
            "traffic_direction": "EGRESS",
            "IP": {"destination": "2001:db8::1"},
            "l4": {"TCP": {"destination_port": 443}},
        }
        insert(db, "tcp", "network", flow)
        insert(db, "udp", "network", flow | {"l4": {"UDP": {"destination_port": 443}}})
        insert(db, "reply", "network", flow | {"is_reply": True})
        insert(db, "ingress", "network", flow | {"traffic_direction": "INGRESS"})
        insert(db, "unknown-direction", "network", flow | {"traffic_direction": None})
        db.execute("SET ROLE grafana")
        domains = db.execute(
            "SELECT domain,sum(records) AS n FROM engine_grafana_dns_minutes "
            "WHERE mode='live' AND dns_type='REQUEST' GROUP BY domain ORDER BY domain"
        ).fetchall()
        assert domains == [{"domain": "example.com", "n": 2}, {"domain": "missing.invalid", "n": 1}]
        assert (
            db.execute(
                "SELECT sum(records) AS n FROM engine_grafana_dns_minutes "
                "WHERE mode='live' AND dns_type='REQUEST' AND verdict='DROPPED'"
            ).fetchone()["n"]
            == 1
        )
        assert db.execute(
            "SELECT destination_ip,destination_port,protocol,sum(records) AS n "
            "FROM engine_grafana_network_minutes WHERE mode='live' AND direction='EGRESS' "
            "AND reply IS DISTINCT FROM true GROUP BY 1,2,3 ORDER BY protocol"
        ).fetchall() == [
            {"destination_ip": "2001:db8::1", "destination_port": 443, "protocol": "TCP", "n": 1},
            {"destination_ip": "2001:db8::1", "destination_port": 443, "protocol": "UDP", "n": 1},
        ]


def test_invalid_addresses_names_and_ports_never_become_labels_or_abort_ingestion(store):
    install(store)
    with store.connect() as db:
        for index, value in enumerate(("999.999.999.999", "10.0.0.1/24", "secret://example.com")):
            insert(
                db,
                f"ip-{index}",
                "network",
                {
                    "IP": {"destination": value},
                    "l4": {"TCP": {"destination_port": 999999999999999999}},
                },
            )
        for index, value in enumerate(("https://private/path?token=x", "x" * 254, "bad..name")):
            insert(db, f"dns-{index}", "dns", {"dns": {"query": value}})
        db.execute("SET ROLE grafana")
        assert (
            db.execute(
                "SELECT count(*) AS n FROM engine_grafana_network_minutes "
                "WHERE destination_ip IS NOT NULL OR destination_port IS NOT NULL"
            ).fetchone()["n"]
            == 0
        )
        assert (
            db.execute(
                "SELECT count(*) AS n FROM engine_grafana_dns_minutes WHERE domain IS NOT NULL"
            ).fetchone()["n"]
            == 0
        )


def test_network_backfill_is_repeatable_private_and_follows_event_deletion(store):
    with store.connect() as db:
        insert(db, "retained", "network", {"verdict": "DROPPED"})
    install(store)
    with store.connect() as db:
        db.execute(Path(deployment.__file__).with_name("grafana_access.sql").read_text())
        assert db.execute("SELECT count(*) AS n FROM engine_network_metrics").fetchone()["n"] == 1
        db.execute("DELETE FROM events WHERE id='retained'")
        assert db.execute("SELECT count(*) AS n FROM engine_network_metrics").fetchone()["n"] == 0
    for relation in ("engine_network_metrics", "engine_network_metric_projection"):
        with store.connect() as db:
            db.execute("SET ROLE grafana")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute("SELECT * FROM " + relation)
