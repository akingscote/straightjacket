"""PostgreSQL transactions own receipts, incidents and external-effect intents."""

import hashlib
import time
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .config import Settings
from .evidence import Evidence
from .http_assembly import assemble
from .models import Assessment, Batch, Decision, Finding, Record, encoded, identity, normalize


class Conflict(ValueError):
    pass


class CapacityError(RuntimeError):
    pass


class Store:
    def __init__(self, settings: Settings, *, evidence_read_only: bool = False) -> None:
        self.settings = settings
        self.evidence = Evidence(
            settings.evidence_directory,
            settings.max_evidence_bytes,
            read_only=evidence_read_only,
            reserve=self.reserve_evidence,
            locate=self.locate_evidence,
            link=self.link_evidence,
        )

    def connect(self) -> psycopg.Connection[dict[str, Any]]:
        return psycopg.connect(
            self.settings.database_url,
            row_factory=dict_row,
            connect_timeout=10,
            options="-c statement_timeout=15000 -c lock_timeout=10000",
        )

    def migrate(self) -> None:
        with self.connect() as db:
            db.execute("SET LOCAL statement_timeout='120s'")
            db.execute("SELECT pg_advisory_xact_lock(73510401)")
            db.execute(Path(__file__).with_name("schema.sql").read_text())

    def reserve_evidence(self, reference: str, size: int) -> None:
        # Reservations must survive ingress rollback because file writes cannot roll back.
        with self.connect() as db:
            db.execute("SELECT pg_advisory_xact_lock(73510403)")
            usage = db.execute("SELECT bytes FROM evidence_usage WHERE singleton=true").fetchone()
            if usage is None:
                existing = self.evidence.inventory()
                with db.cursor() as cursor:
                    cursor.executemany(
                        "INSERT INTO evidence_objects(reference,bytes) VALUES(%s,%s)", existing
                    )
                used = sum(size for _, size in existing)
                db.execute("INSERT INTO evidence_usage(singleton,bytes) VALUES(true,%s)", (used,))
            else:
                used = usage["bytes"]
            previous = db.execute(
                "SELECT bytes FROM evidence_objects WHERE reference=%s", (reference,)
            ).fetchone()
            if previous:
                if previous["bytes"] != size:
                    raise Conflict("Evidence reservation has a conflicting object size.")
                return
            if used + size > self.settings.max_evidence_bytes:
                raise OSError("Evidence byte budget exhausted; no durable acceptance.")
            db.execute(
                "INSERT INTO evidence_objects(reference,bytes) VALUES(%s,%s)", (reference, size)
            )
            db.execute("UPDATE evidence_usage SET bytes=bytes+%s WHERE singleton=true", (size,))

    def locate_evidence(self, reference: str) -> tuple[str, int, int] | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT blob,position,bytes FROM evidence_locations WHERE reference=%s",
                (reference,),
            ).fetchone()
            return (row["blob"], row["position"], row["bytes"]) if row else None

    def link_evidence(self, locations: list[tuple[str, str, int, int]]) -> None:
        with self.connect() as db, db.cursor() as cursor:
            cursor.executemany(
                "INSERT INTO evidence_locations(reference,blob,position,bytes) VALUES(%s,%s,%s,%s) "
                "ON CONFLICT(reference) DO NOTHING",
                locations,
            )

    def ingest(self, batch: Batch, actor: str) -> dict[str, Any]:
        producer = self.settings.producer(batch.producer_id)
        if (producer.actor, producer.cluster_uid, producer.broker_id, producer.mode) != (
            actor,
            batch.cluster_uid,
            batch.broker_id,
            batch.mode,
        ):
            raise PermissionError("Batch actor/cluster/broker/mode differs from enrollment.")
        digest = hashlib.sha256(encoded(batch.model_dump())).hexdigest()
        with self.connect() as db:
            db.execute("SELECT pg_advisory_xact_lock(73510402)")
            previous = db.execute("SELECT * FROM batches WHERE id=%s", (batch.batch_id,)).fetchone()
            if previous:
                if previous["digest"] != digest or previous["producer_id"] != batch.producer_id:
                    raise Conflict("Batch identity reused with different content or producer.")
                return previous["result"]
            state = db.execute(
                "SELECT * FROM checkpoints WHERE producer_id=%s AND source=%s FOR UPDATE",
                (batch.producer_id, batch.source),
            ).fetchone()
            if state and (state["broker_id"], state["cluster_uid"], state["mode"]) != (
                batch.broker_id,
                batch.cluster_uid,
                batch.mode,
            ):
                raise Conflict("Producer identity reset requires explicit re-enrollment.")
            if int(batch.previous_sequence) != (int(state["sequence"]) if state else 0):
                raise Conflict("Previous cursor does not match durable ingress progress.")
            counts = db.execute(
                "SELECT (SELECT count(*) FROM events) AS events, "
                "(SELECT count(*) FROM outbox WHERE published_at IS NULL) AS pending, "
                "(SELECT count(*) FROM batches) AS batches,"
                "(SELECT count(*) FROM outbox) AS outbox_total"
            ).fetchone()
            assert counts is not None
            if (
                counts["events"] + len(batch.records) > self.settings.max_events
                or counts["pending"] + len(batch.records) > self.settings.max_pending
                or counts["batches"] >= self.settings.max_events
                or counts["outbox_total"] + len(batch.records) > self.settings.max_events * 8
            ):
                raise CapacityError("Receipt/outbox retention budget exhausted; no acceptance.")
            gaps = []
            fresh: list[tuple[Record, bytes, str]] = []
            existing_records = {
                row["id"]: row
                for row in db.execute(
                    "SELECT id,source_digest,data FROM events WHERE id=ANY(%s)",
                    ([record.event_id() for record in batch.records],),
                )
            }
            for record in batch.records:
                raw = encoded(record.model_dump())
                source_digest = hashlib.sha256(raw).hexdigest()
                existing = existing_records.get(record.event_id())
                if existing:
                    if (
                        existing["source_digest"] != source_digest
                        or existing["data"]["mode"] != batch.mode
                    ):
                        raise Conflict("Source event identity has conflicting content or mode.")
                    continue
                fresh.append((record, raw, source_digest))
            references = self.evidence.put_many([raw for _, raw, _ in fresh])
            event_rows = []
            outbox_rows = []
            for (record, _raw, source_digest), reference in zip(fresh, references, strict=True):
                event = normalize(record, batch.mode, reference)
                if record.source == "http":
                    event["facts"]["assembly"] = assemble(db, self.evidence, record, reference)
                event_rows.append((event["event_id"], source_digest, Jsonb(event), reference))
                outbox_rows.append(("sj.observations.v1", event["event_id"], Jsonb(event)))
                if record.sequence is None:
                    gaps.append(record.event)
            # This transaction already reserved the whole batch under the shared writer lock.
            with db.cursor() as cursor:
                cursor.executemany(
                    "INSERT INTO events(id,source_digest,data,raw_ref) VALUES(%s,%s,%s,%s)",
                    event_rows,
                )
                cursor.executemany(
                    "INSERT INTO outbox(topic,key,data) VALUES(%s,%s,%s) "
                    "ON CONFLICT(topic,key) DO NOTHING",
                    outbox_rows,
                )
            result = {
                "schema_version": 1,
                "batch_id": batch.batch_id,
                "producer_id": batch.producer_id,
                "cluster_uid": batch.cluster_uid,
                "broker_id": batch.broker_id,
                "source": batch.source,
                "sequence": batch.last_sequence,
                "gaps": gaps,
            }
            db.execute(
                "INSERT INTO checkpoints VALUES(%s,%s,%s,%s,%s,%s) "
                "ON CONFLICT(producer_id,source) DO UPDATE SET sequence=EXCLUDED.sequence",
                (
                    batch.producer_id,
                    batch.source,
                    batch.broker_id,
                    batch.cluster_uid,
                    batch.mode,
                    batch.last_sequence,
                ),
            )
            db.execute(
                "INSERT INTO batches(id,digest,producer_id,result) VALUES(%s,%s,%s,%s)",
                (batch.batch_id, digest, batch.producer_id, Jsonb(result)),
            )
            return result

    def enqueue(
        self, db: psycopg.Connection[dict[str, Any]], topic: str, key: str, value: dict[str, Any]
    ) -> None:
        count = db.execute(
            "SELECT count(*) FILTER(WHERE published_at IS NULL) AS count, count(*) AS total "
            "FROM outbox"
        ).fetchone()
        assert count is not None
        if (
            count["count"] >= self.settings.max_pending
            or count["total"] >= self.settings.max_events * 8
        ):
            raise CapacityError("Pending outbox budget exhausted.")
        db.execute(
            "INSERT INTO outbox(topic,key,data) VALUES(%s,%s,%s) ON CONFLICT(topic,key) DO NOTHING",
            (topic, key, Jsonb(value)),
        )

    def checkpoint(self, producer_id: str, actor: str) -> dict[str, Any]:
        if self.settings.producer(producer_id).actor != actor:
            raise PermissionError("Checkpoint is restricted to its enrolled producer.")
        with self.connect() as db:
            rows = db.execute(
                "SELECT source,broker_id,cluster_uid,mode,sequence::text FROM checkpoints "
                "WHERE producer_id=%s ORDER BY source",
                (producer_id,),
            ).fetchall()
            return {"producer_id": producer_id, "sources": rows}

    def record_finding(self, finding: Finding) -> str:
        if finding.cluster_uid != self.settings.cluster_uid:
            raise Conflict("Finding belongs to another cluster.")
        incident_id = identity("incident-v1", finding.finding_id)
        with self.connect() as db:
            db.execute("SELECT pg_advisory_xact_lock(73510402)")
            previous = db.execute(
                "SELECT data FROM incidents WHERE id=%s", (incident_id,)
            ).fetchone()
            if previous:
                if previous["data"]["finding"] != finding.model_dump():
                    raise Conflict("Finding identity has conflicting content.")
                return incident_id
            count = db.execute("SELECT count(*) AS count FROM incidents").fetchone()
            assert count is not None
            if count["count"] >= self.settings.max_incidents:
                raise CapacityError("Incident budget exhausted.")
            events = db.execute(
                "SELECT id,data,raw_ref FROM events WHERE id=ANY(%s)", (finding.evidence_ids,)
            ).fetchall()
            valid = len(events) == len(set(finding.evidence_ids)) and all(
                e["data"]["cluster_uid"] == finding.cluster_uid
                and e["data"]["mode"] == finding.mode
                and any(
                    entity["pod_uid"] == finding.subject.pod_uid
                    and entity["namespace"] == finding.subject.namespace
                    for entity in e["data"]["entities"]
                )
                for e in events
            )
            target = next(
                (
                    t
                    for t in self.settings.targets
                    if (t.namespace, t.pod_uid)
                    == (finding.subject.namespace, finding.subject.pod_uid)
                ),
                None,
            )
            fresh = all(
                e["data"]["observed_time_ns"] is not None
                and 0 <= time.time_ns() - int(e["data"]["observed_time_ns"]) <= 300_000_000_000
                for e in events
            )
            approved_rule = (
                finding.rule.id == "repeated-denied-network"
                and finding.rule.version == "1.0.0"
                and len(set(finding.evidence_ids)) == 5
                and len(events) == 5
                and max(int(e["data"]["ingested_time_ns"]) for e in events)
                - min(int(e["data"]["ingested_time_ns"]) for e in events)
                <= 60_000_000_000
                and all(
                    e["data"]["signal"] == "network"
                    and e["data"]["facts"].get("verdict") == "DROPPED"
                    for e in events
                )
            )
            eligible = (
                valid
                and fresh
                and approved_rule
                and target is not None
                and self.settings.control_enabled
                and finding.mode == "live"
                and finding.recommended_action == "consider-pause"
            )
            data = {
                "finding": finding.model_dump(),
                "target": target.model_dump() if target else None,
                "evidence": [{"event_id": e["id"], "raw_ref": e["raw_ref"]} for e in events],
                "evidence_complete": valid and finding.coverage.complete,
                "coverage_reasons": finding.coverage.reasons
                + ([] if valid else ["evidence-not-verified"]),
                "hold": None,
                "assessment": None,
                "acknowledged": False,
                "human_veto": False,
                "mode": finding.mode,
                "response_policy": {
                    "id": "enrolled-denied-attempts",
                    "version": "1.0.0",
                    "automatic_release": False,
                },
            }
            state = "pause_requested" if eligible else "observing"
            db.execute(
                "INSERT INTO incidents(id,revision,state,data) VALUES(%s,1,%s,%s)",
                (incident_id, state, Jsonb(data)),
            )
            self.transition(db, incident_id, 1, "engine", state, data)
            if eligible:
                action_id = identity("pause-v1", incident_id)
                db.execute(
                    "INSERT INTO actions(id,incident_id,kind,data) VALUES(%s,%s,'pause',%s)",
                    (
                        action_id,
                        incident_id,
                        Jsonb(
                            {
                                "decision_id": action_id,
                                "incident_id": incident_id,
                                "expected_incident_revision": 1,
                                "target": data["target"],
                            }
                        ),
                    ),
                )
            else:
                self.request_assessment(db, incident_id, 1, data)
        return incident_id

    def request_assessment(
        self,
        db: psycopg.Connection[dict[str, Any]],
        incident_id: str,
        revision: int,
        data: dict[str, Any],
    ) -> None:
        assessment_id = identity("assessment-v1", incident_id, revision)
        request = {
            "schema_version": 1,
            "assessment_id": assessment_id,
            "incident_id": incident_id,
            "incident_revision": revision,
            "input_digest": identity(data["finding"], data["evidence"]),
            "finding": data["finding"],
            "evidence_complete": data["evidence_complete"],
            "deadline_ns": str(time.time_ns() + 60_000_000_000),
        }
        db.execute(
            "INSERT INTO assessments(id,incident_id,request) VALUES(%s,%s,%s) "
            "ON CONFLICT DO NOTHING",
            (assessment_id, incident_id, Jsonb(request)),
        )
        self.enqueue(db, "sj.judge.requests.v1", assessment_id, request)

    def transition(
        self,
        db: psycopg.Connection[dict[str, Any]],
        incident_id: str,
        revision: int,
        actor: str,
        kind: str,
        data: dict[str, Any],
    ) -> None:
        if revision > 1000:
            raise CapacityError("Incident transition history budget exhausted.")
        db.execute(
            "INSERT INTO transitions(incident_id,revision,actor,kind,data) VALUES(%s,%s,%s,%s,%s)",
            (incident_id, revision, actor, kind, Jsonb(data)),
        )
        self.enqueue(
            db,
            "sj.incidents.v1",
            f"{incident_id}:{revision}",
            {
                "schema_version": 1,
                "incident_id": incident_id,
                "revision": revision,
                "state": kind,
            },
        )

    def list_incidents(self, after: str = "", pod_uid: str = "") -> list[dict[str, Any]]:
        with self.connect() as db:
            return db.execute(
                "SELECT id,revision,state,created_at,updated_at,"
                "data->'finding'->>'severity' AS severity,data->>'mode' AS mode "
                "FROM incidents WHERE id>%s "
                "AND (%s='' OR data->'finding'->'subject'->>'pod_uid'=%s) ORDER BY id LIMIT 100",
                (after, pod_uid, pod_uid),
            ).fetchall()

    def incident(self, incident_id: str) -> dict[str, Any]:
        with self.connect() as db:
            row = db.execute("SELECT * FROM incidents WHERE id=%s", (incident_id,)).fetchone()
            if row is None:
                raise KeyError("Incident not found.")
            observation = db.execute(
                "SELECT data,checked_at,checked_at > now() - interval '30 seconds' AS fresh "
                "FROM control_observations WHERE incident_id=%s",
                (incident_id,),
            ).fetchone()
            row["current_control"] = observation or {
                "fresh": False,
                "data": {"runtime": {"state": "unknown"}},
            }
            return row

    def timeline(self, incident_id: str) -> list[dict[str, Any]]:
        self.incident(incident_id)
        with self.connect() as db:
            return db.execute(
                "SELECT revision,actor,kind,created_at,data->>'reason' AS reason "
                "FROM transitions WHERE incident_id=%s ORDER BY revision DESC LIMIT 200",
                (incident_id,),
            ).fetchall()

    def decide(self, incident_id: str, decision: Decision, actor: str) -> dict[str, Any]:
        digest = identity(incident_id, decision.model_dump(), actor)
        with self.connect() as db:
            db.execute("SELECT pg_advisory_xact_lock(73510402)")
            old = db.execute(
                "SELECT digest,result FROM decisions WHERE id=%s", (decision.idempotency_key,)
            ).fetchone()
            if old:
                if old["digest"] != digest:
                    raise Conflict("Decision identity reused with different content or actor.")
                return old["result"]
            row = db.execute(
                "SELECT * FROM incidents WHERE id=%s FOR UPDATE", (incident_id,)
            ).fetchone()
            if row is None:
                raise KeyError("Incident not found.")
            if row["revision"] != decision.expected_revision:
                raise Conflict("Incident revision changed; refresh before deciding.")
            data = row["data"]
            had_review_veto = data["human_veto"]
            revision = row["revision"] + 1
            state = row["state"]
            if decision.action == "acknowledge":
                data["acknowledged"] = True
            elif decision.action == "retain":
                if state == "release_requested":
                    raise Conflict(
                        "Release is already in flight; retention cannot silently cancel it."
                    )
                data["human_veto"] = True
                state = "held_for_review" if data["hold"] else row["state"]
            else:
                if (
                    not self.settings.control_enabled
                    or data["mode"] != "live"
                    or not data["hold"]
                    or row["state"] not in ("paused", "held_for_review")
                ):
                    raise Conflict("No releasable engine-owned live hold.")
                data["human_veto"] = False
                action_id = identity("release-v1", incident_id, decision.idempotency_key)
                db.execute(
                    "INSERT INTO actions(id,incident_id,kind,data) VALUES(%s,%s,'resume',%s)",
                    (
                        action_id,
                        incident_id,
                        Jsonb(
                            {
                                "decision_id": action_id,
                                "incident_id": incident_id,
                                "expected_incident_revision": revision,
                                "target": data["target"],
                                "hold": data["hold"],
                            }
                        ),
                    ),
                )
                state = "release_requested"
            db.execute(
                "UPDATE incidents SET revision=%s,state=%s,data=%s,updated_at=now() WHERE id=%s",
                (revision, state, Jsonb(data), incident_id),
            )
            self.transition(
                db,
                incident_id,
                revision,
                actor,
                decision.action,
                {
                    "reason": decision.reason,
                    "state": state,
                    "cleared_review_veto": decision.action == "release-own-hold"
                    and had_review_veto,
                },
            )
            result = {"incident_id": incident_id, "revision": revision, "state": state}
            db.execute(
                "INSERT INTO decisions(id,digest,incident_id,result) VALUES(%s,%s,%s,%s)",
                (decision.idempotency_key, digest, incident_id, Jsonb(result)),
            )
            return result

    def accept_assessment(self, assessment: Assessment) -> None:
        with self.connect() as db:
            db.execute("SELECT pg_advisory_xact_lock(73510402)")
            saved = db.execute(
                "SELECT * FROM assessments WHERE id=%s FOR UPDATE", (assessment.assessment_id,)
            ).fetchone()
            if not saved:
                raise Conflict("Unknown assessment.")
            if saved["result"] is not None:
                if saved["result"] != assessment.model_dump():
                    raise Conflict("Judge returned conflicting results.")
                return
            request = saved["request"]
            if any(
                request[key] != getattr(assessment, key)
                for key in ("incident_id", "incident_revision", "input_digest")
            ):
                raise Conflict("Judge response is not bound to the exact assessment input.")
            if not set(assessment.evidence_ids) <= set(request["finding"]["evidence_ids"]):
                raise Conflict("Judge cited unknown evidence.")
            row = db.execute(
                "SELECT * FROM incidents WHERE id=%s FOR UPDATE", (assessment.incident_id,)
            ).fetchone()
            assert row is not None
            db.execute(
                "UPDATE assessments SET result=%s WHERE id=%s",
                (Jsonb(assessment.model_dump()), assessment.assessment_id),
            )
            if row["revision"] != assessment.incident_revision:
                self.error(
                    db,
                    "judge",
                    "Stale assessment retained without authorizing action.",
                    assessment.assessment_id,
                )
                return
            data = row["data"]
            data["assessment"] = assessment.model_dump()
            revision = row["revision"] + 1
            state = "held_for_review" if data["hold"] else "observing"
            db.execute(
                "UPDATE incidents SET data=%s,state=%s,revision=%s,updated_at=now() WHERE id=%s",
                (Jsonb(data), state, revision, assessment.incident_id),
            )
            self.transition(
                db,
                assessment.incident_id,
                revision,
                "deterministic-judge",
                "assessment",
                {"state": state, "verdict": assessment.verdict},
            )

    def error(
        self, db: psycopg.Connection[dict[str, Any]], component: str, reason: str, key: str
    ) -> None:
        error_id = identity(component, key)
        if db.execute("SELECT 1 FROM errors WHERE id=%s", (error_id,)).fetchone():
            return
        count = db.execute("SELECT count(*) AS count FROM errors").fetchone()
        assert count is not None
        if count["count"] >= self.settings.max_events:
            raise CapacityError("Error retention exhausted; refusing to discard failures.")
        db.execute(
            "INSERT INTO errors(id,component,reason) VALUES(%s,%s,%s) ON CONFLICT DO NOTHING",
            (error_id, component, reason[:1024]),
        )
