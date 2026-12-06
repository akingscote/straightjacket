from dataclasses import replace

import pytest
from conftest import ACTOR, batch

from straightjacket_engine.judge import DeterministicJudge
from straightjacket_engine.models import Decision, Finding
from straightjacket_engine.store import Conflict, Store


def finding(event_id: str, *, replay: bool = False) -> Finding:
    return Finding.model_validate(
        {
            "schema_version": 1,
            "finding_id": "finding-test",
            "cluster_uid": "cluster-test",
            "subject": {"namespace": "sample", "pod_uid": "pod-test"},
            "rule": {"id": "repeated-denied-network", "version": "1.0.0"},
            "severity": "high",
            "confidence": "supported",
            "evidence_ids": [event_id],
            "coverage": {"complete": False, "reasons": ["source-completeness-not-attested"]},
            "recommended_action": "consider-pause",
            "mode": "replay" if replay else "live",
        }
    )


def test_findings_deduplicate_and_default_has_no_control_authority(store: Store) -> None:
    value = batch()
    store.ingest(value, ACTOR)
    result = finding(value.records[0].event_id())
    identifier = store.record_finding(result)
    assert store.record_finding(result) == identifier
    assert store.incident(identifier)["state"] == "observing"
    with store.connect() as db:
        assert db.execute("SELECT count(*) AS n FROM actions").fetchone()["n"] == 0
        request = db.execute("SELECT request FROM assessments").fetchone()["request"]
    assessment = DeterministicJudge().assess(request)
    assert assessment.verdict == "uncertain"
    store.accept_assessment(assessment)
    assert store.incident(identifier)["data"]["assessment"]["verdict"] == "uncertain"


def test_replay_never_creates_live_action_even_when_controls_enabled(store: Store) -> None:
    value = batch()
    store.ingest(value, ACTOR)
    enabled = Store(replace(store.settings, control_enabled=True))
    identifier = enabled.record_finding(finding(value.records[0].event_id(), replay=True))
    assert enabled.incident(identifier)["state"] == "observing"
    with enabled.connect() as db:
        assert db.execute("SELECT count(*) AS n FROM actions").fetchone()["n"] == 0


def test_enrolled_live_subject_creates_one_durable_pause_intent(store: Store) -> None:
    evidence = []
    for sequence in range(1, 6):
        value = batch(sequence)
        store.ingest(value, ACTOR)
        evidence.append(value.records[0].event_id())
    enabled = Store(replace(store.settings, control_enabled=True))
    candidate = finding(evidence[0]).model_copy(update={"evidence_ids": evidence})
    identifier = enabled.record_finding(candidate)
    assert enabled.incident(identifier)["state"] == "pause_requested"
    with enabled.connect() as db:
        actions = db.execute("SELECT * FROM actions").fetchall()
    assert len(actions) == 1
    assert actions[0]["kind"] == "pause"
    assert actions[0]["data"]["target"]["pod_uid"] == "pod-test"


def test_flink_recommendation_without_response_policy_evidence_cannot_pause(store: Store) -> None:
    value = batch()
    store.ingest(value, ACTOR)
    enabled = Store(replace(store.settings, control_enabled=True))
    identifier = enabled.record_finding(finding(value.records[0].event_id()))
    assert enabled.incident(identifier)["state"] == "observing"
    with enabled.connect() as db:
        assert db.execute("SELECT count(*) AS n FROM actions").fetchone()["n"] == 0


def test_decisions_are_revision_bound_and_acknowledgement_never_releases(store: Store) -> None:
    value = batch()
    store.ingest(value, ACTOR)
    identifier = store.record_finding(finding(value.records[0].event_id()))
    decision = Decision(
        idempotency_key="ack-test", expected_revision=1, action="acknowledge", reason="Reviewed"
    )
    result = store.decide(identifier, decision, "operator-test")
    assert result == store.decide(identifier, decision, "operator-test")
    assert result["revision"] == 2
    with pytest.raises(Conflict, match="revision"):
        store.decide(
            identifier, decision.model_copy(update={"idempotency_key": "new-ack"}), "operator-test"
        )
    with store.connect() as db:
        assert db.execute("SELECT count(*) AS n FROM actions").fetchone()["n"] == 0
        stale = db.execute("SELECT request FROM assessments").fetchone()["request"]
    store.accept_assessment(DeterministicJudge().assess(stale))
    assert store.incident(identifier)["revision"] == 2
    with pytest.raises(Conflict, match="releasable"):
        store.decide(
            identifier,
            Decision(
                idempotency_key="no-release",
                expected_revision=2,
                action="release-own-hold",
                reason="No hold exists",
            ),
            "operator-test",
        )
