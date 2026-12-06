"""Provider-independent judgement. Foundry is a future opt-in adapter, not a dependency."""

import time
from typing import Any, Protocol

from .models import Assessment, JudgeRequest


class Judge(Protocol):
    def assess(self, request: dict[str, Any]) -> Assessment: ...


class DeterministicJudge:
    """Conservative baseline: denied attempts never prove benign intent."""

    def assess(self, request: dict[str, Any]) -> Assessment:
        request = JudgeRequest.model_validate(request).model_dump()
        overdue = int(request["deadline_ns"]) < time.time_ns()
        return Assessment(
            schema_version=1,
            assessment_id=request["assessment_id"],
            incident_id=request["incident_id"],
            incident_revision=request["incident_revision"],
            input_digest=request["input_digest"],
            verdict="uncertain",
            evidence_ids=request["finding"]["evidence_ids"],
            explanation=(
                "Assessment deadline elapsed; retain for human review."
                if overdue
                else "The denied-attempt rule is deterministic evidence, not proof of intent. "
                "Retain any hold until an authorized explicit decision."
            ),
            limitations=["No model adjudication.", "No automatic benign-release authority."],
            judge_identity="deterministic-review-only-v1",
            completion="timed-out" if overdue else "completed",
        )
