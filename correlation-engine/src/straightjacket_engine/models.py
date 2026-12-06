"""Versioned, bounded wire contracts and loss-preserving source normalization."""

import hashlib
import json
import re
import time
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Identifier = Annotated[str, Field(min_length=1, max_length=253, pattern=r"^[a-zA-Z0-9_.:-]+$")]
Counter = Annotated[str, Field(pattern=r"^(0|[1-9][0-9]{0,18})$")]
Source = Literal[
    "network", "dns", "http", "packets", "activity", "runtime", "tetragon", "application"
]
NETWORK_SOURCES = ("network", "dns", "http", "packets")
NATIVE_SOURCES = ("activity", "runtime", "tetragon", "application")
Mode = Literal["live", "replay"]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    @model_validator(mode="before")
    @classmethod
    def numeric_version(cls, value: Any) -> Any:
        if isinstance(value, dict) and "schema_version" in value:
            if type(value["schema_version"]) is not int:
                raise ValueError("schema_version must be an integer, not a coerced boolean.")
        return value


def encoded(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def identity(*parts: Any) -> str:
    return hashlib.sha256(encoded(parts)).hexdigest()


class Record(Contract):
    schema_version: Literal[1]
    broker_id: Identifier
    cluster_uid: Identifier
    source: Source
    sequence: Counter | None
    agent_epoch: Identifier | None = None
    received_at_ns: Counter | None = None
    event: dict[str, Any]

    @model_validator(mode="after")
    def bounded(self) -> "Record":
        if len(encoded(self.model_dump())) > 300_000:
            raise ValueError("Source record exceeds the 300000-byte bound.")
        if self.source in NATIVE_SOURCES and not isinstance(self.event.get("origin"), dict):
            raise ValueError("Native adapters must retain original source provenance.")
        if self.sequence is None:
            gap = self.event
            if gap.get("kind") != "replay-loss":
                raise ValueError("Unpositioned input must be an explicit replay-loss.")
            if any(type(gap.get(k)) is not int for k in ("first", "last")):
                raise ValueError("Replay-loss requires integer first/last positions.")
            if not 1 <= gap["first"] <= gap["last"] <= 2**63 - 1:
                raise ValueError("Invalid inclusive replay-loss range.")
        return self

    def event_id(self) -> str:
        position: Any = self.sequence
        if position is None:
            position = ["gap", self.event["first"], self.event["last"]]
        contract = "network-v1" if self.source in NETWORK_SOURCES else "adapter-v1"
        return identity(contract, self.broker_id, self.source, position)


class Batch(Contract):
    schema_version: Literal[1]
    producer_id: Identifier
    batch_id: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    cluster_uid: Identifier
    broker_id: Identifier
    source: Source
    previous_sequence: Counter
    mode: Mode
    records: Annotated[list[Record], Field(min_length=1, max_length=64)]

    @model_validator(mode="after")
    def positions(self) -> "Batch":
        if len(encoded(self.model_dump())) > 4_194_304:
            raise ValueError("Batch exceeds the 4 MiB limit.")
        cursor = int(self.previous_sequence)
        for record in self.records:
            if (record.cluster_uid, record.broker_id, record.source) != (
                self.cluster_uid,
                self.broker_id,
                self.source,
            ):
                raise ValueError("Record identity conflicts with enrolled batch identity.")
            if record.sequence is None:
                if record.event["first"] != cursor + 1:
                    raise ValueError("Replay gap must begin immediately after committed progress.")
                cursor = record.event["last"]
            else:
                if int(record.sequence) != cursor + 1:
                    raise ValueError(
                        "Missing or repeated position: represent missing ranges explicitly."
                    )
                cursor += 1
        return self

    @property
    def last_sequence(self) -> str:
        last = self.records[-1]
        return last.sequence if last.sequence is not None else str(last.event["last"])


class Subject(Contract):
    namespace: Annotated[str, Field(pattern=r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")]
    pod_uid: Identifier


class Rule(Contract):
    id: Identifier
    version: Annotated[str, Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")]


class Coverage(Contract):
    complete: bool
    reasons: Annotated[list[Annotated[str, Field(max_length=256)]], Field(max_length=32)]


class Finding(Contract):
    schema_version: Literal[1]
    finding_id: Identifier
    cluster_uid: Identifier
    subject: Subject
    rule: Rule
    severity: Literal["low", "medium", "high", "critical"]
    confidence: Literal["supported", "uncertain"]
    evidence_ids: Annotated[list[Identifier], Field(min_length=1, max_length=64)]
    coverage: Coverage
    recommended_action: Literal["consider-pause", "review"]
    mode: Mode


class Decision(Contract):
    schema_version: Literal[1] = 1
    idempotency_key: Identifier
    expected_revision: Annotated[int, Field(ge=1)]
    action: Literal["acknowledge", "retain", "release-own-hold"]
    reason: Annotated[str, Field(min_length=1, max_length=1024)]


class Assessment(Contract):
    schema_version: Literal[1]
    assessment_id: Identifier
    incident_id: Identifier
    incident_revision: Annotated[int, Field(ge=1)]
    input_digest: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    verdict: Literal["benign", "malicious", "uncertain"]
    evidence_ids: Annotated[list[Identifier], Field(max_length=64)]
    explanation: Annotated[str, Field(max_length=2048)]
    limitations: Annotated[list[Annotated[str, Field(max_length=256)]], Field(max_length=32)]
    judge_identity: Identifier
    completion: Literal["completed", "timed-out", "failed", "invalid"]


class JudgeRequest(Contract):
    schema_version: Literal[1]
    assessment_id: Identifier
    incident_id: Identifier
    incident_revision: Annotated[int, Field(ge=1)]
    input_digest: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    finding: Finding
    evidence_complete: bool
    deadline_ns: Counter


def normalize(record: Record, mode: Mode, raw_ref: str) -> dict[str, Any]:
    event = record.event
    kind = event.get("kind")
    coverage = kind in {
        "replay-loss",
        "coverage",
        "gap",
        "error",
        "upstream-loss",
        "collector-loss",
        "control-error",
        "reconnect",
    }
    state = kind in {"session", "capture", "runtime"}
    entities = []
    for target in event.get("targets", [])[:32]:
        if not isinstance(target, dict) or target.get("side") == "destination":
            continue
        namespace, uid = target.get("namespace"), target.get("pod_uid")
        if not isinstance(namespace, str) or not re.fullmatch(r"[a-z0-9-]{1,63}", namespace):
            continue
        if not isinstance(uid, str) or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,253}", uid):
            continue
        entities.append(
            {
                "namespace": namespace,
                "pod_uid": uid,
                "pod_name": target.get("pod"),
                "attribution": "source_reported",
            }
        )
    facts = dict(event)
    if record.source == "network" and isinstance(event.get("details"), dict):
        facts["verdict"] = event["details"].get("verdict")
    signals = {
        "packets": "packet",
        "activity": "guest_syscall",
        "runtime": "runtime_diagnostic",
        "tetragon": "log",
        "application": "log",
    }
    native = event["origin"] if record.source in NATIVE_SOURCES else None
    return {
        "schema_version": 1,
        "event_id": record.event_id(),
        "cluster_uid": record.cluster_uid,
        "signal": (
            "coverage"
            if coverage
            else "metric"
            if kind == "health"
            else "control"
            if state
            else signals.get(record.source, record.source)
        ),
        "source_position": {
            "kind": "network" if record.source in NETWORK_SOURCES else "adapter",
            "schema_version": record.schema_version,
            "broker_id": record.broker_id,
            "source": record.source,
            "sequence": record.sequence,
            **(
                {
                    "native": {key: value for key, value in native.items() if key != "details"},
                    "adapter_epoch": record.agent_epoch,
                }
                if native is not None
                else {}
            ),
        },
        "capture_id": native.get("stream_id") if native is not None else event.get("capture_id"),
        "agent_epoch": native.get("agent_epoch") if native is not None else record.agent_epoch,
        "capture_policy": event.get("capture_policy"),
        "source_time_ns": None,
        "observed_time_ns": record.received_at_ns,
        "ingested_time_ns": str(time.time_ns()),
        "entities": entities,
        "trace_context": None,
        "facts": facts,
        "raw_ref": raw_ref,
        "completeness": {
            "state": "partial" if coverage or record.source == "http" else "unknown",
            "reasons": ["source-coverage-event"]
            if coverage
            else ["source-completeness-not-attested"],
        },
        "mode": mode,
    }
