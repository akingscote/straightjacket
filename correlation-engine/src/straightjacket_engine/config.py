"""Explicit service configuration; production secrets are supplied by Kubernetes."""

import json
import os
import re
from dataclasses import dataclass
from ipaddress import ip_network
from pathlib import Path
from typing import Any

from pydantic import Field, model_validator

from .models import Contract, Identifier, Mode, Subject


class Producer(Contract):
    producer_id: Identifier
    cluster_uid: Identifier
    broker_id: Identifier
    actor: str = Field(pattern=r"^system:serviceaccount:straightjacket-processing:[a-z0-9-]+$")
    mode: Mode

    @model_validator(mode="after")
    def scoped_actor(self) -> "Producer":
        name = "engine-replay" if self.mode == "replay" else "engine-bridge"
        if self.actor != f"system:serviceaccount:straightjacket-processing:{name}":
            raise ValueError("Producer identity must match its live/replay authority.")
        return self


class Target(Subject):
    pod_name: str = Field(pattern=r"^[a-z0-9][a-z0-9.-]{0,252}$")


@dataclass(frozen=True)
class Settings:
    database_url: str
    cluster_uid: str
    evidence_directory: Path
    producers: tuple[Producer, ...]
    engine_cluster_uid: str = ""
    placement: str = "standalone"
    control_actor: str | None = None
    engine_api_cidrs: tuple[str, ...] = ()
    target_api_cidrs: tuple[str, ...] = ()
    targets: tuple[Target, ...] = ()
    control_enabled: bool = False
    max_events: int = 100_000
    max_pending: int = 20_000
    max_evidence_bytes: int = 512 * 1024 * 1024
    max_incidents: int = 10_000
    audience: str = "straightjacket-engine"
    namespace: str = "straightjacket-processing"

    @classmethod
    def from_environment(cls) -> "Settings":
        path = Path(os.environ["ENGINE_CONFIG"])
        return cls.from_mapping(
            json.loads(path.read_text()),
            database_url=os.environ["ENGINE_DATABASE_URL"],
            evidence_directory=Path(os.environ.get("ENGINE_EVIDENCE_DIRECTORY", "/data/evidence")),
        )

    @classmethod
    def from_mapping(
        cls, value: dict[str, Any], *, database_url: str, evidence_directory: Path
    ) -> "Settings":
        allowed = {
            "cluster_uid",
            "engine_cluster_uid",
            "placement",
            "control_actor",
            "engine_api_cidrs",
            "target_api_cidrs",
            "producers",
            "targets",
            "control_enabled",
            "max_events",
            "max_pending",
            "max_evidence_bytes",
            "max_incidents",
        }
        if set(value) - allowed:
            raise ValueError("Unknown engine configuration fields.")
        cluster_uid = value["cluster_uid"]
        if not isinstance(cluster_uid, str) or not cluster_uid:
            raise ValueError("An exact workload-cluster UID is required.")
        engine_uid = value.get("engine_cluster_uid")
        if not isinstance(engine_uid, str) or not engine_uid:
            raise ValueError("An independently verified engine-cluster UID is required.")
        placement = value.get("placement", "standalone")
        if placement not in ("standalone", "colocated"):
            raise ValueError("placement must be standalone or explicitly colocated.")
        if (engine_uid == cluster_uid) != (placement == "colocated"):
            raise ValueError("Separate clusters are required unless co-location is explicit.")
        enabled = value.get("control_enabled", False)
        if type(enabled) is not bool:
            raise ValueError("control_enabled must be boolean.")
        actor = value.get("control_actor")
        if actor is not None and (
            not isinstance(actor, str)
            or not re.fullmatch(
                r"system:serviceaccount:[a-z0-9][a-z0-9-]{0,62}:[a-z0-9][a-z0-9-]{0,62}",
                actor,
            )
        ):
            raise ValueError("control_actor must name the exact authorized target service account.")
        if enabled and actor is None:
            raise ValueError("An explicit target-cluster control_actor is required for control.")
        if (
            enabled
            and placement == "colocated"
            and actor != ("system:serviceaccount:straightjacket-processing:engine-coordinator")
        ):
            raise ValueError("Co-location must use its local coordinator service-account identity.")
        peers = {}
        for key in ("engine_api_cidrs", "target_api_cidrs"):
            values = value.get(key, [])
            if not isinstance(values, list) or len(values) > 16:
                raise ValueError(f"{key} must contain at most 16 exact API peer addresses.")
            if any(not isinstance(v, str) or ip_network(v).num_addresses != 1 for v in values):
                raise ValueError(f"{key} permits only /32 or /128 API peers, not broad egress.")
            peers[key] = tuple(values)
        if not peers["engine_api_cidrs"]:
            raise ValueError("Verified engine API service/endpoint addresses are required.")
        if enabled and placement == "standalone" and not peers["target_api_cidrs"]:
            raise ValueError("Standalone control requires reviewed target API peer addresses.")
        limits = {}
        for name, default, maximum in (
            ("max_events", 100_000, 1_000_000),
            ("max_pending", 20_000, 100_000),
            ("max_evidence_bytes", 512 * 1024 * 1024, 64 * 1024**3),
            ("max_incidents", 10_000, 100_000),
        ):
            limit = value.get(name, default)
            if type(limit) is not int or not 1 <= limit <= maximum:
                raise ValueError(f"{name} must be an integer in 1..{maximum}.")
            limits[name] = limit
        producers = tuple(Producer.model_validate(p) for p in value["producers"])
        if len(producers) > 64 or len({p.producer_id for p in producers}) != len(producers):
            raise ValueError("Producer enrolment must be unique and bounded.")
        if any(p.cluster_uid != cluster_uid for p in producers):
            raise ValueError("All producers must belong to this exact cluster.")
        targets = tuple(Target.model_validate(p) for p in value.get("targets", []))
        if len(targets) > 64:
            raise ValueError("At most 64 exact Pod targets may be enrolled.")
        return cls(
            database_url=database_url,
            cluster_uid=cluster_uid,
            evidence_directory=evidence_directory,
            producers=producers,
            engine_cluster_uid=engine_uid,
            placement=placement,
            control_actor=actor,
            engine_api_cidrs=peers["engine_api_cidrs"],
            target_api_cidrs=peers["target_api_cidrs"],
            targets=targets,
            control_enabled=enabled,
            max_events=limits["max_events"],
            max_pending=limits["max_pending"],
            max_evidence_bytes=limits["max_evidence_bytes"],
            max_incidents=limits["max_incidents"],
        )

    def producer(self, producer_id: str) -> Producer:
        for producer in self.producers:
            if producer.producer_id == producer_id:
                return producer
        raise PermissionError("Producer is not enrolled.")
