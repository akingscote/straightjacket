"""Installed native SecCheck configuration; subscribers cannot supply capture rules."""

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .wire import TelemetryError

POLICY_PATH = Path("/telemetry-policy/policy.json")
MAX_POLICY = 262_144
CONTEXT_FIELDS = {
    "time",
    "group_id",
    "thread_group_start_time",
    "container_id",
    "thread_id",
    "task_start_time",
    "credentials",
    "cwd",
    "process_name",
    "parent_thread_group_id",
    "is_exec_session",
}
IDENTITY_FIELDS = {"time", "group_id", "thread_group_start_time", "container_id"}


class CapturePolicy:
    def __init__(self, value: Any) -> None:
        if not isinstance(value, dict) or set(value) != {"profile", "policy", "trace_session"}:
            raise TelemetryError("policy", "Expected profile, policy and native trace_session.")
        for field in ("profile", "policy"):
            if not isinstance(value[field], str) or not re.fullmatch(
                r"[a-z0-9][a-z0-9-]{0,99}", value[field]
            ):
                raise TelemetryError("policy", "Invalid installed telemetry profile/policy name.")
        session = value["trace_session"]
        if (
            not isinstance(session, dict)
            or set(session) != {"name", "points"}
            or session["name"] != "Default"
            or not isinstance(session["points"], list)
            or not 1 <= len(session["points"]) <= 2000
        ):
            raise TelemetryError("policy", "Expected a native Default session with bounded points.")
        names = set()
        for point in session["points"]:
            if (
                not isinstance(point, dict)
                or set(point) != {"name", "context_fields"}
                or not isinstance(point["name"], str)
                or not re.fullmatch(
                    r"syscall/sysno/(0|[1-9][0-9]{0,3})/(enter|exit)", point["name"]
                )
                or point["name"] in names
            ):
                raise TelemetryError("policy", "Only unique raw syscall points are supported.")
            fields = point["context_fields"]
            if (
                not isinstance(fields, list)
                or not all(isinstance(field, str) for field in fields)
                or len(fields) != len(set(fields))
                or not IDENTITY_FIELDS <= set(fields) <= CONTEXT_FIELDS
            ):
                raise TelemetryError(
                    "policy", "Capture context must retain reviewed identity fields."
                )
            names.add(point["name"])
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        if len(encoded) > MAX_POLICY:
            raise TelemetryError("policy", "Installed telemetry policy exceeds its size limit.")
        self.document: dict[str, Any] = json.loads(encoded)
        self.profile = value["profile"]
        self.name = value["policy"]
        self.revision = hashlib.sha256(encoded).hexdigest()

    def summary(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "name": self.name,
            "revision": self.revision,
            "scope": "all-non-system-gvisor-pods",
            "lifetime": "while-subscribed",
            "points": len(self.document["trace_session"]["points"]),
            "configuration": "native-seccheck",
        }

    def validate_runtime(self, metadata: str) -> None:
        available = {}
        for line in metadata.splitlines():
            match = re.match(
                r"Name: (syscall/sysno/\d+/(?:enter|exit)), .*context fields: \[([^\]]*)\]",
                line,
            )
            if match:
                available[match[1]] = set(match[2].split("|"))
        for point in self.document["trace_session"]["points"]:
            if (
                point["name"] not in available
                or not set(point["context_fields"]) <= available[point["name"]]
            ):
                raise TelemetryError("policy", f"Native point/fields unavailable: {point['name']}.")

    def native(self, metadata: str, endpoint: str) -> dict[str, Any]:
        self.validate_runtime(metadata)
        return {
            **self.document["trace_session"],
            "sinks": [{"name": "remote", "config": {"endpoint": endpoint, "retries": 0}}],
        }


def load_policy(path: Path = POLICY_PATH) -> CapturePolicy:
    try:
        with path.open("rb") as source:
            data = source.read(MAX_POLICY + 1)
        if len(data) > MAX_POLICY:
            raise TelemetryError("policy", "Installed telemetry policy exceeds its size limit.")
        return CapturePolicy(json.loads(data))
    except (OSError, ValueError, RecursionError) as error:
        raise TelemetryError(
            "policy",
            "Installed telemetry policy is unavailable or invalid; review the node configuration.",
        ) from error
