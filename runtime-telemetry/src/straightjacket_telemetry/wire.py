"""Standard-library node protocol and bounded producer-side replay."""

import base64
import collections
import json
import re
import struct
from datetime import UTC, datetime
from typing import Any

VERSION = 1
MAX_REQUEST = 16_384
MAX_RESPONSE = 524_288
MAX_MESSAGE = 100_000
SOCKET_PATH = "/host/run/straightjacket-telemetry/agent.sock"
LEVELS = ("warning", "info", "debug")
TERMINAL = ("stopped", "expired", "failed")


class TelemetryError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def integer(value: Any, minimum: int, maximum: int, name: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise TelemetryError("invalid", f"{name} must be between {minimum} and {maximum}.")
    return value


def identifier(value: Any, name: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{24}", value):
        raise TelemetryError("invalid", f"Invalid {name}.")
    return value


def request(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or type(value.get("schema_version")) is not int:
        raise TelemetryError("protocol", "A versioned telemetry request is required.")
    if value["schema_version"] != VERSION:
        raise TelemetryError("protocol", "Unsupported telemetry schema version.")
    operation = value.get("operation")
    fields = {
        "describe": set(),
        "policy": {"target"},
        "open": {"target", "source", "profile", "lease_seconds", "policy_revision"},
        "read": {"after", "limit", "wait"},
        "status": set(),
        "renew": {"lease_seconds"},
        "release": set(),
        "profile": {"profile", "revision"},
        "level": {"level", "revision"},
    }
    if not isinstance(operation, str) or operation not in fields:
        raise TelemetryError("invalid", "Unknown telemetry operation.")
    allowed = fields[operation] | {"schema_version", "operation", "epoch", "member", "pod_uid"}
    if set(value) - allowed:
        raise TelemetryError("invalid", "Unsupported telemetry request fields.")
    if operation != "describe":
        identifier(value.get("member"), "member")
        identifier(value.get("epoch"), "agent epoch")
        if not isinstance(value.get("pod_uid"), str) or not re.fullmatch(
            r"[a-zA-Z0-9][a-zA-Z0-9-]{0,99}", value["pod_uid"]
        ):
            raise TelemetryError("invalid", "A Pod instance UID is required.")
    return value


def target(value: Any, pod_uid: str) -> dict[str, str]:
    fields = {"namespace", "pod", "pod_uid", "container_id"}
    if not isinstance(value, dict) or set(value) != fields:
        raise TelemetryError("invalid", "An exact Pod/CRI target is required.")
    if not all(isinstance(item, str) for item in value.values()):
        raise TelemetryError("invalid", "Target identity fields must be strings.")
    label = r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
    if not re.fullmatch(label, value["namespace"]) or len(value["pod"]) > 253:
        raise TelemetryError("invalid", "Invalid workload namespace or Pod name.")
    if not all(re.fullmatch(label, part) for part in value["pod"].split(".")):
        raise TelemetryError("invalid", "Invalid Pod name.")
    if value["pod_uid"] != pod_uid or not re.fullmatch(r"[a-f0-9]{64}", value["container_id"]):
        raise TelemetryError("invalid", "Pod/CRI target identity mismatch.")
    return dict(value)


def message(line: bytes) -> dict[str, Any]:
    if len(line) > MAX_MESSAGE:
        raise TelemetryError("protocol", "Collector message exceeded its byte limit.")
    try:
        value = json.loads(line)
    except (ValueError, UnicodeDecodeError) as error:
        raise TelemetryError("protocol", "Invalid collector JSON.") from error
    if (
        not isinstance(value, dict)
        or type(value.get("schema_version")) is not int
        or value["schema_version"] != VERSION
    ):
        raise TelemetryError("protocol", "Unsupported collector schema.")
    kind = value.get("kind")
    if kind == "frame":
        encoded = value.get("data")
        if not isinstance(encoded, str) or len(encoded) > 65_536:
            raise TelemetryError("protocol", "Invalid raw syscall frame.")
        try:
            packet = base64.b64decode(encoded, validate=True)
        except ValueError as error:
            raise TelemetryError("protocol", "Invalid frame encoding.") from error
        if not 8 <= len(packet) <= 49_152:
            raise TelemetryError("protocol", "Invalid frame length.")
        header, kind_number, _ = struct.unpack_from("<HHI", packet)
        if not 8 <= header <= len(packet) or kind_number != 6:
            raise TelemetryError("protocol", "Unexpected raw syscall frame header.")
        integer(value.get("generation"), 1, (1 << 32) - 1, "capture generation")
    elif kind in ("runtime", "capture"):
        if not isinstance(value.get("sandbox"), str) or not re.fullmatch(
            r"[a-f0-9]{64}", value["sandbox"]
        ):
            raise TelemetryError("protocol", "Invalid capture acknowledgement identity.")
        if kind == "capture" and (
            not isinstance(value.get("profile"), str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", value["profile"])
            or not isinstance(value.get("policy_revision"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", value["policy_revision"])
        ):
            raise TelemetryError("protocol", "Invalid capture acknowledgement profile.")
    elif kind == "runtime-log":
        unstructured = value.get("format") == "unstructured"
        if (
            not isinstance(value.get("msg"), str)
            or (value.get("level") not in LEVELS and not (unstructured and value["level"] is None))
            or (
                not isinstance(value.get("time"), str)
                and not (unstructured and value.get("time") is None)
            )
        ):
            raise TelemetryError("protocol", "Invalid native diagnostic record.")
    elif kind == "health":
        for field in ("received", "collector_dropped", "invalid", "oversized"):
            integer(value.get(field), 0, (1 << 64) - 1, field)
        if value.get("profile") is not None and (
            not isinstance(value["profile"], str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", value["profile"])
        ):
            raise TelemetryError("protocol", "Invalid active capture profile.")
    elif kind == "gap":
        if not isinstance(value.get("message"), str) or len(value["message"]) > 4096:
            raise TelemetryError("protocol", "Invalid collector gap.")
    else:
        raise TelemetryError("protocol", "Unknown collector record.")
    return value


class Replay:
    def __init__(self, records: int = 2000, byte_limit: int = 8 * 1024 * 1024) -> None:
        self.limit, self.byte_limit = records, byte_limit
        self.records: collections.deque[tuple[int, bytes]] = collections.deque()
        self.sequence = self.bytes = self.evicted = 0

    def append(self, value: dict[str, Any]) -> None:
        self.sequence += 1
        encoded = json.dumps(
            {
                "sequence": self.sequence,
                "received_at": datetime.now(UTC).isoformat(),
                "message": value,
            },
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode()
        if len(encoded) > self.byte_limit:
            raise TelemetryError("protocol", "Record cannot fit the replay budget.")
        self.records.append((self.sequence, encoded))
        self.bytes += len(encoded)
        while len(self.records) > self.limit or self.bytes > self.byte_limit:
            self.bytes -= len(self.records.popleft()[1])
            self.evicted += 1

    def read(self, after: int, limit: int = 128) -> dict[str, Any]:
        integer(after, 0, self.sequence, "replay cursor")
        integer(limit, 1, 128, "batch limit")
        oldest = self.records[0][0] if self.records else self.sequence + 1
        skipped = max(0, oldest - after - 1)
        selected: list[dict[str, Any]] = []
        size = 0
        for sequence, encoded in self.records:
            if sequence <= after:
                continue
            if len(selected) >= limit or size + len(encoded) > 262_144:
                break
            selected.append(json.loads(encoded))
            size += len(encoded)
        return {
            "records": selected,
            "skipped": skipped,
            "through_sequence": oldest - 1 if skipped else after,
        }
