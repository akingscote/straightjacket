"""Transport-neutral target validation and versioned telemetry records."""

import json
import re
import secrets
from collections.abc import Collection
from datetime import UTC, datetime
from typing import Any

from straightjacket_telemetry import SCHEMA_VERSION
from straightjacket_telemetry.guest_protocol import decode_frame

RUNTIME_NAMESPACE = "straightjacket-runtime"


def validate_target(namespace: str, pod: str, uid: str) -> None:
    if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", namespace):
        raise ValueError("A valid workload namespace is required.")
    if len(pod) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", part) for part in pod.split(".")
    ):
        raise ValueError("A valid Pod name is required.")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,99}", uid):
        raise ValueError("A Pod instance UID is required.")


def select_target(
    namespace: str,
    name: str,
    uid: str,
    system_namespaces: Collection[str],
    pod: dict[str, Any],
    daemon: dict[str, Any],
    installers: list[dict[str, Any]],
) -> dict[str, Any]:
    validate_target(namespace, name, uid)
    if not system_namespaces or namespace in system_namespaces:
        raise ValueError("Telemetry requires a non-system workload namespace.")
    if (
        pod["metadata"]["uid"] != uid
        or pod["metadata"]["name"] != name
        or pod["metadata"]["namespace"] != namespace
        or pod["spec"].get("runtimeClassName") != "gvisor"
        or pod["status"].get("phase") != "Running"
        or not pod["spec"].get("nodeName")
    ):
        raise ValueError("Select the current instance of a running gVisor workload Pod.")
    containers = pod["status"].get("containerStatuses", [])
    container = next((item for item in containers if "running" in item.get("state", {})), None)
    if container is None or not re.fullmatch(
        r"containerd://[a-f0-9]{64}", container.get("containerID", "")
    ):
        raise ValueError("The Pod has no running containerd application container.")
    owned = [
        item
        for item in installers
        if item.get("metadata", {}).get("namespace") == RUNTIME_NAMESPACE
        and item.get("spec", {}).get("nodeName") == pod["spec"]["nodeName"]
        and any(
            owner.get("uid") == daemon["metadata"]["uid"] and owner.get("kind") == "DaemonSet"
            for owner in item["metadata"].get("ownerReferences", [])
        )
        and item.get("status", {}).get("phase") == "Running"
    ]
    if len(owned) != 1:
        raise ValueError("No unique owned gVisor node installer is available.")
    return {
        "installer": owned[0]["metadata"]["name"],
        "options": {
            "schema_version": SCHEMA_VERSION,
            "container_id": container["containerID"].removeprefix("containerd://"),
            "pod_uid": uid,
            "namespace": namespace,
            "pod": name,
            "lease": secrets.token_hex(12),
        },
    }


def decode_message(line: bytes) -> dict[str, Any]:
    if len(line) > 100_000:
        raise ValueError("Telemetry message exceeds its wire limit.")
    value = json.loads(line)
    if not isinstance(value, dict):
        raise ValueError("Expected a telemetry object.")
    if value.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported telemetry message schema version.")
    kind = value.get("kind")
    if kind == "frame":
        value = {
            "kind": "guest-syscall",
            "capture_generation": int(value["generation"]),
            **decode_frame(value["data"]),
        }
    elif kind == "runtime-log":
        if (
            (
                value.get("level") not in ("warning", "info", "debug")
                and not (value.get("level") is None and value.get("format") == "unstructured")
            )
            or not isinstance(value.get("msg"), str)
            or (
                not isinstance(value.get("time"), str)
                and not (value.get("time") is None and value.get("format") == "unstructured")
            )
        ):
            raise ValueError("Invalid native runtime diagnostic record.")
    elif kind not in ("capture", "runtime", "health", "gap"):
        raise ValueError("Unknown telemetry record kind.")
    return value


def envelope(
    value: dict[str, Any],
    *,
    source: str,
    context: str,
    cluster_uid: str,
    namespace: str,
    pod: str,
    pod_uid: str,
    stream_id: str,
    sequence: int | None,
    agent_epoch: str | None = None,
    received_at: str | None = None,
) -> dict[str, Any]:
    native_time = value.get("time", value.get("context_data", {}).get("time_ns"))
    return {
        "schema_version": SCHEMA_VERSION,
        "source": source,
        "kind": value["kind"],
        "context": context,
        "cluster_uid": cluster_uid,
        "namespace": namespace,
        "pod": pod,
        "pod_uid": pod_uid,
        "stream_id": stream_id,
        "sequence": sequence,
        "agent_epoch": agent_epoch,
        "time": received_at or datetime.now(UTC).isoformat(),
        "native_timestamp": native_time,
        "native_timestamp_format": (
            "rfc3339" if value["kind"] == "runtime-log" else "unix_nanoseconds"
        )
        if native_time is not None
        else None,
        "details": {key: item for key, item in value.items() if key != "kind"},
    }
