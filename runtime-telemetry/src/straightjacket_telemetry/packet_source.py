"""Validated packet-source adapter; lifecycle, fanout and persistence belong to its caller."""

import base64
import binascii
import json
import re
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import aclosing
from typing import Any, cast

from straightjacket_telemetry import kubernetes
from straightjacket_telemetry.packet import IDENTITY_FIELDS, MAX_RECORD, SCHEMA_VERSION, SNAPLEN


def packet_bytes(value: dict[str, Any]) -> bytes:
    if (
        type(value.get("link_type")) is not int
        or value["link_type"] != 1
        or type(value.get("captured_length")) is not int
        or type(value.get("original_length")) is not int
        or not 14 <= value["captured_length"] <= SNAPLEN
        or not value["captured_length"] <= value["original_length"] <= 0xFFFFFFFF
        or type(value.get("truncated")) is not bool
        or value["truncated"] != (value["captured_length"] < value["original_length"])
        or (value["truncated"] and value["captured_length"] != SNAPLEN)
        or not isinstance(value.get("data"), str)
        or len(value["data"]) > ((SNAPLEN + 2) // 3) * 4
    ):
        raise ValueError("Invalid packet link type or captured/original lengths.")
    try:
        data = base64.b64decode(value["data"], validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError("Invalid packet base64.") from error
    if len(data) != value["captured_length"] or base64.b64encode(data).decode() != value["data"]:
        raise ValueError("Packet base64 length does not match captured_length.")
    return data


def timestamp_ns(value: dict[str, Any]) -> int:
    timestamp = value.get("timestamp_ns")
    if not isinstance(timestamp, str) or not re.fullmatch(r"[0-9]{1,20}", timestamp):
        raise ValueError("Invalid packet nanosecond timestamp.")
    return int(timestamp)


def validate_record(
    line: bytes, options: dict[str, Any], capture: dict[str, Any] | None
) -> dict[str, Any]:
    if len(line) > MAX_RECORD:
        raise ValueError("Packet record exceeded its bounded wire limit.")
    value = json.loads(line)
    if (
        not isinstance(value, dict)
        or type(value.get("schema_version")) is not int
        or value["schema_version"] != SCHEMA_VERSION
        or value.get("source") != "packet"
        or any(value.get(key) != options[key] for key in IDENTITY_FIELDS)
        or not isinstance(value.get("sandbox_id"), str)
        or not re.fullmatch(r"[a-f0-9]{64}", value["sandbox_id"])
        or not isinstance(value.get("capture_id"), str)
        or not re.fullmatch(r"[a-f0-9]{32}", value["capture_id"])
    ):
        raise ValueError("Packet source version or target identity mismatch.")
    if capture is not None and any(
        value[key] != capture[key] for key in ("sandbox_id", "capture_id")
    ):
        raise ValueError("Packet sandbox/capture identity changed.")
    kind = value.get("kind")
    if capture is None and kind != "capture":
        raise ValueError("Packet source omitted its capture-point metadata.")
    if kind == "capture":
        if (
            capture is not None
            or value.get("link_type") != 1
            or value.get("snaplen") != SNAPLEN
            or value.get("capture_point") != "sandbox-network-namespace-ethernet-af_packet"
            or not isinstance(value.get("interfaces"), list)
            or not 1 <= len(value["interfaces"]) <= 16
            or any(
                not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", name)
                for name in value["interfaces"]
            )
            or not isinstance(value.get("limitations"), list)
            or not value["limitations"]
            or not all(isinstance(item, str) for item in value["limitations"])
        ):
            raise ValueError("Invalid packet capture-point metadata.")
    elif kind == "packet":
        packet_bytes(value)
        timestamp_ns(value)
        if (
            capture is None
            or value.get("interface") not in capture["interfaces"]
            or value.get("direction") not in ("ingress", "egress", "unknown")
            or value.get("timestamp_source")
            not in ("kernel_software_realtime", "collector_realtime_after_recvmsg")
            or type(value.get("sequence")) is not int
            or value["sequence"] < 1
        ):
            raise ValueError("Invalid packet interface, sequence, direction or timestamp source.")
    elif kind == "health":
        if any(
            type(value.get(key)) is not int or value[key] < 0
            for key in (
                "received",
                "kernel_packets",
                "kernel_socket_drops",
                "collector_dropped",
                "truncated_packets",
                "malformed_packets",
            )
        ):
            raise ValueError("Invalid packet loss counters.")
        if "final" in value and (
            value["final"] is not True
            or value.get("stop_reason") not in ("cancelled", "lifetime-expired")
        ):
            raise ValueError("Invalid packet shutdown status.")
    else:
        raise ValueError("Unknown packet source record kind.")
    return value


async def follow_packets(
    kube: kubernetes.Kubernetes,
    pod: dict[str, Any],
    publish: Callable[[dict[str, Any]], Awaitable[None]],
) -> None:
    """Follow one exact sandbox until cancellation/expiry; never reconnect or pause it."""
    metadata = pod["metadata"]
    if not kube.cluster_uid:
        raise ValueError("Packet capture requires a connected, identity-checked Kubernetes client.")
    try:
        await kube.check_identity()
        target = await kube.target(metadata["namespace"], metadata["name"], metadata["uid"])
        await kube.check_identity()
    except TimeoutError as error:
        raise RuntimeError("Packet source discovery timed out.") from error
    options = {
        "schema_version": SCHEMA_VERSION,
        **{key: target["options"][key] for key in IDENTITY_FIELDS if key != "node"},
        "node": pod["spec"]["nodeName"],
    }
    command = [
        *kube.base,
        "--request-timeout=0",
        "exec",
        "-n",
        "straightjacket-runtime",
        target["installer"],
        "-c",
        "installer",
        "--",
        "python",
        "/installer/telemetry_packet.py",
        json.dumps(options, separators=(",", ":")),
    ]
    capture = None
    last_sequence = 0
    final = False
    async with aclosing(cast(AsyncGenerator[bytes, None], kubernetes.lines(command))) as stream:
        async for line in stream:
            value = validate_record(line, options, capture)
            if final:
                raise ValueError("Packet source emitted records after final health.")
            if value["kind"] == "capture":
                capture = value
            elif value["kind"] == "packet":
                if value["sequence"] <= last_sequence:
                    raise ValueError("Packet source sequence regressed.")
                last_sequence = value["sequence"]
            elif value.get("final"):
                final = True
            await publish(value)
    if capture is None or not final:
        raise RuntimeError(
            "Packet source ended without final health; capture has an unmeasured gap."
        )
