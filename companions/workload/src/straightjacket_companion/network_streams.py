"""Read-only subscriptions; the independent controllers own collection lifecycle."""

import base64
import zlib
from typing import TYPE_CHECKING, Any

from straightjacket_telemetry.http_preview import HttpPreview
from straightjacket_telemetry.network_client import Client, NetworkError, default_directory
from straightjacket_telemetry.network_pcap import header, packet

from straightjacket_companion.processes import OperationError

if TYPE_CHECKING:
    from straightjacket_companion.live import Connection, Live, Stream

SOURCES = ("network", "dns", "http", "packets")


def client(connection: "Connection") -> Client:
    return Client(default_directory(connection.cluster_uid) / "broker.sock", connection.cluster_uid)


async def run(live: "Live", stream: "Stream") -> None:
    peer = client(stream.connection)
    preview = HttpPreview()
    try:
        status = await peer.status()
        stream.emit("coverage", "Independent controller status", status)
        async for record in peer.events(
            stream.selection.source,
            namespace=stream.selection.namespace,
            pod_uid=stream.selection.pod_uid,
        ):
            event = record["event"]
            if stream.selection.pod and not stream.selection.pod_uid:
                raise OperationError("Choose the exact Pod instance for broker filtering.", 409)
            stream.telemetry_position = {
                "broker_id": record["broker_id"],
                "collector_sequence": record["sequence"],
                "agent_epoch": record.get("agent_epoch"),
            }
            kind = event["kind"]
            details = event
            if kind == "packet":
                data = base64.b64decode(event["data"], validate=True)
                details = {
                    **{key: value for key, value in event.items() if key != "data"},
                    "hex_preview": data[:256].hex(" "),
                    "viewer_preview_only": True,
                }
            elif kind == "record-chunk":
                try:
                    details = preview.accept(event)
                except (ValueError, KeyError, TypeError, StopIteration, zlib.error) as error:
                    preview = HttpPreview()
                    stream.history.invalid += 1
                    stream.emit("viewer-gap", str(error), {"source_collection_affected": False})
                    continue
                if details is None:
                    continue
                kind = "http"
            summary = (
                str(details["details"].get("dns", {}).get("query", "DNS event"))
                if kind == "dns"
                else (
                    f"{details.get('direction', '')} {details['captured_length']} packet bytes"
                    if kind == "packet"
                    else f"{stream.selection.source}: {kind}"
                )
            )
            stream.emit(kind, summary, details)
            stream.status(
                "streaming",
                "Subscribed to independent collection. Stop releases only this viewer; "
                "controller gaps and coverage are shown as events.",
            )
    except NetworkError as error:
        raise OperationError(
            f"{error} Start the independent controller with mise run network-telemetry -- serve "
            "using its documented explicit context and acknowledgements.",
            409,
        ) from error


async def export_packets(connection: "Connection") -> tuple[bytes, dict[str, str]]:
    peer = client(connection)
    subscription: dict[str, Any] | None = None
    try:
        status = (await peer.status())["sources"]["packets"]
        first, end = status["sequence"] - status["retained"], status["sequence"]
        subscription = await peer.request("subscribe", source="packets", after=first)
        cursor = first
        output = bytearray(header())
        while cursor < end:
            batch = await peer.request("read", member=subscription["member"], after=cursor)
            if batch["gap"]:
                raise OperationError("Packets expired during export; retry a fresh snapshot.", 409)
            for record in batch["records"]:
                if record["sequence"] > end:
                    break
                if record["event"]["kind"] == "packet":
                    output.extend(packet(record["event"]))
                    if len(output) > 16 * 1024 * 1024:
                        raise OperationError(
                            "Retained capture exceeds the 16 MiB browser export limit. "
                            "Use the independent SDK for a ranged or streaming export.",
                            413,
                        )
            if batch["cursor"] <= cursor:
                raise OperationError("Packet replay stopped advancing.", 502)
            cursor = batch["cursor"]
        return bytes(output), {
            "Content-Disposition": 'attachment; filename="workload-packets.pcap"',
            "Cache-Control": "no-store",
            "X-Capture-First-Sequence": str(first + 1),
            "X-Capture-Last-Sequence": str(end),
            "X-Capture-Scope": "retained-window-not-lossless",
        }
    except NetworkError as error:
        raise OperationError(str(error), 409) from error
    finally:
        if subscription:
            await peer.request("release", member=subscription["member"])
