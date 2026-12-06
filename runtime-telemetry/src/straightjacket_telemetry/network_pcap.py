"""Ethernet PCAP export of retained observations, not proof of complete coverage."""

import base64
import contextlib
import hashlib
import json
import os
import struct
from pathlib import Path
from types import TracebackType
from typing import Any, BinaryIO, TextIO

LINK_TYPES = (1, 113)


def header(link_type: int = 1) -> bytes:
    if type(link_type) is not int or link_type not in LINK_TYPES:
        raise ValueError("Unsupported PCAP link type.")
    return struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 262_144, link_type)


def packet(event: dict[str, Any], *, link_type: int = 1) -> bytes:
    if (
        event.get("kind") != "packet"
        or type(event.get("link_type")) is not int
        or type(link_type) is not int
        or link_type not in LINK_TYPES
        or event["link_type"] != link_type
    ):
        raise ValueError("PCAP packet does not match the selected Ethernet or Linux cooked type.")
    data = base64.b64decode(event["data"], validate=True)
    original, captured = event["original_length"], event["captured_length"]
    if (
        type(original) is not int
        or type(captured) is not int
        or not 0 < captured <= original <= 0xFFFFFFFF
        or captured != len(data)
        or captured > 262_144
    ):
        raise ValueError("Invalid packet lengths.")
    timestamp = int(event["timestamp_ns"])
    seconds, nanoseconds = divmod(timestamp, 1_000_000_000)
    if not 0 <= seconds <= 0xFFFFFFFF:
        raise ValueError("Invalid packet timestamp.")
    return struct.pack("<IIII", seconds, nanoseconds, captured, original) + data


class Export:
    """Keep payload and provenance together; publish PCAP last as the completion marker."""

    def __init__(
        self,
        path: Path,
        metadata: Path | None,
        identity: dict[str, Any],
        *,
        link_type: int = 1,
    ) -> None:
        self.path, self.metadata, self.identity, self.link_type = (
            path,
            metadata,
            identity,
            link_type,
        )
        self.partial = path.with_suffix(path.suffix + ".partial")
        self.metadata_partial = (
            metadata.with_suffix(metadata.suffix + ".partial") if metadata else None
        )
        self.stack = contextlib.ExitStack()
        self.output: BinaryIO | None = None
        self.sidecar: TextIO | None = None
        self.packets = 0
        self.records = 0
        self.digest = hashlib.sha256()

    def __enter__(self) -> "Export":
        paths = [self.path, self.partial]
        if self.metadata is not None and self.metadata_partial is not None:
            paths.extend([self.metadata, self.metadata_partial])
        if len({path.absolute() for path in paths}) != len(paths):
            raise ValueError("PCAP and metadata paths must be distinct.")
        if any(os.path.lexists(path) for path in paths):
            raise ValueError("Refusing to overwrite an existing export or partial file.")
        prefix = header(self.link_type)
        try:
            descriptor = os.open(
                self.partial, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600
            )
            self.output = self.stack.enter_context(os.fdopen(descriptor, "wb"))
            self.output.write(prefix)
            self.digest.update(prefix)
            if self.metadata_partial is not None:
                descriptor = os.open(
                    self.metadata_partial,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                    0o600,
                )
                self.sidecar = self.stack.enter_context(os.fdopen(descriptor, "w"))
                self.sidecar.write(
                    json.dumps(
                        {
                            "schema_version": 1,
                            "kind": "pcap-export",
                            "link_type": self.link_type,
                            **self.identity,
                        }
                    )
                    + "\n"
                )
            return self
        except BaseException:
            self.stack.close()
            raise

    def append(self, record: dict[str, Any]) -> None:
        assert self.output is not None
        event = record["event"]
        provenance = dict(record)
        if event.get("kind") == "packet":
            if event.get("link_type") != self.link_type:
                raise ValueError("Cannot mix packet link types in one PCAP.")
            encoded = packet(event, link_type=self.link_type)
            provenance["pcap_offset"] = self.output.tell()
            self.output.write(encoded)
            self.digest.update(encoded)
            self.packets += 1
            provenance["pcap_packet"] = self.packets
            provenance["event"] = {key: value for key, value in event.items() if key != "data"}
        if self.sidecar is not None:
            self.sidecar.write(json.dumps(provenance, separators=(",", ":")) + "\n")
        self.records += 1

    def commit(self) -> dict[str, Any]:
        if self.sidecar is not None:
            self.sidecar.write(
                json.dumps(
                    {
                        "schema_version": 1,
                        "kind": "pcap-export-end",
                        "pcap_sha256": self.digest.hexdigest(),
                        "packets": self.packets,
                        "records": self.records,
                    }
                )
                + "\n"
            )
        for stream in (self.output, self.sidecar):
            if stream is not None:
                stream.flush()
                os.fsync(stream.fileno())
        self.stack.close()
        if self.metadata is not None and self.metadata_partial is not None:
            os.link(self.metadata_partial, self.metadata)
            self.metadata_partial.unlink()
        os.link(self.partial, self.path)
        self.partial.unlink()
        return {
            "file": str(self.path),
            "metadata_file": str(self.metadata) if self.metadata else None,
            "packets": self.packets,
            "records": self.records,
            "link_type": self.link_type,
            "pcap_sha256": self.digest.hexdigest(),
            **self.identity,
            "coverage": "Retained observations only; consult source loss/coverage metadata.",
        }

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.stack.close()
