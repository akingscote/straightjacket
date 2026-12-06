"""Private explicit capture files, separate from the bounded browser history."""

import base64
import fcntl
import json
import os
import secrets
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from straightjacket_telemetry.processes import OperationError


class CaptureFile:
    def __init__(
        self, directory: Path, context: str, namespace: str, pod: str, pod_uid: str
    ) -> None:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if directory.is_symlink():
            raise OperationError("Capture directories must not be symbolic links.", 409)
        directory.chmod(0o700)
        if shutil.disk_usage(directory).free < 512 * 1024 * 1024:
            raise OperationError("Capture needs at least 512 MiB of free disk reserve.", 409)
        self.id = secrets.token_hex(16)
        self.path = directory / (self.id + ".jsonl")
        self.manifest = directory / (self.id + ".json")
        descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        self.file = os.fdopen(descriptor, "wb", buffering=0)
        fcntl.flock(self.file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.info: dict[str, Any] = {
            "id": self.id,
            "context": context,
            "namespace": namespace,
            "pod": pod,
            "pod_uid": pod_uid,
            "started": datetime.now(UTC).isoformat(),
            "state": "recording",
            "bytes": 0,
            "records": 0,
            "path": str(self.path.resolve()),
            "format": "JSONL with full Envoy ProcessingRequest messages; body bytes are base64",
        }
        self.partial: dict[tuple[int, int], dict[int, bytes]] = {}
        self.expected: dict[tuple[int, int], int] = {}
        self.active: dict[int, set[str]] = {}
        self.sequence: dict[int, int] = {}
        self.incomplete = 0
        self.save_manifest()

    def save_manifest(self) -> None:
        temporary = self.manifest.with_suffix(".pending")
        descriptor = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "w") as handle:
            json.dump(self.info, handle)
        os.replace(temporary, self.manifest)

    def append(self, value: dict[str, Any], *, control: bool = False) -> None:
        data = (json.dumps(value, separators=(",", ":")) + "\n").encode()
        if not control and shutil.disk_usage(self.path.parent).free < len(data) + 512 * 1024 * 1024:
            raise OSError("Capture stopped to preserve a 512 MiB disk reserve")
        offset = 0
        while offset < len(data):
            written = self.file.write(data[offset:])
            if written is None or written <= 0:
                raise OSError("Capture file write did not make progress")
            offset += written
            self.info["bytes"] += written
        self.info["records"] += 1

    def accept(self, value: dict[str, Any]) -> dict[str, Any] | None:
        kind = value.get("kind")
        if kind == "record-chunk":
            trace, message = value["trace"], value["message"]
            part, total = value["part"], value["parts"]
            if (
                any(type(v) is not int for v in (trace, message, part, total))
                or trace < 1
                or message < 1
                or not 0 <= part < total <= 512
            ):
                raise ValueError("Invalid HTTP capture framing")
            key = (trace, message)
            if key not in self.partial:
                if (
                    part != 0
                    or len(self.partial) >= 8
                    or message != self.sequence.get(trace, 0) + 1
                ):
                    raise ValueError("HTTP capture message sequence or concurrency exceeded")
                self.partial[key], self.expected[key] = {}, total
            chunks = self.partial[key]
            if total != self.expected[key] or part != len(chunks):
                raise ValueError("HTTP capture chunk gap or duplicate")
            decoded = base64.b64decode(value["data"], validate=True)
            if not 0 < len(decoded) <= 16384:
                raise ValueError("Invalid HTTP capture chunk size")
            chunks[part] = decoded
            if len(chunks) != total:
                return None
            record = json.loads(b"".join(chunks[i] for i in range(total)))
            del self.partial[key], self.expected[key]
            if not isinstance(record, dict) or record.get("observability_mode") is not True:
                raise ValueError("Expected an observational HTTP message")
            phases = (
                "request_headers",
                "request_body",
                "request_trailers",
                "response_headers",
                "response_body",
                "response_trailers",
            )
            phase = next((p for p in phases if p in record), None)
            if phase is None or not isinstance(record[phase], dict):
                raise ValueError("Unknown HTTP capture message")
            if trace not in self.active:
                if len(self.active) >= 8:
                    raise ValueError("Too many active HTTP capture traces")
                self.active[trace] = set()
            self.sequence[trace] = message
            payload = record[phase]
            side = phase.split("_")[0]
            if payload.get("end_of_stream") or phase.endswith("_trailers"):
                self.active[trace].add(side)
            self.append(
                {
                    "schema_version": 1,
                    "trace": trace,
                    "message": message,
                    "time": value.get("time"),
                    "event": record,
                }
            )
            preview: dict[str, Any] = {"trace": trace, "phase": phase, "capture_id": self.id}
            if phase.endswith("_body"):
                body = base64.b64decode(payload.get("body", ""), validate=True)
                preview.update(
                    body_bytes=len(body),
                    preview=body[:2048].decode("utf-8", "replace"),
                    preview_only=len(body) > 2048,
                    full_bytes_saved=True,
                )
            else:
                headers = payload.get("headers", payload.get("trailers", {})).get("headers", [])
                if not isinstance(headers, list):
                    raise ValueError("Invalid HTTP header block")
                readable: list[dict[str, str]] = []
                path = ""
                clipped = len(headers) > 16
                for header in headers:
                    if not isinstance(header, dict) or not isinstance(header.get("key"), str):
                        raise ValueError("Invalid HTTP header")
                    name = header["key"]
                    header_value = (
                        base64.b64decode(header["raw_value"], validate=True).decode(
                            "utf-8", "replace"
                        )
                        if "raw_value" in header
                        else header.get("value", "")
                    )
                    if not isinstance(header_value, str):
                        raise ValueError("Invalid HTTP header value")
                    if name == ":path":
                        path = header_value
                    if len(readable) < 16:
                        readable.append({"name": name[:128], "value": header_value[:128]})
                        clipped |= len(name) > 128 or len(header_value) > 128
                preview.update(
                    headers=readable,
                    header_count=len(headers),
                    preview_only=clipped,
                    full_bytes_saved=True,
                )
                if path:
                    preview["path"] = path[:2048]
                    try:
                        preview["query_parameters"] = parse_qsl(
                            urlsplit(path).query[:2048], keep_blank_values=True, max_num_fields=100
                        )
                    except ValueError:
                        preview["preview_error"] = (
                            "Query preview unavailable; raw headers are saved."
                        )
                    preview["preview_only"] |= len(path) > 2048
            return preview
        if kind in ("trace-end", "trace-error"):
            trace = value["trace"]
            ended = self.active.pop(trace, set())
            self.sequence.pop(trace, None)
            complete = ended == {"request", "response"} and not any(
                k[0] == trace for k in self.partial
            )
            if not complete:
                self.incomplete += 1
            for key in [key for key in self.partial if key[0] == trace]:
                del self.partial[key], self.expected[key]
            self.append({**value, "complete": complete})
        elif kind == "health":
            if value.get("dropped"):
                self.append(value)
                raise OperationError("Node capture queue lost data; recording is incomplete")
        return None

    def close(self, error: str | None = None) -> None:
        try:
            self.info.update(
                state="failed" if error or self.partial else "stopped",
                error=error,
                incomplete_traces=self.incomplete
                + sum(ended != {"request", "response"} for ended in self.active.values())
                + len(self.partial),
                ended=datetime.now(UTC).isoformat(),
            )
            self.append(
                {
                    "schema_version": 1,
                    "kind": "capture-end",
                    "state": self.info["state"],
                    "error": error,
                    "incomplete_traces": self.info["incomplete_traces"],
                    "ended": self.info["ended"],
                },
                control=True,
            )
            os.fsync(self.file.fileno())
        except OSError:
            self.info.update(state="failed", error="Capture storage flush failed.")
            raise
        finally:
            self.file.close()
            self.save_manifest()
