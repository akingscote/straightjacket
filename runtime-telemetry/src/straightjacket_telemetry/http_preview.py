"""Bounded decoded HTTP previews shared by downstream consumers."""

import base64
import json
import zlib
from typing import Any


class _GzipPreview:
    def __init__(self) -> None:
        self.decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self.remaining = 2048


class _BodyPreview:
    def __init__(self, encoding: str) -> None:
        self.encoding = encoding
        self.gzip = _GzipPreview() if encoding == "gzip" else None

    def accept(self, body: bytes) -> dict[str, Any]:
        if self.encoding == "gzip":
            if self.gzip is None:
                return {
                    "preview": "",
                    "preview_only": True,
                    "preview_note": "Preview limit reached.",
                }
            value = self.gzip.decoder.decompress(body, self.gzip.remaining)
            self.gzip.remaining -= len(value)
            limited = self.gzip.remaining == 0
            complete = self.gzip.decoder.eof
            if limited:
                self.gzip = None
            return {
                "preview": value.decode("utf-8", "replace"),
                "decoded_preview_bytes": len(value),
                "preview_only": limited or not complete,
            }
        if self.encoding not in ("", "identity"):
            return {
                "preview": "",
                "preview_only": True,
                "preview_note": f"Unsupported content encoding {self.encoding}; use raw records.",
            }
        return {
            "preview": body[:2048].decode("utf-8", "replace"),
            "preview_only": len(body) > 2048,
        }


class HttpPreview:
    def __init__(self) -> None:
        self.pending: dict[tuple[str, int, int], tuple[int, int, bytearray]] = {}
        self.size = 0
        self.bodies: dict[tuple[str, int, str], _BodyPreview] = {}

    def accept(self, event: dict[str, Any]) -> dict[str, Any] | None:
        if event.get("kind") != "record-chunk":
            if event.get("kind") in ("replay-loss", "gap", "collector-loss", "upstream-loss"):
                self.pending.clear()
                self.bodies.clear()
                self.size = 0
            if event.get("kind") in ("trace-end", "trace-error"):
                identity = (event.get("capture_id"), event.get("trace"))
                for body_key in list(self.bodies):
                    if body_key[:2] == identity:
                        del self.bodies[body_key]
            return event
        key = (event["capture_id"], event["trace"], event["message"])
        part, parts = event["part"], event["parts"]
        if type(part) is not int or type(parts) is not int or not 0 <= part < parts <= 512:
            raise ValueError("Invalid HTTP preview framing.")
        if part == 0:
            if key in self.pending or len(self.pending) >= 8:
                raise ValueError("HTTP preview concurrency exceeded.")
            self.pending[key] = (0, parts, bytearray())
        if key not in self.pending:
            raise ValueError(
                "HTTP preview began mid-message; full records remain in broker replay."
            )
        expected, total, data = self.pending[key]
        if expected != part or parts != total:
            raise ValueError("HTTP preview chunk gap.")
        chunk = base64.b64decode(event["data"], validate=True)
        if self.size + len(chunk) > 4 * 1024 * 1024:
            raise ValueError(
                "HTTP viewer assembly exceeded 4 MiB; source collection is unaffected."
            )
        data.extend(chunk)
        self.size += len(chunk)
        self.pending[key] = (part + 1, total, data)
        if part + 1 != total:
            return None
        del self.pending[key]
        self.size -= len(data)
        message = json.loads(data)
        phase = next(
            name
            for name in (
                "request_headers",
                "response_headers",
                "request_body",
                "response_body",
                "request_trailers",
                "response_trailers",
            )
            if name in message
        )
        value = message[phase]
        body_key = (event["capture_id"], event["trace"], phase.split("_")[0])
        preview: dict[str, Any] = {
            "kind": "http",
            "phase": phase,
            "capture_id": event["capture_id"],
            "trace": event["trace"],
            "message": event["message"],
        }
        if phase.endswith("_body"):
            body = base64.b64decode(value.get("body", ""), validate=True)
            state = self.bodies.get(body_key)
            preview.update(
                body_bytes=len(body),
                content_encoding=(state.encoding or "identity") if state else "unknown",
                **(state or _BodyPreview("")).accept(body),
            )
            if state is None:
                preview["preview_note"] = "Headers were not observed; content encoding is unknown."
                preview["preview_only"] = True
            if value.get("end_of_stream"):
                self.bodies.pop(body_key, None)
        else:
            headers = value.get("headers", value.get("trailers", {})).get("headers", [])
            if phase.endswith("_headers"):
                if body_key not in self.bodies and len(self.bodies) >= 128:
                    raise ValueError("HTTP body preview concurrency exceeded.")
                encoding = ""
                for header in headers:
                    if header["key"].lower() == "content-encoding":
                        encoding = (
                            (
                                base64.b64decode(header["raw_value"], validate=True).decode()
                                if "raw_value" in header
                                else header.get("value", "")
                            )
                            .strip()
                            .lower()
                        )
                if len(encoding) > 128:
                    raise ValueError("HTTP content encoding exceeds the preview limit.")
                self.bodies[body_key] = _BodyPreview(encoding)
            preview["headers"] = [
                {
                    "name": h["key"][:128],
                    "value": (
                        base64.b64decode(h["raw_value"], validate=True).decode("utf-8", "replace")
                        if "raw_value" in h
                        else h.get("value", "")
                    )[:1024],
                }
                for h in headers[:16]
            ]
            preview["preview_only"] = True
        return preview


def preview_record(record: dict[str, Any], decoder: HttpPreview) -> dict[str, Any] | None:
    event = decoder.accept(record["event"])
    if event is None:
        return None
    metadata = {k: v for k, v in record["event"].items() if k not in ("data", "part", "parts")}
    return {**record, "event": {**metadata, **event}}


def format_preview(record: dict[str, Any]) -> str:
    event = record["event"]

    def text(value: Any) -> str:
        return "".join(
            character if " " <= character <= "~" else json.dumps(character, ensure_ascii=True)[1:-1]
            for character in str(value)
        )

    kind = event.get("phase", event["kind"])
    target = "/".join(str(event[name]) for name in ("namespace", "pod") if event.get(name))
    identity = f"[HTTP {text(kind)}] {text(target or 'cluster')} seq={record.get('sequence')}"
    for name in ("capture_id", "trace", "pod_uid"):
        if name in event:
            identity += f" {name}={text(event[name])}"
    if event["kind"] != "http":
        details = {
            key: value
            for key, value in event.items()
            if key
            not in (
                "kind",
                "namespace",
                "pod",
                "pod_uid",
                "capture_id",
                "trace",
                "source",
                "collector",
                "context",
                "cluster_uid",
                "lease",
                "targets",
            )
        }
        return identity + " " + json.dumps(details, ensure_ascii=True, separators=(",", ":"))
    phase = event["phase"]
    headers = event.get("headers", [])
    values = {header["name"].lower(): header["value"] for header in headers}
    label = phase.removesuffix("_headers").replace("_", " ").upper()
    heading = f"{'>>>' if phase.startswith('request_') else '<<<'} {label}"
    if "trace" in event:
        heading += f" #{text(event['trace'])}"
    if phase == "request_headers":
        authority = values.get(":authority", values.get("host", ""))
        url = authority + values.get(":path", "")
        if values.get(":scheme") and authority:
            url = values[":scheme"] + "://" + url
        summary = " ".join(value for value in (values.get(":method"), url) if value)
        heading += "  " + text(summary or "(request line not observed)")
    elif phase == "response_headers":
        heading += "  HTTP " + text(values.get(":status", "(status not observed)"))
    if "body_bytes" in event:
        heading += (
            f"  ({event['body_bytes']} bytes; {text(event['content_encoding'])}"
            f"{'; partial preview' if event['preview_only'] else ''})"
        )
    lines = ["", heading]
    if phase.endswith("_headers"):
        context = text(target or "cluster")
        if event.get("capture_id"):
            context += " | capture=" + text(event["capture_id"])
        lines.append("  " + context)
    if headers:
        lines.append("  Headers (bounded preview):")
    for header in headers:
        lines.append(f"    {text(header['name'])}: {text(header['value'])}")
    if "body_bytes" in event:
        if event.get("preview"):
            body = event["preview"]
            if not event["preview_only"] and body.lstrip().startswith(("{", "[")):
                try:
                    body = json.dumps(json.loads(body), ensure_ascii=True, indent=2)
                except json.JSONDecodeError:
                    pass
                except RecursionError:
                    lines.append("  JSON nesting exceeds formatting limits; raw preview follows.")
            if len(body) > 8192:
                body = body[:8192]
                lines.append(
                    "  Formatted preview limited to 8192 characters; raw replay unchanged."
                )
            lines.extend("    " + text(line) for line in body.split("\n"))
    if event.get("preview_note"):
        lines.append("  " + text(event["preview_note"]))
    return "\n".join(lines) + "\n"
