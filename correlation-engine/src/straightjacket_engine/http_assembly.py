"""Bounded incremental HTTP-message assembly; original source chunks remain evidence."""

import base64
import hashlib
import json
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from .evidence import Evidence
from .models import Record, identity


def assemble(
    db: psycopg.Connection[dict[str, Any]], evidence: Evidence, record: Record, raw_ref: str
) -> dict[str, Any]:
    event = record.event
    capture = event.get("capture_id") or event.get("lease")
    trace, message = event.get("trace"), event.get("message")
    if not isinstance(capture, str) or not capture or type(trace) is not int:
        return {"state": "unavailable", "reason": "missing-native-capture-or-trace-identity"}
    if event.get("kind") in ("trace-end", "trace-error"):
        db.execute(
            "UPDATE http_messages SET state='partial',reason='trace-ended-with-missing-parts' "
            "WHERE broker=%s AND capture=%s AND trace=%s AND state='assembling'",
            (record.broker_id, capture, str(trace)),
        )
        return {"state": "trace-ended", "reason": event["kind"]}
    if event.get("kind") != "record-chunk":
        return {"state": "control", "reason": str(event.get("kind", "unknown"))[:128]}
    part, parts = event.get("part"), event.get("parts")
    if (
        type(message) is not int
        or type(part) is not int
        or type(parts) is not int
        or not 1 <= parts <= 64
        or not 0 <= part < parts
        or not isinstance(event.get("data"), str)
    ):
        return {"state": "partial", "reason": "invalid-or-over-budget-chunk"}
    try:
        content = base64.b64decode(event["data"], validate=True)
    except ValueError:
        return {"state": "partial", "reason": "invalid-base64-chunk"}
    if len(content) > 16_384:
        return {"state": "partial", "reason": "chunk-byte-budget-exceeded"}
    key = identity("http-message-v1", record.broker_id, capture, trace, message)
    row = db.execute("SELECT * FROM http_messages WHERE id=%s FOR UPDATE", (key,)).fetchone()
    if not row:
        db.execute(
            "UPDATE http_messages SET state='partial',reason='assembly-age-budget-exceeded' "
            "WHERE state='assembling' AND updated_at < now() - interval '2 minutes'"
        )
        active = db.execute(
            "SELECT count(*) AS n FROM http_messages WHERE state='assembling'"
        ).fetchone()
        assert active is not None
        if active["n"] >= 1024:
            return {"state": "partial", "reason": "concurrent-assembly-budget-exceeded"}
        db.execute(
            "INSERT INTO http_messages(id,broker,capture,trace,message,parts,chunks,state) "
            "VALUES(%s,%s,%s,%s,%s,%s,'{}','assembling')",
            (key, record.broker_id, capture, str(trace), str(message), parts),
        )
        chunks: dict[str, Any] = {}
    else:
        if row["parts"] != parts or row["state"] == "partial":
            db.execute(
                "UPDATE http_messages SET state='partial',reason='conflicting-or-expired-assembly' "
                "WHERE id=%s",
                (key,),
            )
            return {"state": "partial", "reason": "conflicting-or-expired-assembly", "id": key}
        chunks = row["chunks"]
    digest = hashlib.sha256(content).hexdigest()
    previous = chunks.get(str(part))
    if previous and previous["digest"] != digest:
        db.execute(
            "UPDATE http_messages SET state='partial',reason='conflicting-chunk' WHERE id=%s",
            (key,),
        )
        return {"state": "partial", "reason": "conflicting-chunk", "id": key}
    chunks[str(part)] = {"raw_ref": raw_ref, "digest": digest}
    result: dict[str, Any] = {
        "id": key,
        "state": "assembling",
        "received_parts": len(chunks),
        "parts": parts,
    }
    reference = None
    if len(chunks) == parts:
        combined = b"".join(
            base64.b64decode(
                json.loads(evidence.read(chunks[str(index)]["raw_ref"]))["event"]["data"],
                validate=True,
            )
            for index in range(parts)
        )
        reference = evidence.put(combined)
        result.update(state="message-complete", raw_ref=reference, bytes=len(combined))
    db.execute(
        "UPDATE http_messages SET chunks=%s,state=%s,raw_ref=%s,updated_at=now() WHERE id=%s",
        (Jsonb(chunks), result["state"], reference, key),
    )
    return result
