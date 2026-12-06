"""Private, bounded durable replay, independent of subscribers and source lifetimes."""

import json
import os
import secrets
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any

SOURCES = ("network", "dns", "http", "packets")
# Include base64 expansion of a maximum-size packet and its broker metadata.
MAX_EVENT = 262_144
MAX_BATCH = 524_288


def private_directory(path: Path) -> None:
    if path.is_symlink():
        raise ValueError("Telemetry directories must not be symbolic links.")
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = path.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Telemetry directory must be owned by this user and mode 0700.")


class Store:
    def __init__(
        self,
        directory: Path,
        cluster_uid: str,
        *,
        byte_limit: int = 128 * 1024 * 1024,
        record_limit: int = 200_000,
        reserve: int = 512 * 1024 * 1024,
    ) -> None:
        private_directory(directory)
        self.directory, self.reserve = directory, reserve
        self.byte_limit, self.record_limit = byte_limit, record_limit
        path = directory / "events.sqlite"
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(descriptor)
        path.chmod(0o600)
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA journal_size_limit=8388608")
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS heads (
              source TEXT PRIMARY KEY, sequence INTEGER NOT NULL, bytes INTEGER NOT NULL,
              count INTEGER NOT NULL, evicted INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
              source TEXT NOT NULL, sequence INTEGER NOT NULL, data TEXT NOT NULL,
              size INTEGER NOT NULL, PRIMARY KEY (source, sequence)
            );
            """
        )
        identity = dict(self.db.execute("SELECT key,value FROM metadata"))
        if identity and identity.get("cluster_uid") != cluster_uid:
            self.db.close()
            raise ValueError("Replay belongs to another cluster; refusing to reuse it.")
        if not identity:
            self.db.executemany(
                "INSERT INTO metadata VALUES (?,?)",
                [("cluster_uid", cluster_uid), ("broker_id", secrets.token_hex(16))],
            )
        self.cluster_uid = cluster_uid
        self.broker_id = self.db.execute(
            "SELECT value FROM metadata WHERE key='broker_id'"
        ).fetchone()[0]
        self.db.executemany(
            "INSERT OR IGNORE INTO heads VALUES (?,0,0,0,0)", [(s,) for s in SOURCES]
        )
        self.db.commit()

    def status(self, source: str) -> dict[str, Any]:
        if source not in SOURCES:
            raise ValueError("Unknown telemetry source.")
        sequence, size, count, evicted = self.db.execute(
            "SELECT sequence,bytes,count,evicted FROM heads WHERE source=?", (source,)
        ).fetchone()
        return {
            "sequence": sequence,
            "bytes": size,
            "retained": count,
            "evicted": evicted,
            "byte_limit": self.byte_limit,
            "record_limit": self.record_limit,
        }

    def append(self, source: str, event: dict[str, Any], epoch: str) -> dict[str, Any]:
        state = self.status(source)
        sequence = state["sequence"] + 1
        record = {
            "schema_version": 1,
            "broker_id": self.broker_id,
            "agent_epoch": epoch,
            "cluster_uid": self.cluster_uid,
            "source": source,
            "sequence": sequence,
            "received_at_ns": str(time.time_ns()),
            "event": event,
        }
        data = json.dumps(record, separators=(",", ":"), allow_nan=False)
        size = len(data.encode())
        if size > min(MAX_EVENT, self.byte_limit):
            raise ValueError("Telemetry event exceeds the fixed record limit.")
        if shutil.disk_usage(self.directory).free < self.reserve + size:
            raise OSError("Telemetry disk reserve exhausted; collection cannot be persisted.")
        with self.db:
            self.db.execute("INSERT INTO events VALUES (?,?,?,?)", (source, sequence, data, size))
            count, total, evicted = state["retained"] + 1, state["bytes"] + size, state["evicted"]
            while count > self.record_limit or total > self.byte_limit:
                for old_sequence, old_size in self.db.execute(
                    "SELECT sequence,size FROM events WHERE source=? ORDER BY sequence LIMIT 128",
                    (source,),
                ).fetchall():
                    if count <= self.record_limit and total <= self.byte_limit:
                        break
                    self.db.execute(
                        "DELETE FROM events WHERE source=? AND sequence=?", (source, old_sequence)
                    )
                    count, total, evicted = count - 1, total - old_size, evicted + 1
            self.db.execute(
                "UPDATE heads SET sequence=?,bytes=?,count=?,evicted=? WHERE source=?",
                (sequence, total, count, evicted, source),
            )
        return record

    def read(self, source: str, after: int, limit: int = 128) -> dict[str, Any]:
        state = self.status(source)
        if type(after) is not int or not 0 <= after <= state["sequence"]:
            raise ValueError("Invalid replay cursor; check broker identity before resuming.")
        if type(limit) is not int or not 1 <= limit <= 128:
            raise ValueError("Batch limit must be 1..128.")
        first = state["sequence"] - state["retained"] + 1
        gap = {"first": after + 1, "last": first - 1} if after + 1 < first else None
        records: list[dict[str, Any]] = []
        size = 0
        for data, length in self.db.execute(
            "SELECT data,size FROM events WHERE source=? AND sequence>? ORDER BY sequence LIMIT ?",
            (source, after, limit),
        ):
            if records and size + length > MAX_BATCH:
                break
            records.append(json.loads(data))
            size += length
        return {
            "records": records,
            "gap": gap,
            "cursor": records[-1]["sequence"] if records else max(after, first - 1),
            "head": state["sequence"],
        }

    def close(self) -> None:
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.db.close()
