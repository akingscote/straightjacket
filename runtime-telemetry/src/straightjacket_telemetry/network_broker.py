"""Continuous collection ownership; subscriber RPCs never start or stop sources."""

import asyncio
import fcntl
import json
import os
import secrets
import socket
import stat
import struct
import time
from dataclasses import dataclass
from typing import Any

from .network_client import WIRE_LIMIT
from .network_store import SOURCES, Store


@dataclass
class Member:
    source: str
    expires: float


class Broker:
    def __init__(self, store: Store) -> None:
        self.store = store
        self.epoch = secrets.token_hex(16)
        self.members: dict[str, Member] = {}
        self.health: dict[str, dict[str, Any]] = {}
        self.observed: dict[str, str] = {}
        self.server: asyncio.Server | None = None
        self.lock: int | None = None
        self.clients = 0
        self.handlers: set[asyncio.Task[Any]] = set()
        self.closing = False

    async def publish(self, source: str, event: dict[str, Any]) -> None:
        # A committed sequence is assigned before any reader can see the record.
        record = self.store.append(source, event, self.epoch)
        if event.get("kind") in ("packet", "flow", "dns", "record-chunk"):
            self.observed[source] = record["received_at_ns"]
        if event.get("kind") in ("coverage", "error", "gap", "capture", "capture-state"):
            self.health[source] = event

    async def start(self) -> None:
        path = self.store.directory / "broker.sock"
        self.lock = os.open(
            self.store.directory / "broker.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
        )
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if path.exists() or path.is_symlink():
                info = path.lstat()
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
                    raise ValueError("Refusing to replace an unowned broker socket.")
                path.unlink()
            self.server = await asyncio.start_unix_server(self.handle, path=str(path), limit=16_384)
            path.chmod(0o600)
            for source in SOURCES:
                await self.publish(
                    source,
                    {
                        "kind": "gap",
                        "reason": "Broker started; collection during downtime is not recoverable.",
                    },
                )
        except BaseException:
            if self.server:
                self.server.close()
                await self.server.wait_closed()
                path.unlink(missing_ok=True)
            os.close(self.lock)
            self.lock = None
            raise

    def dispatch(self, value: dict[str, Any]) -> dict[str, Any]:
        if (
            value.get("schema_version") != 1
            or value.get("cluster_uid") != self.store.cluster_uid
            or value.get("broker_id") not in (None, self.store.broker_id)
        ):
            raise ValueError("Protocol, cluster or broker identity mismatch.")
        operation = value.get("operation")
        keys = {
            "status": set(),
            "subscribe": {"source", "after"},
            "read": {"member", "after"},
            "release": {"member"},
            "renew": {"member"},
        }
        if operation not in keys or set(value) - {
            "schema_version",
            "cluster_uid",
            "broker_id",
            "operation",
            *keys[operation],
        }:
            raise ValueError("Unsupported broker operation or fields.")
        now = time.monotonic()
        self.members = {key: member for key, member in self.members.items() if member.expires > now}
        if operation == "status":
            return {
                "epoch": self.epoch,
                "continuous": True,
                "durable_replay": True,
                "lossless": False,
                "consumers": len(self.members),
                "sources": {
                    source: {
                        **self.store.status(source),
                        "coverage": self.health.get(source),
                        "last_observation_received_at_ns": self.observed.get(source),
                    }
                    for source in SOURCES
                },
            }
        if operation == "subscribe":
            if len(self.members) >= 64:
                raise ValueError("Concurrent consumer limit reached (64).")
            source = value.get("source")
            if source not in SOURCES:
                raise ValueError("Unknown telemetry source.")
            if self.health.get(source, {}).get("state") == "disabled":
                raise ValueError("This source is disabled in the controller startup configuration.")
            after = value.get("after")
            if after is None:
                after = self.store.status(source)["sequence"]
            self.store.read(source, after, 1)
            identifier = secrets.token_hex(24)
            self.members[identifier] = Member(source, now + 60)
            return {"member": identifier, "cursor": after}
        member_id = value.get("member")
        if not isinstance(member_id, str):
            raise ValueError("Invalid consumer membership.")
        if operation == "release":
            self.members.pop(member_id, None)
            return {"released": True, "collection_continues": True}
        member = self.members.get(member_id)
        if member is None:
            raise ValueError("Consumer membership expired; resubscribe at your saved cursor.")
        member.expires = now + 60
        if operation == "renew":
            return {"renewed": True}
        after = value.get("after")
        if type(after) is not int:
            raise ValueError("Invalid replay cursor.")
        return self.store.read(member.source, after)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        handler = asyncio.current_task()
        assert handler is not None
        self.handlers.add(handler)
        self.clients += 1
        try:
            peer = writer.get_extra_info("socket")
            if (
                self.closing
                or self.clients > 64
                or struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[
                    1
                ]
                != os.getuid()
            ):
                return
            async with asyncio.timeout(10):
                try:
                    value = json.loads(await reader.readline())
                    if not isinstance(value, dict):
                        raise ValueError("Expected a broker request object.")
                    result = {"ok": True, "result": self.dispatch(value)}
                except (ValueError, KeyError, TypeError) as error:
                    result = {"ok": False, "error": str(error)}
                reply = {
                    "schema_version": 1,
                    "cluster_uid": self.store.cluster_uid,
                    "broker_id": self.store.broker_id,
                    **result,
                }
                data = json.dumps(reply, separators=(",", ":")).encode() + b"\n"
                if len(data) > WIRE_LIMIT:
                    raise RuntimeError("Broker response exceeded its wire bound.")
                writer.write(data)
                await writer.drain()
        except (TimeoutError, ConnectionError):
            # The caller departed; source collection and other readers are unaffected.
            pass
        finally:
            self.handlers.discard(handler)
            self.clients -= 1
            writer.close()
            await writer.wait_closed()

    async def close(self) -> None:
        self.closing = True
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            (self.store.directory / "broker.sock").unlink(missing_ok=True)
        handlers = tuple(self.handlers)
        for handler in handlers:
            handler.cancel()
        await asyncio.gather(*handlers, return_exceptions=True)
        if self.lock is not None:
            os.close(self.lock)
            self.lock = None
