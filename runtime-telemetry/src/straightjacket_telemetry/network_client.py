"""Independent concurrent subscriptions to the private network telemetry broker."""

import asyncio
import hashlib
import json
import os
import stat
from collections.abc import AsyncGenerator
from contextlib import aclosing
from pathlib import Path
from typing import Any

from .network_store import SOURCES

WIRE_LIMIT = 1_048_576


def default_directory(cluster_uid: str) -> Path:
    root = Path(__file__).resolve().parents[3]
    key = hashlib.sha256(cluster_uid.encode()).hexdigest()[:32]
    return root / ".data" / "network-telemetry" / key


class NetworkError(Exception):
    pass


class Client:
    def __init__(self, path: Path, cluster_uid: str, broker_id: str | None = None) -> None:
        self.path, self.cluster_uid, self.broker_id = path, cluster_uid, broker_id

    async def request(self, operation: str, **fields: Any) -> dict[str, Any]:
        try:
            info = self.path.lstat()
            if (
                not stat.S_ISSOCK(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
            ):
                raise NetworkError("Broker socket must be private and owned by this user.")
            async with asyncio.timeout(15):
                reader, writer = await asyncio.open_unix_connection(
                    str(self.path), limit=WIRE_LIMIT
                )
                try:
                    value = {
                        "schema_version": 1,
                        "operation": operation,
                        "cluster_uid": self.cluster_uid,
                        "broker_id": self.broker_id,
                        **fields,
                    }
                    writer.write(json.dumps(value).encode() + b"\n")
                    await writer.drain()
                    reply = json.loads(await reader.readline())
                finally:
                    writer.close()
                    await writer.wait_closed()
        except (OSError, TimeoutError, ValueError) as error:
            raise NetworkError(f"Network telemetry broker unavailable: {error}") from error
        if not isinstance(reply, dict) or reply.get("schema_version") != 1:
            raise NetworkError("Invalid broker response.")
        if not reply.get("ok"):
            raise NetworkError(str(reply.get("error", "Broker request failed.")))
        if reply.get("cluster_uid") != self.cluster_uid:
            raise NetworkError("Broker cluster identity changed.")
        if self.broker_id is not None and reply.get("broker_id") != self.broker_id:
            raise NetworkError("Broker replay identity changed; refusing to silently reset.")
        self.broker_id = reply["broker_id"]
        return reply["result"]

    async def status(self) -> dict[str, Any]:
        return await self.request("status")

    async def events(
        self,
        source: str,
        *,
        after: int | None = None,
        namespace: str = "",
        pod_uid: str = "",
    ) -> AsyncGenerator[dict[str, Any], None]:
        async with aclosing(self.batches(source, after=after)) as batches:
            async for batch in batches:
                for record in batch:
                    event = record["event"]
                    control = event.get("kind") in (
                        "coverage",
                        "gap",
                        "health",
                        "error",
                        "upstream-loss",
                        "collector-loss",
                        "replay-loss",
                    )
                    if (
                        control
                        or not (namespace or pod_uid)
                        or any(
                            (not namespace or target.get("namespace") == namespace)
                            and (not pod_uid or target.get("pod_uid") == pod_uid)
                            for target in event.get("targets", [])
                        )
                    ):
                        yield record

    async def batches(
        self, source: str, *, after: int | None = None
    ) -> AsyncGenerator[list[dict[str, Any]], None]:
        """One bounded replay batch at a time; deliver a preceding gap separately."""
        if source not in SOURCES:
            raise ValueError("Unknown telemetry source.")
        subscription = await self.request("subscribe", source=source, after=after)
        member, cursor = subscription["member"], subscription["cursor"]

        async def renew() -> None:
            while True:
                await asyncio.sleep(20)
                await self.request("renew", member=member)

        renewal = asyncio.create_task(renew())
        try:
            while True:
                if renewal.done():
                    renewal.result()
                batch = await self.request("read", member=member, after=cursor)
                if batch["gap"]:
                    yield [
                        {
                            "schema_version": 1,
                            "broker_id": self.broker_id,
                            "cluster_uid": self.cluster_uid,
                            "source": source,
                            "sequence": None,
                            "event": {"kind": "replay-loss", **batch["gap"]},
                        }
                    ]
                if batch["records"]:
                    yield batch["records"]
                cursor = batch["cursor"]
                if not batch["records"]:
                    await asyncio.sleep(0.2)
        finally:
            renewal.cancel()
            await asyncio.gather(renewal, return_exceptions=True)
            await self.request("release", member=member)
