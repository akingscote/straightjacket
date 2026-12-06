"""Same-host bridge: durable cursors only advance after durable ingress acceptance."""

import asyncio
import json
import os
import sqlite3
import ssl
import time
from collections.abc import AsyncGenerator
from contextlib import aclosing
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from straightjacket_telemetry.kubernetes import Kubernetes, capture
from straightjacket_telemetry.network_client import Client
from straightjacket_telemetry.network_store import SOURCES, private_directory

from .models import Batch, Record, encoded, identity
from .tools import kubectl

RETRY_DELAYS = (5, 10)


def validate_context(context: str, kubeconfig: str | None) -> None:
    if not context or context != context.strip():
        raise ValueError(
            "An explicit nonblank Kubernetes context is required; no current-context fallback."
        )
    if kubeconfig is not None and (not kubeconfig.strip() or not Path(kubeconfig).is_file()):
        raise ValueError("The explicitly selected kubeconfig file is unavailable.")


class Cursors:
    def __init__(
        self,
        directory: Path,
        producer: str,
        cluster: str,
        broker: str,
        *,
        sources: tuple[str, ...] = SOURCES,
    ) -> None:
        private_directory(directory)
        path = directory / "bridge.sqlite"
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(descriptor)
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(
            "CREATE TABLE IF NOT EXISTS identity(value TEXT NOT NULL);"
            "CREATE TABLE IF NOT EXISTS cursors(source TEXT PRIMARY KEY,sequence TEXT NOT NULL);"
            "CREATE TABLE IF NOT EXISTS pending(source TEXT PRIMARY KEY,batch TEXT NOT NULL);"
        )
        expected = json.dumps([producer, cluster, broker])
        row = self.db.execute("SELECT value FROM identity").fetchone()
        if row and row[0] != expected:
            self.db.close()
            raise ValueError("Bridge state belongs to another enrollment; refusing cursor reset.")
        if not row:
            self.db.execute("INSERT INTO identity VALUES(?)", (expected,))
        self.db.executemany("INSERT OR IGNORE INTO cursors VALUES(?,'0')", [(s,) for s in sources])
        self.db.commit()

    def sequence(self, source: str) -> str:
        row = self.db.execute("SELECT sequence FROM cursors WHERE source=?", (source,)).fetchone()
        if row is None:
            raise ValueError("Unknown source.")
        return str(row[0])

    def pending(self, source: str) -> Batch | None:
        row = self.db.execute("SELECT batch FROM pending WHERE source=?", (source,)).fetchone()
        return Batch.model_validate_json(row[0]) if row else None

    def prepare(self, batch: Batch) -> None:
        if self.pending(batch.source) is not None:
            raise ValueError("Unacknowledged batch must be reconciled before preparing another.")
        with self.db:
            self.db.execute(
                "INSERT INTO pending VALUES(?,?)", (batch.source, batch.model_dump_json())
            )

    def accepted(self, batch: Batch, reply: dict[str, Any]) -> None:
        expected = {
            "batch_id": batch.batch_id,
            "producer_id": batch.producer_id,
            "cluster_uid": batch.cluster_uid,
            "broker_id": batch.broker_id,
            "source": batch.source,
            "sequence": batch.last_sequence,
        }
        if any(reply.get(key) != value for key, value in expected.items()):
            raise ValueError("Ingress acknowledgement does not match pending batch identity.")
        pending = self.pending(batch.source)
        if pending is None or pending != batch:
            raise ValueError("Pending batch changed before durable cursor advancement.")
        with self.db:
            self.db.execute(
                "UPDATE cursors SET sequence=? WHERE source=?", (batch.last_sequence, batch.source)
            )
            self.db.execute("DELETE FROM pending WHERE source=?", (batch.source,))

    def close(self) -> None:
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.db.close()


def batch_for(
    record: dict[str, Any], producer: str, previous: str, *, replay: bool = False
) -> Batch:
    return batch_for_records([source_record(record)], producer, previous, replay=replay)


def source_record(record: dict[str, Any]) -> Record:
    value = dict(record)
    if value.get("sequence") is not None:
        value["sequence"] = str(value["sequence"])
    return Record.model_validate(value)


async def grouped_records(
    records: AsyncGenerator[dict[str, Any], None],
) -> AsyncGenerator[list[Record], None]:
    pending: asyncio.Task[dict[str, Any]] | None = None
    carry: Record | None = None
    exhausted = False
    async with aclosing(records):
        try:
            while True:
                if carry is not None:
                    first, carry = carry, None
                else:
                    try:
                        value = await pending if pending is not None else await anext(records)
                    except StopAsyncIteration:
                        return
                    finally:
                        pending = None
                    first = source_record(value)
                group = [first]
                size = len(encoded(first.model_dump()))
                deadline = time.monotonic() + 0.2
                while len(group) < 32:
                    if pending is None:
                        pending = asyncio.create_task(anext(records))
                    done, _ = await asyncio.wait(
                        (pending,), timeout=max(0, deadline - time.monotonic())
                    )
                    if not done:
                        break
                    try:
                        value = pending.result()
                    except StopAsyncIteration:
                        exhausted = True
                        pending = None
                        break
                    pending = None
                    parsed = source_record(value)
                    length = len(encoded(parsed.model_dump()))
                    if size + length > 262_144:
                        carry = parsed
                        break
                    group.append(parsed)
                    size += length
                yield group
                if exhausted:
                    return
        finally:
            if pending is not None:
                pending.cancel()
                try:
                    await pending
                except (asyncio.CancelledError, StopAsyncIteration):
                    pass


def batch_for_records(
    records: list[Record], producer: str, previous: str, *, replay: bool = False
) -> Batch:
    first = records[0]
    fields = {
        "schema_version": 1,
        "producer_id": producer,
        "cluster_uid": first.cluster_uid,
        "broker_id": first.broker_id,
        "source": first.source,
        "previous_sequence": previous,
        "mode": "replay" if replay else "live",
        "records": [record.model_dump() for record in records],
    }
    return Batch.model_validate({**fields, "batch_id": identity("batch-v1", fields)})


class Endpoint:
    def __init__(self, url: str, ca: Path, kube: Kubernetes, *, replay: bool = False) -> None:
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or parsed.hostname not in ("127.0.0.1", "localhost")
            or parsed.username
            or parsed.password
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Use an explicitly established loopback HTTPS port-forward.")
        self.url = url.rstrip("/")
        self.client = httpx.AsyncClient(
            verify=ssl.create_default_context(cafile=str(ca)),
            timeout=20,
            follow_redirects=False,
        )
        self.kube, self.replay = kube, replay
        self.token, self.expires = "", 0.0

    async def bearer(self) -> str:
        if time.monotonic() >= self.expires:
            await self.kube.check_identity()
            self.token = (
                (
                    await capture(
                        [
                            *self.kube.base,
                            "-n",
                            "straightjacket-processing",
                            "create",
                            "token",
                            "engine-replay" if self.replay else "engine-bridge",
                            "--audience=straightjacket-engine",
                            "--duration=10m",
                        ]
                    )
                )
                .decode()
                .strip()
            )
            if not self.token:
                raise RuntimeError("Engine token issuance returned an empty credential.")
            self.expires = time.monotonic() + 480
        return self.token

    async def submit(self, batch: Batch) -> dict[str, Any]:
        for attempt in range(3):
            try:
                response = await self.client.post(
                    self.url + "/v1/ingest/batches",
                    content=encoded(batch.model_dump()),
                    headers={
                        "Authorization": "Bearer " + await self.bearer(),
                        "Content-Type": "application/json",
                    },
                )
                response.raise_for_status()
                return response.json()
            except httpx.TransportError:
                if attempt == 2:
                    raise
                await asyncio.sleep(RETRY_DELAYS[attempt])
        raise RuntimeError("Ingress retry budget exhausted.")

    async def close(self) -> None:
        await self.client.aclose()
        self.token = ""


async def run_bridge(
    *,
    context: str,
    kubeconfig: str | None,
    engine_context: str,
    engine_kubeconfig: str | None,
    engine_cluster_uid: str,
    cluster_uid: str,
    broker_id: str,
    socket: Path,
    state: Path,
    producer: str,
    url: str,
    ca: Path,
    sources: tuple[str, ...] = SOURCES,
) -> None:
    if not sources or len(set(sources)) != len(sources) or set(sources) - set(SOURCES):
        raise ValueError(
            "Bridge sources must be a nonempty, unique subset of network,dns,http,packets."
        )
    validate_context(context, kubeconfig)
    validate_context(engine_context, engine_kubeconfig)
    binary = await kubectl()
    kube = Kubernetes(binary, context, kubeconfig)
    await kube.connect()
    if kube.cluster_uid != cluster_uid:
        raise ValueError("Selected context does not match enrolled cluster UID.")
    engine = Kubernetes(binary, engine_context, engine_kubeconfig)
    await engine.connect()
    if engine.cluster_uid != engine_cluster_uid:
        raise ValueError(
            "Ingestion context does not match the independently verified engine cluster."
        )
    cursors = Cursors(state, producer, cluster_uid, broker_id, sources=sources)
    endpoint = Endpoint(url, ca, engine)

    async def follow(source: str) -> None:
        client = Client(socket, cluster_uid, broker_id)
        pending = cursors.pending(source)
        if pending:
            cursors.accepted(pending, await endpoint.submit(pending))
        async with aclosing(
            grouped_records(client.events(source, after=int(cursors.sequence(source))))
        ) as groups:
            async for records in groups:
                batch = batch_for_records(records, producer, cursors.sequence(source))
                cursors.prepare(batch)
                cursors.accepted(batch, await endpoint.submit(batch))

    try:
        async with asyncio.TaskGroup() as tasks:
            for source in sources:
                tasks.create_task(follow(source))
    finally:
        await endpoint.close()
        cursors.close()
