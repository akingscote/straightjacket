"""Bounded downstream SDK/log adapters; never own policies or workload controls."""

import asyncio
import fcntl
import json
import logging
import os
import re
import shutil
import time
import uuid
from collections.abc import AsyncGenerator
from contextlib import aclosing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from straightjacket_telemetry.client import envelope, validate_target
from straightjacket_telemetry.kubernetes import Kubernetes, lines
from straightjacket_telemetry.network_store import private_directory

from .bridge import Cursors, Endpoint, batch_for_records, validate_context
from .models import NATIVE_SOURCES, Batch, Record, encoded, identity
from .tools import kubectl

LOG = logging.getLogger(__name__)


class LogTransportError(RuntimeError):
    pass


async def log_lines(arguments: list[str]) -> AsyncGenerator[bytes, None]:
    try:
        async with aclosing(lines(arguments)) as stream:
            async for line in stream:
                yield line
    except (OSError, RuntimeError) as error:
        raise LogTransportError(str(error)) from error


def log_time(value: bytes) -> str:
    match = re.fullmatch(rb"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z", value)
    if match is None:
        raise ValueError("Log stream omitted its native Kubernetes timestamp.")
    return match[1].decode() + "." + (match[2] or b"").decode().ljust(9, "0")


class Journal:
    """Keep accepted local input until ingress acknowledges it; never evict pending work."""

    def __init__(
        self,
        directory: Path,
        producer: str,
        cluster: str,
        broker: str,
        targets: list[dict[str, str]],
        *,
        max_bytes: int = 128 * 1024 * 1024,
        max_records: int = 200_000,
    ) -> None:
        private_directory(directory)
        self.lock = os.open(
            directory / "bridge.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
        )
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self.lock)
            raise RuntimeError("Another native bridge owns this journal.") from None
        try:
            self.cursors = Cursors(directory, producer, cluster, broker, sources=NATIVE_SOURCES)
        except BaseException:
            os.close(self.lock)
            raise
        self.db = self.cursors.db
        self.directory, self.producer, self.cluster, self.broker = (
            directory,
            producer,
            cluster,
            broker,
        )
        self.max_bytes, self.max_records = max_bytes, max_records
        self.epoch = uuid.uuid4().hex
        try:
            self.db.executescript(
                "CREATE TABLE IF NOT EXISTS native_scope(value TEXT NOT NULL);"
                "CREATE TABLE IF NOT EXISTS native_heads(source TEXT PRIMARY KEY,sequence INTEGER);"
                "CREATE TABLE IF NOT EXISTS native_records("
                "source TEXT,sequence INTEGER,data TEXT,size INTEGER,PRIMARY KEY(source,sequence));"
                "CREATE TABLE IF NOT EXISTS native_positions(id TEXT PRIMARY KEY,digest TEXT);"
            )
            scope = encoded(sorted(targets, key=lambda t: (t["namespace"], t["pod"]))).decode()
            previous = self.db.execute("SELECT value FROM native_scope").fetchone()
            if previous and previous[0] != scope:
                raise ValueError(
                    "Journal belongs to different Pod instances; use a new enrollment."
                )
            if not previous:
                self.db.execute("INSERT INTO native_scope VALUES(?)", (scope,))
            self.db.executemany(
                "INSERT OR IGNORE INTO native_heads VALUES(?,0)", [(s,) for s in NATIVE_SOURCES]
            )
            self.db.execute(
                "DELETE FROM native_records WHERE sequence<=(SELECT CAST(sequence AS INTEGER) "
                "FROM cursors WHERE cursors.source=native_records.source)"
            )
            self.db.commit()
        except BaseException:
            self.close()
            raise

    def append(self, source: str, event: dict[str, Any], native_id: str | None = None) -> None:
        if source not in NATIVE_SOURCES:
            raise ValueError("Unsupported native adapter source.")
        digest = identity(event)
        if native_id is not None:
            existing = self.db.execute(
                "SELECT digest FROM native_positions WHERE id=?", (native_id,)
            ).fetchone()
            if existing:
                if existing[0] != digest:
                    raise ValueError("Native source position was reused with conflicting content.")
                return
        sequence = (
            self.db.execute(
                "SELECT sequence FROM native_heads WHERE source=?", (source,)
            ).fetchone()[0]
            + 1
        )
        record = Record.model_validate(
            {
                "schema_version": 1,
                "broker_id": self.broker,
                "cluster_uid": self.cluster,
                "source": source,
                "sequence": str(sequence),
                "agent_epoch": self.epoch,
                "received_at_ns": str(time.time_ns()),
                "event": event,
            }
        )
        data = encoded(record.model_dump())
        count, size = self.db.execute(
            "SELECT count(*),coalesce(sum(size),0) FROM native_records"
        ).fetchone()
        positions = self.db.execute("SELECT count(*) FROM native_positions").fetchone()[0]
        if (
            count >= self.max_records
            or size + len(data) > self.max_bytes
            or (native_id is not None and positions >= self.max_records)
        ):
            raise RuntimeError("Native journal budget exhausted; pending evidence was not evicted.")
        if shutil.disk_usage(self.directory).free < 512 * 1024 * 1024 + len(data):
            raise OSError("Native journal disk reserve exhausted.")
        with self.db:
            self.db.execute(
                "INSERT INTO native_records VALUES(?,?,?,?)",
                (source, sequence, data.decode(), len(data)),
            )
            self.db.execute("UPDATE native_heads SET sequence=? WHERE source=?", (sequence, source))
            if native_id is not None:
                self.db.execute("INSERT INTO native_positions VALUES(?,?)", (native_id, digest))

    def batch(self, source: str) -> Batch | None:
        pending = self.cursors.pending(source)
        if pending:
            return pending
        records: list[Record] = []
        size = 0
        for data, length in self.db.execute(
            "SELECT data,size FROM native_records WHERE source=? AND sequence>? "
            "ORDER BY sequence LIMIT 64",
            (source, int(self.cursors.sequence(source))),
        ):
            if records and size + length > 262_144:
                break
            records.append(Record.model_validate_json(data))
            size += length
        if not records:
            return None
        batch = batch_for_records(records, self.producer, self.cursors.sequence(source))
        self.cursors.prepare(batch)
        return batch

    def accepted(self, batch: Batch, reply: dict[str, Any]) -> None:
        self.cursors.accepted(batch, reply)
        # A crash between these commits only leaves already-acknowledged rows to reclaim.
        with self.db:
            self.db.execute(
                "DELETE FROM native_records WHERE source=? AND sequence<=?",
                (batch.source, int(batch.last_sequence)),
            )

    def close(self) -> None:
        try:
            self.cursors.close()
        finally:
            os.close(self.lock)


async def deliver(journal: Journal, endpoint: Endpoint, finished: asyncio.Event) -> None:
    async def source_loop(source: str) -> None:
        accepted = 0
        report = time.monotonic()
        while True:
            batch = journal.batch(source)
            if batch is None:
                if finished.is_set():
                    return
                await asyncio.sleep(0.25)
                continue
            journal.accepted(batch, await endpoint.submit(batch))
            accepted += len(batch.records)
            if time.monotonic() - report >= 10:
                LOG.info("Native %s durably accepted %d observations", source, accepted)
                report = time.monotonic()

    async with asyncio.TaskGroup() as tasks:
        for source in NATIVE_SOURCES:
            tasks.create_task(source_loop(source))


async def guest(
    kube: Kubernetes,
    journal: Journal,
    context: str,
    target: dict[str, str],
    source: str,
) -> None:
    session = await kube.session(
        target["namespace"], target["pod"], target["pod_uid"], source=source
    )
    try:
        await session.open()
        async for record in session.events():
            native = envelope(
                record.message,
                source=source,
                context=context,
                cluster_uid=kube.cluster_uid,
                **target,
                stream_id=record.session_id,
                sequence=record.sequence,
                agent_epoch=record.agent_epoch,
                received_at=record.received_at,
            )
            event = {
                "kind": native["kind"],
                "origin": native,
                "capture_policy": session.snapshot.get("policy"),
                "targets": [{**target, "side": "source"}],
            }
            native_id = (
                identity(
                    source, kube.cluster_uid, record.agent_epoch, record.session_id, record.sequence
                )
                if record.sequence is not None
                else None
            )
            journal.append(source, event, native_id)
        raise RuntimeError(f"{source} capture ended; explicit resubscription is required.")
    finally:
        await session.close()


def log_identity(pod: dict[str, Any], container: str) -> dict[str, Any]:
    statuses = pod.get("status", {}).get("containerStatuses", [])
    status = next((s for s in statuses if s.get("name") == container), None)
    if (
        not status
        or "running" not in status.get("state", {})
        or not re.fullmatch(r"containerd://[a-f0-9]{64}", status.get("containerID", ""))
    ):
        raise ValueError("Log source requires a running, identified containerd container.")
    return {
        "namespace": pod["metadata"]["namespace"],
        "pod": pod["metadata"]["name"],
        "pod_uid": pod["metadata"]["uid"],
        "node": pod["spec"]["nodeName"],
        "container": container,
        "container_id": status["containerID"],
        "restart_count": status["restartCount"],
    }


async def container_logs(
    kube: Kubernetes,
    journal: Journal,
    pod: dict[str, Any],
    container: str,
    source: str,
) -> None:
    expected = log_identity(pod, container)
    path = f"/api/v1/namespaces/{expected['namespace']}/pods/{expected['pod']}"
    stream_id = uuid.uuid4().hex

    async def verify() -> None:
        await kube.check_identity()
        if log_identity(await kube.raw(path), container) != expected:
            raise RuntimeError("Log source Pod/container identity changed; refusing takeover.")

    async def guard() -> None:
        while True:
            await asyncio.sleep(5)
            await verify()

    async def follow() -> None:
        await verify()
        journal.append(
            source,
            {
                "kind": "coverage",
                "origin": {**expected, "stream_id": stream_id},
                "reason": "kubernetes-log-follow-no-history-or-lossless-replay",
            },
        )
        sequence = 0
        cursor: str | None = None
        cursor_key = ""
        boundary: dict[str, int] = {}
        failures = 0
        connection = 0
        attached = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        while True:
            await verify()
            query = {"container": container, "follow": "true", "timestamps": "true"}
            if connection:
                query["sinceTime"] = cursor or attached
            else:
                query["tailLines"] = "0"
            replay_key = cursor_key if connection else ""
            replay_counts = dict(boundary) if connection else {}
            try:
                async with aclosing(
                    log_lines(
                        [
                            *kube.base,
                            "--request-timeout=0",
                            "get",
                            "--raw",
                            path + "/log?" + urlencode(query),
                        ]
                    )
                ) as stream:
                    async for line in stream:
                        timestamp, separator, payload = line.rstrip(b"\n").partition(b" ")
                        if not separator:
                            raise ValueError("Log stream omitted its native Kubernetes timestamp.")
                        key = log_time(timestamp)
                        fingerprint = identity(payload.hex())
                        if replay_key and key < replay_key:
                            continue
                        if key == replay_key and replay_counts.get(fingerprint, 0):
                            replay_counts[fingerprint] -= 1
                            continue
                        if cursor_key and key < cursor_key:
                            raise ValueError(
                                "Native log timestamps regressed; continuity is unknown."
                            )
                        if key != cursor_key:
                            boundary = {}
                            replay_key = ""
                            replay_counts = {}
                        if fingerprint not in boundary and len(boundary) >= 2048:
                            raise RuntimeError(
                                "Log timestamp deduplication boundary exceeded its limit."
                            )
                        sequence += 1
                        details: Any = payload.decode()
                        if source == "tetragon":
                            details = json.loads(details)
                            if not isinstance(details, dict):
                                raise ValueError("Tetragon export is not a JSON object.")
                        journal.append(
                            source,
                            {
                                "kind": "tetragon-event"
                                if source == "tetragon"
                                else "application-log",
                                "origin": {
                                    **expected,
                                    "stream_id": stream_id,
                                    "sequence": str(sequence),
                                    "timestamp": timestamp.decode(),
                                    "connection": connection,
                                },
                                "details": details,
                                "targets": [{**expected, "side": "source"}]
                                if source == "application"
                                else [],
                            },
                        )
                        cursor, cursor_key = timestamp.decode(), key
                        boundary[fingerprint] = boundary.get(fingerprint, 0) + 1
                        failures = 0
                reason = "log-follow-ended"
            except LogTransportError:
                current = asyncio.current_task()
                if current is not None and current.cancelling():
                    raise
                reason = "log-transport-interrupted"
            current = asyncio.current_task()
            if current is not None and current.cancelling():
                raise asyncio.CancelledError
            await verify()
            if failures >= 3:
                raise RuntimeError(
                    f"{source} log reconnect budget exhausted; no identity takeover."
                )
            failures += 1
            connection += 1
            journal.append(
                source,
                {
                    "kind": "gap",
                    "origin": {
                        **expected,
                        "stream_id": stream_id,
                        "connection": connection,
                        "since_time": cursor or attached,
                        "since_time_basis": "native-timestamp"
                        if cursor
                        else "adapter-attachment-clock",
                    },
                    "reason": reason,
                    "continuity": "timestamp-replay-availability-not-attested",
                },
            )
            await asyncio.sleep(0.2 * (2 ** (failures - 1)))

    async with asyncio.TaskGroup() as tasks:
        tasks.create_task(guard())
        tasks.create_task(follow())


async def run_native_bridge(
    *,
    context: str,
    kubeconfig: str | None,
    cluster_uid: str,
    engine_context: str,
    engine_kubeconfig: str | None,
    engine_cluster_uid: str,
    broker_id: str,
    producer: str,
    state: Path,
    url: str,
    ca: Path,
    targets: list[dict[str, str]],
    duration: int,
    drain_only: bool = False,
    stop_event: asyncio.Event | None = None,
) -> None:
    if not 1 <= duration <= 900 or not 1 <= len(targets) <= 8:
        raise ValueError("Use 1..8 exact Pods and a bounded duration of 1..900 seconds.")
    for target in targets:
        if set(target) != {"namespace", "pod", "pod_uid"}:
            raise ValueError("Native targets require only exact namespace, pod and pod_uid fields.")
        validate_target(target["namespace"], target["pod"], target["pod_uid"])
    if len({(target["namespace"], target["pod"]) for target in targets}) != len(targets):
        raise ValueError("Each exact Pod may be enrolled only once.")
    validate_context(context, kubeconfig)
    validate_context(engine_context, engine_kubeconfig)
    binary = await kubectl()
    engine = Kubernetes(binary, engine_context, engine_kubeconfig)
    await engine.connect()
    if engine.cluster_uid != engine_cluster_uid:
        raise ValueError("Selected workload/engine cluster differs from explicit enrollment.")
    if drain_only:
        if not (state / "bridge.sqlite").is_file():
            raise ValueError("Drain requires an existing native journal, not a new enrollment.")
        endpoint = Endpoint(url, ca, engine)
        try:
            journal = Journal(state, producer, cluster_uid, broker_id, targets)
            try:
                finished = asyncio.Event()
                finished.set()
                async with asyncio.timeout(duration):
                    await deliver(journal, endpoint, finished)
                return
            finally:
                journal.close()
        finally:
            await endpoint.close()
    kube = Kubernetes(binary, context, kubeconfig)
    await kube.connect()
    if kube.cluster_uid != cluster_uid:
        raise ValueError("Selected workload/engine cluster differs from explicit enrollment.")
    workload_pods = []
    for target in targets:
        await kube.target(target["namespace"], target["pod"], target["pod_uid"])
        pod = await kube.raw(f"/api/v1/namespaces/{target['namespace']}/pods/{target['pod']}")
        if pod["metadata"]["uid"] != target["pod_uid"]:
            raise ValueError("Enrolled workload Pod changed during source discovery.")
        workload_pods.append(pod)
    daemon = await kube.raw("/apis/apps/v1/namespaces/kube-system/daemonsets/tetragon")
    page = await kube.raw(
        "/api/v1/namespaces/kube-system/pods?"
        + urlencode(
            {
                "labelSelector": "app.kubernetes.io/name=tetragon",
                "limit": 65,
            }
        )
    )
    tetragon = [
        pod
        for pod in page["items"]
        if any(
            owner.get("uid") == daemon["metadata"]["uid"] and owner.get("kind") == "DaemonSet"
            for owner in pod["metadata"].get("ownerReferences", [])
        )
        and not pod["metadata"].get("deletionTimestamp")
    ]
    if (
        page.get("metadata", {}).get("continue")
        or not 1 <= len(tetragon) <= 64
        or (len(tetragon) != daemon["status"]["desiredNumberScheduled"])
    ):
        raise ValueError("Tetragon node coverage is incomplete or exceeds the fixed bound.")
    for pod in tetragon:
        log_identity(pod, "export-stdout")
    journal = Journal(state, producer, cluster_uid, broker_id, targets)
    try:
        endpoint = Endpoint(url, ca, engine)
    except BaseException:
        journal.close()
        raise
    finished = asyncio.Event()

    try:
        for source in NATIVE_SOURCES:
            journal.append(
                source,
                {
                    "kind": "gap",
                    "origin": {"adapter_epoch": journal.epoch},
                    "reason": "adapter-start-no-attestation-of-pre-attachment-coverage",
                },
            )
        async with asyncio.TaskGroup() as tasks:
            sender = tasks.create_task(deliver(journal, endpoint, finished))
            collectors = [
                tasks.create_task(guest(kube, journal, context, target, source))
                for target in targets
                for source in ("activity", "runtime")
            ]
            collectors.extend(
                tasks.create_task(
                    container_logs(kube, journal, pod, container["name"], "application")
                )
                for pod in workload_pods
                for container in pod["spec"]["containers"]
            )
            collectors.extend(
                tasks.create_task(container_logs(kube, journal, pod, "export-stdout", "tetragon"))
                for pod in tetragon
            )
            if stop_event is None:
                await asyncio.sleep(duration)
            else:
                try:
                    await asyncio.wait_for(stop_event.wait(), duration)
                except TimeoutError:
                    pass
            for collector in collectors:
                collector.cancel()
            # TaskGroup still propagates non-cancellation cleanup failures.
            await asyncio.gather(*collectors, return_exceptions=True)
            for source in NATIVE_SOURCES:
                journal.append(
                    source,
                    {
                        "kind": "coverage",
                        "origin": {"adapter_epoch": journal.epoch},
                        "reason": "bounded-consumer-stopped",
                    },
                )
            finished.set()
            async with asyncio.timeout(60):
                await sender
    finally:
        try:
            await endpoint.close()
        finally:
            journal.close()
