"""Independent signal exporter. Reads owned interfaces; never changes policies or workloads."""

import argparse
import asyncio
import fcntl
import json
import os
import re
import secrets
import signal
import sqlite3
import sys
from collections.abc import AsyncGenerator
from contextlib import aclosing, closing
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from .client import validate_target
from .kubernetes import Kubernetes, lines
from .network_client import Client, default_directory
from .network_sources import Inventory, Toolchain, items
from .network_store import private_directory
from .signal_broker import Writer, observation
from .subscriptions import SIGNALS, container_id
from .wire import TelemetryError

NETWORK = ("network", "dns", "packets")
NATIVE = ("activity", "runtime")
LOGS = ("application", "admission", "tetragon")
POD_SOURCES = (*NATIVE, *LOGS)


def members(pod: dict[str, Any]) -> dict[str, str]:
    status = pod.get("status", {})
    return {
        item["name"]: cid
        for group in ("containerStatuses", "initContainerStatuses", "ephemeralContainerStatuses")
        for item in status.get(group, [])
        if "running" in item.get("state", {}) and (cid := container_id(item.get("containerID")))
    }


def target(pod: dict[str, Any]) -> dict[str, Any]:
    metadata = pod["metadata"]
    validate_target(metadata["namespace"], metadata["name"], metadata["uid"])
    return {
        "namespace": metadata["namespace"],
        "pod": metadata["name"],
        "pod_uid": metadata["uid"],
        "node": pod["spec"]["nodeName"],
    }


def network_record(record: dict[str, Any], head: int) -> dict[str, Any]:
    event = record["event"]
    targets = []
    for endpoint in event.get("targets", []):
        item = dict(endpoint)
        if record["source"] == "packets" and event.get("sandbox_id"):
            # The helper's container_id only selects a shared network namespace.
            item.update(scope="sandbox", sandbox_id=event["sandbox_id"])
        targets.append(item)
    sequence = record["sequence"]
    position = {
        "stream_id": record["broker_id"],
        "sequence": str(sequence) if sequence is not None else None,
    }
    if sequence is None:
        if event["kind"] != "replay-loss":
            raise ValueError("Unpositioned network data.")
        position.update(first=event["first"], last=event["last"])
    return observation(
        record["cluster_uid"],
        record["source"],
        position,
        record,
        targets,
        mode="replay" if sequence is None or sequence <= head else "live",
    )


async def network(args: argparse.Namespace, writer: Writer, sources: list[str]) -> None:
    state = args.state
    private_directory(state)
    path = default_directory(args.cluster_uid) / "broker.sock"
    client = Client(path, args.cluster_uid, args.broker_id)
    status = await client.status()
    with (
        (state / "export.lock").open("a") as lock,
        closing(sqlite3.connect(state / "positions.sqlite")) as db,
    ):
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        db.execute("PRAGMA synchronous=FULL")
        db.execute("CREATE TABLE IF NOT EXISTS enrollment(id TEXT PRIMARY KEY)")
        db.execute(
            "CREATE TABLE IF NOT EXISTS cursors(source TEXT PRIMARY KEY,seq INTEGER NOT NULL)"
        )
        identity = json.dumps(
            [args.cluster_uid, args.broker_id, args.kafka_cluster_id, args.topic_id]
        )
        previous = db.execute("SELECT id FROM enrollment").fetchone()
        if previous and previous[0] != identity:
            raise ValueError("Exporter identity changed; refusing to reuse saved cursors.")
        with db:
            db.execute("INSERT OR IGNORE INTO enrollment VALUES(?)", (identity,))

        async def consume(name: str) -> None:
            row = db.execute("SELECT seq FROM cursors WHERE source=?", (name,)).fetchone()
            async with aclosing(client.batches(name, after=row[0] if row else 0)) as records:
                async for batch in records:
                    async with asyncio.TaskGroup() as deliveries:
                        for item in batch:
                            deliveries.create_task(
                                writer.send(
                                    network_record(item, status["sources"][name]["sequence"])
                                )
                            )
                    record = batch[-1]
                    seq = (
                        record["sequence"]
                        if record["sequence"] is not None
                        else record["event"]["last"]
                    )
                    with db:
                        db.execute("INSERT OR REPLACE INTO cursors VALUES(?,?)", (name, seq))

        async with asyncio.TaskGroup() as tasks:
            for name in sources:
                tasks.create_task(consume(name))


async def guest(
    kube: Kubernetes, source: str, pod: dict[str, Any]
) -> AsyncGenerator[dict[str, Any], None]:
    subject = target(pod)
    session = await kube.session(
        subject["namespace"], subject["pod"], subject["pod_uid"], source=source
    )
    try:
        state = await session.open()
        sandbox = state["sandbox"]
        if not re.fullmatch("[0-9a-f]{64}", sandbox):
            raise ValueError("Missing native sandbox identity.")
        containers = members(pod)
        async for record in session.events():
            if session.snapshot.get("sandbox") != sandbox:
                raise ValueError("Native sandbox identity changed.")
            item = {**subject, "scope": "sandbox", "sandbox_id": sandbox, "containers": containers}
            if source == "activity" and record.message["kind"] == "guest-syscall":
                cid = container_id(record.message.get("context_data", {}).get("container_id"))
                if cid:
                    item.update(scope="container", container_id=cid)
                    for name, actual in containers.items():
                        if actual == cid:
                            item["container"] = name
            position = {
                "stream_id": record.session_id,
                "agent_epoch": record.agent_epoch,
                "sequence": str(record.sequence) if record.sequence is not None else None,
            }
            if record.sequence is None:
                position["notice_id"] = secrets.token_hex(16)
            yield observation(
                kube.cluster_uid,
                source,
                position,
                {
                    "message": record.message,
                    "capture_policy": session.policy_revision,
                    "received_at": record.received_at,
                },
                [item],
            )
    finally:
        await session.close()


async def logs(
    kube: Kubernetes, source: str, pod: dict[str, Any], name: str
) -> AsyncGenerator[dict[str, Any], None]:
    item = target(pod)
    item.update(scope="container", container=name, container_id=members(pod)[name])
    resource = f"/api/v1/namespaces/{item['namespace']}/pods/{item['pod']}"
    stream = secrets.token_hex(16)
    query = urlencode({"container": name, "follow": "true", "timestamps": "true", "tailLines": "0"})
    args = [*kube.base, "--request-timeout=0", "get", "--raw", resource + "/log?" + query]
    sequence = 0
    async with aclosing(lines(args)) as output:
        async for line in output:
            if not sequence:
                current = await kube.raw(resource)
                if (
                    current["metadata"]["uid"] != item["pod_uid"]
                    or members(current).get(name) != item["container_id"]
                ):
                    raise ValueError("Log target changed before attachment.")
            when, sep, data = line.rstrip(b"\n").partition(b" ")
            if not sep:
                raise ValueError("Log observation has no Kubernetes time.")
            sequence += 1
            event = {
                "timestamp": when.decode(),
                "reader": item,
                "details": json.loads(data) if source == "tetragon" else data.decode(),
            }
            yield observation(
                kube.cluster_uid,
                source,
                {"stream_id": stream, "sequence": str(sequence)},
                event,
                [item] if source == "application" else [],
            )


async def platform_logs(kube: Kubernetes, source: str) -> list[dict[str, Any]]:
    namespace, selector = (
        ("kube-system", "app.kubernetes.io/name=tetragon")
        if source == "tetragon"
        else ("kyverno", "app.kubernetes.io/component=admission-controller")
    )
    query = urlencode({"labelSelector": selector, "limit": 256})
    page = await kube.raw(f"/api/v1/namespaces/{namespace}/pods?{query}")
    if page["metadata"].get("continue"):
        raise RuntimeError("Platform exporter discovery exceeded its bounded inventory.")
    pods: list[dict[str, Any]] = page["items"]
    if source == "tetragon":
        daemon = await kube.raw("/apis/apps/v1/namespaces/kube-system/daemonsets/tetragon")
        pods = [
            p
            for p in pods
            if any(
                o.get("kind") == "DaemonSet" and o.get("uid") == daemon["metadata"]["uid"]
                for o in p["metadata"].get("ownerReferences", [])
            )
        ]
        active = {
            pod["spec"]["nodeName"]
            for pod in pods
            if not pod["metadata"].get("deletionTimestamp") and "export-stdout" in members(pod)
        }
        if len(active) != daemon["status"]["desiredNumberScheduled"]:
            raise RuntimeError("Tetragon node coverage is incomplete.")
    return pods


async def fleet(kube: Kubernetes, writer: Writer, sources: list[str]) -> None:
    inventory = Inventory(kube)
    workers: dict[tuple[str, str, str], asyncio.Task[None]] = {}

    async def capture(source: str, pod: dict[str, Any], name: str) -> None:
        subject = target(pod)
        targets = [subject] if source in (*NATIVE, "application") else []

        async def gap(reason: str) -> None:
            await writer.send(
                observation(
                    kube.cluster_uid,
                    source,
                    {"stream_id": secrets.token_hex(16)},
                    {"kind": "gap", "reason": reason, "reader": subject},
                    targets,
                )
            )

        await gap("attachment-no-startup-coverage")
        stream = guest(kube, source, pod) if source in NATIVE else logs(kube, source, pod, name)
        async with aclosing(stream):
            while True:
                try:
                    record = await anext(stream)
                except (
                    StopAsyncIteration,
                    OSError,
                    RuntimeError,
                    ValueError,
                    KeyError,
                    TelemetryError,
                ) as error:
                    # Do not take over a replaced sandbox or silently restart a changed policy.
                    reason = (
                        error.code if isinstance(error, TelemetryError) else type(error).__name__
                    )
                    await gap("attachment-ended:" + reason)
                    print(
                        f"{source} {subject['pod_uid']} stopped: {reason}; "
                        "explicit reattachment required.",
                        file=sys.stderr,
                    )
                    return
                await writer.send(record)

    async with asyncio.TaskGroup() as tasks:
        while True:
            await inventory.refresh()
            desired: dict[tuple[str, str, str], tuple[dict[str, Any], str]] = {}
            for source in sources:
                platform = source in ("tetragon", "admission")
                pods = (
                    await platform_logs(kube, source) if platform else list(inventory.pods.values())
                )
                for pod in pods:
                    uid = pod["metadata"]["uid"]
                    if (
                        pod["metadata"].get("deletionTimestamp")
                        or pod.get("status", {}).get("phase") != "Running"
                    ):
                        continue
                    if not platform and pod["spec"].get("runtimeClassName") != "gvisor":
                        continue
                    active = members(pod)
                    if source in NATIVE:
                        if active:
                            desired[source, uid, ""] = (pod, "")
                        continue
                    names = ["export-stdout"] if source == "tetragon" else list(active)
                    for name in names:
                        if name in active:
                            desired[source, uid, active[name]] = (pod, name)
                if platform and not any(key[0] == source for key in desired):
                    raise RuntimeError(f"No running {source} exporters found.")
            if len(desired) > 512:
                raise RuntimeError("Source worker capacity exceeded (512).")
            for key in workers.keys() - desired.keys():
                task = workers.pop(key)
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                await writer.send(
                    observation(
                        kube.cluster_uid,
                        key[0],
                        {"stream_id": secrets.token_hex(16)},
                        {"kind": "coverage", "state": "target-ended", "pod_uid": key[1]},
                        [],
                    )
                )
            for key in desired.keys() - workers.keys():
                workers[key] = tasks.create_task(capture(key[0], *desired[key]))
            await asyncio.sleep(3)


async def events(kube: Kubernetes, writer: Writer) -> None:
    path = "/api/v1/events"
    version = (await kube.raw(path + "?limit=1"))["metadata"]["resourceVersion"]
    while True:
        await kube.check_identity()
        query = urlencode({"watch": "true", "timeoutSeconds": 60, "resourceVersion": version})
        async with aclosing(
            lines([*kube.base, "--request-timeout=70s", "get", "--raw", path + "?" + query])
        ) as stream:
            async for raw in stream:
                change = json.loads(raw)
                if change["type"] not in ("ADDED", "MODIFIED", "DELETED"):
                    raise RuntimeError("Kubernetes Event watch lost its position.")
                event = change["object"]
                version = event["metadata"]["resourceVersion"]
                obj = event.get("involvedObject", {})
                targets = []
                if obj.get("kind") == "Pod":
                    targets.append(
                        {
                            "namespace": obj.get("namespace"),
                            "pod": obj.get("name"),
                            "pod_uid": obj.get("uid"),
                        }
                    )
                await writer.send(
                    observation(
                        kube.cluster_uid,
                        "events",
                        {
                            "stream_id": event["metadata"]["uid"],
                            "resource_version": version,
                            "type": change["type"],
                        },
                        change,
                        targets,
                    )
                )


async def metrics(kube: Kubernetes, writer: Writer) -> None:
    while True:
        await kube.check_identity()
        for metric in await items(kube, "/apis/metrics.k8s.io/v1beta1/nodes"):
            await writer.send(
                observation(
                    kube.cluster_uid,
                    "metrics",
                    {"stream_id": metric["metadata"]["name"], "timestamp": metric["timestamp"]},
                    metric,
                    [],
                )
            )
        await asyncio.sleep(15)


async def export(args: argparse.Namespace) -> None:
    kube = Kubernetes(await Toolchain().resolve("kubectl"), args.context, args.kubeconfig)
    await kube.connect()
    if kube.cluster_uid != args.cluster_uid:
        raise ValueError("Selected workload cluster does not match its pinned identity.")
    network_sources = [name for name in args.sources if name in NETWORK]
    pod_sources = [name for name in args.sources if name in POD_SOURCES]
    with closing(Writer(args)) as writer:
        await asyncio.to_thread(writer.verify)
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(writer.monitor())
            if network_sources:
                tasks.create_task(network(args, writer, network_sources))
            if pod_sources:
                tasks.create_task(fleet(kube, writer, pod_sources))
            if "events" in args.sources:
                tasks.create_task(events(kube, writer))
            if "metrics" in args.sources:
                tasks.create_task(metrics(kube, writer))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--kubeconfig")
    parser.add_argument("--cluster-uid", required=True)
    parser.add_argument("--sources", nargs="+", choices=SIGNALS[1:], required=True)
    parser.add_argument("--broker-id", help="Existing network service replay identity")
    parser.add_argument("--state", type=Path, help="Private network cursor directory")
    parser.add_argument("--brokers", required=True)
    parser.add_argument("--kafka-cluster-id", required=True)
    parser.add_argument("--topic-id", required=True)
    parser.add_argument("--tls-dir", type=Path, required=True)
    parser.add_argument("--acknowledge-sensitive", action="store_true", required=True)
    args = parser.parse_args()
    if args.kubeconfig is not None and not Path(args.kubeconfig).is_file():
        parser.error("The explicitly selected kubeconfig file is unavailable.")
    if (
        not args.context
        or args.context != args.context.strip()
        or not args.cluster_uid
        or len(set(args.sources)) != len(args.sources)
    ):
        parser.error("Use an explicit context, cluster UID and distinct sources.")
    if set(args.sources).intersection(NETWORK) and (not args.broker_id or not args.state):
        parser.error("Network subscriptions require --broker-id and --state.")
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        asyncio.run(export(args))
    except KeyboardInterrupt:
        return


if __name__ == "__main__":
    main()
