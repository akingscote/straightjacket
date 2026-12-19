"""Cilium and DNS adapters plus identity-aware continuous workload discovery."""

import asyncio
import json
import os
import re
import shutil
import time
import tomllib
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from .kubernetes import Kubernetes, capture, lines
from .network_broker import Broker
from .processes import OperationError, Processes, diagnostic

Publish = Callable[[dict[str, Any]], Awaitable[None]]


class Toolchain:
    def __init__(self) -> None:
        self.mise = shutil.which("mise")
        if self.mise is None:
            raise RuntimeError("mise is required; install the reviewed tools before collecting.")
        self.directory = Path(__file__).resolve().parents[2]
        self.pins = tomllib.loads((self.directory / "mise.live.toml").read_text())["tools"]
        self.resolved: dict[str, str] = {}

    async def resolve(self, name: str) -> str:
        if name not in ("kubectl", "hubble", "go"):
            raise ValueError("Unsupported network collector tool.")
        if name not in self.resolved:
            key = "aqua:cilium/hubble" if name == "hubble" else name
            installation = Path(
                (
                    await capture(
                        [
                            str(self.mise),
                            "-C",
                            str(self.directory),
                            "-E",
                            "live",
                            "where",
                            f"{key}@{self.pins[key]}",
                        ]
                    )
                )
                .decode()
                .strip()
            ).resolve()
            result = await capture(
                [str(self.mise), "-C", str(self.directory), "-E", "live", "which", name]
            )
            path = result.decode().strip()
            if (
                not Path(path).is_absolute()
                or not Path(path).resolve().is_relative_to(installation)
                or not os.access(path, os.X_OK)
            ):
                raise RuntimeError(f"Install the pinned {name} through mise before collecting.")
            self.resolved[name] = path
        return self.resolved[name]


async def items(kube: Kubernetes, path: str) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    cursor = ""
    for _ in range(100):
        page = await kube.raw(path + "?" + urlencode({"limit": 200, "continue": cursor}))
        result.extend(page["items"])
        cursor = page.get("metadata", {}).get("continue", "")
        if not cursor:
            return result
    raise RuntimeError("Workload discovery exceeded its bounded pagination limit.")


class Inventory:
    def __init__(self, kube: Kubernetes) -> None:
        self.kube = kube
        self.system: frozenset[str] = frozenset()
        self.pods: dict[str, dict[str, Any]] = {}
        self._endpoints: dict[tuple[str, str, str], dict[str, Any]] | None = None
        self.ready = asyncio.Event()

    async def refresh(self) -> None:
        await self.kube.check_identity()
        daemon = await self.kube.raw(
            "/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/gvisor-installer"
        )
        containers = daemon["spec"]["template"]["spec"]["containers"]
        environment = next(c["env"] for c in containers if c["name"] == "installer")
        exclusions = json.loads(
            next(e["value"] for e in environment if e["name"] == "SYSTEM_NAMESPACES")
        )
        if (
            not isinstance(exclusions, list)
            or not exclusions
            or not all(isinstance(s, str) and s for s in exclusions)
        ):
            raise ValueError("Installer system namespace scope is invalid.")
        pods = await items(self.kube, "/api/v1/pods")
        self.system = frozenset(exclusions)
        self.pods = {
            pod["metadata"]["uid"]: pod
            for pod in pods
            if pod["metadata"]["namespace"] not in self.system
        }
        self._endpoints = None
        self.ready.set()

    def targets(self, flow: dict[str, Any]) -> list[dict[str, Any]]:
        if self._endpoints is None:
            self._endpoints = {
                (pod["metadata"]["namespace"], pod["metadata"]["name"], address["ip"]): pod
                for pod in self.pods.values()
                for address in pod.get("status", {}).get("podIPs", [])
            }
        targets = []
        for side in ("source", "destination"):
            peer = flow.get(side, {})
            if not isinstance(peer, dict):
                continue
            namespace, name = peer.get("namespace"), peer.get("pod_name")
            address = flow.get("IP", {}).get(side)
            if not isinstance(namespace, str) or not namespace or namespace in self.system:
                continue
            pod = (
                self._endpoints.get((namespace, name, address))
                if isinstance(name, str) and isinstance(address, str)
                else None
            )
            target = {"namespace": namespace, "pod": name, "pod_uid": None, "side": side}
            if pod and isinstance(flow.get("time"), str):
                try:
                    emitted = datetime.fromisoformat(flow["time"].replace("Z", "+00:00"))
                    created = datetime.fromisoformat(
                        pod["metadata"]["creationTimestamp"].replace("Z", "+00:00")
                    )
                    if emitted >= created:
                        target["pod_uid"] = pod["metadata"]["uid"]
                except (ValueError, KeyError, TypeError):
                    target["attribution"] = "unverified-timestamp"
            targets.append(target)
        return targets


def observation(
    source: str, message: dict[str, Any], inventory: Inventory
) -> dict[str, Any] | None:
    if "lost_events" in message:
        return {"kind": "upstream-loss", "details": message["lost_events"]}
    if "node_status" in message:
        return {"kind": "coverage", "details": message["node_status"]}
    flow = message.get("flow")
    if not isinstance(flow, dict):
        raise ValueError("Hubble returned an unknown observation.")
    targets = inventory.targets(flow)
    if not targets:
        return None
    details = {
        key: flow[key]
        for key in (
            "time",
            "uuid",
            "node_name",
            "source",
            "destination",
            "IP",
            "l4",
            "verdict",
            "drop_reason_desc",
            "traffic_direction",
            "is_reply",
            "event_type",
        )
        if key in flow
    }
    if source == "dns":
        layer = flow.get("l7")
        if not isinstance(layer, dict) or not isinstance(layer.get("dns"), dict):
            raise ValueError("DNS source returned an observation without DNS fields.")
        details["dns"] = layer["dns"]
        details["event_type"] = layer.get("type")
        details["latency_ns"] = layer.get("latency_ns")
    return {"kind": "dns" if source == "dns" else "flow", "targets": targets, "details": details}


async def follow_hubble(
    source: str, kube: Kubernetes, tools: Toolchain, inventory: Inventory, publish: Publish
) -> None:
    await inventory.ready.wait()
    await kube.check_identity()
    binary = await tools.resolve("hubble")
    arguments = [
        binary,
        "--config=/dev/null",
        "observe",
        "--follow",
        "--last=0",
        "--output=json",
    ]
    if source == "dns":
        arguments += ["--protocol", "dns"]
    await publish(
        {
            "kind": "coverage",
            "state": "connecting",
            "capture_point": "Cilium DNS proxy via Hubble" if source == "dns" else "Cilium/Hubble",
            "all_ports": source == "network",
            "policy_changes": False,
            "lossless": False,
        }
    )
    async with relay(kube) as address:
        async for line in lines([*arguments, "--server", address]):
            value = json.loads(line)
            if not isinstance(value, dict):
                raise ValueError("Hubble returned invalid JSON.")
            event = observation(source, value, inventory)
            if event is not None:
                await publish(event)
    raise RuntimeError("Hubble stream ended; observations during reconnect may be missing.")


@asynccontextmanager
async def relay(kube: Kubernetes) -> AsyncIterator[str]:
    # Pin the API endpoint as well as context: Hubble's own forwarder cannot do this.
    processes = Processes(limit=1)
    try:
        async with processes.spawn(
            [
                *kube.base,
                "--request-timeout=0",
                "-n",
                "kube-system",
                "port-forward",
                "--address=127.0.0.1",
                "service/hubble-relay",
                "0:80",
            ]
        ) as running:
            output = running.process.stdout
            assert output is not None
            async with asyncio.timeout(30):
                for _ in range(10):
                    line = await output.readline()
                    match = re.fullmatch(rb"Forwarding from 127\.0\.0\.1:(\d+) -> \d+\s*", line)
                    if match:
                        port = int(match[1])
                        if not 1 <= port <= 65535:
                            raise RuntimeError("Relay returned an invalid loopback port.")
                        break
                    if not line:
                        await running.stderr_done
                        raise RuntimeError(
                            diagnostic(running.errors) or "Relay tunnel exited before readiness."
                        )
                else:
                    raise RuntimeError("Relay tunnel did not announce loopback readiness.")

            async def drain() -> None:
                while await output.read(8192):
                    pass

            reader = asyncio.create_task(drain())
            try:
                await kube.check_identity()
                yield f"127.0.0.1:{port}"
            finally:
                reader.cancel()
                await asyncio.gather(reader, return_exceptions=True)
    except (OperationError, TimeoutError) as error:
        raise RuntimeError(f"Hubble Relay tunnel failed: {error}") from error


class Controllers:
    def __init__(
        self,
        kube: Kubernetes,
        broker: Broker,
        tools: Toolchain,
        sources: tuple[str, ...],
    ) -> None:
        self.kube, self.broker, self.tools, self.sources = kube, broker, tools, sources
        self.inventory = Inventory(kube)
        self.children: dict[tuple[str, str], asyncio.Task[None]] = {}
        self.closed = False

    async def supervise(self, source: str, target: dict[str, Any] | None = None) -> None:
        failures = 0
        current = asyncio.current_task()
        while True:
            if current is not None and current.cancelling():
                raise asyncio.CancelledError
            started = time.monotonic()
            capture_id = os.urandom(12).hex()
            identity = (
                {
                    "namespace": target["metadata"]["namespace"],
                    "pod": target["metadata"]["name"],
                    "pod_uid": target["metadata"]["uid"],
                    "node": target["spec"]["nodeName"],
                }
                if target
                else None
            )

            async def publish(
                event: dict[str, Any],
                capture_id: str = capture_id,
                identity: dict[str, Any] | None = identity,
            ) -> None:
                await self.broker.publish(
                    source,
                    {
                        **event,
                        "capture_id": capture_id,
                        **({"targets": [identity]} if identity else {}),
                    },
                )

            try:
                if source in ("network", "dns"):
                    await follow_hubble(source, self.kube, self.tools, self.inventory, publish)
                elif source == "packets":
                    from .packet_source import follow_packets

                    assert target is not None
                    await follow_packets(self.kube, target, publish)
                else:
                    from .http_source import follow_http

                    assert target is not None
                    await follow_http(
                        self.kube, target, self.broker.store.directory, self.tools.resolve, publish
                    )
                reason = "Source lease ended; reattaching with an explicit collection gap."
            except (RuntimeError, ValueError, KeyError) as error:
                if current is not None and current.cancelling():
                    raise
                reason = str(error)[:2000]
            except OSError:
                # Storage failures must stop the daemon, not masquerade as reconnectable loss.
                raise
            if current is not None and current.cancelling():
                raise asyncio.CancelledError
            await publish({"kind": "gap", "reason": reason})
            failures = 1 if time.monotonic() - started > 30 else failures + 1
            await asyncio.sleep(min(2 ** min(failures, 5), 30))

    async def run(self) -> None:
        try:
            while True:
                await self.inventory.refresh()
                desired: dict[tuple[str, str], dict[str, Any] | None] = {
                    (source, ""): None for source in self.sources if source in ("network", "dns")
                }
                eligible = [
                    p
                    for p in self.inventory.pods.values()
                    if p["spec"].get("runtimeClassName") == "gvisor"
                    and p.get("status", {}).get("phase") == "Running"
                    and p["spec"].get("nodeName")
                    and not p["metadata"].get("deletionTimestamp")
                ]
                if len(eligible) > 64 and set(self.sources) & {"http", "packets"}:
                    raise RuntimeError("More than 64 eligible Pods; fleet capacity exceeded.")
                for source in self.sources:
                    if source in ("http", "packets"):
                        for pod in eligible:
                            desired[(source, pod["metadata"]["uid"])] = pod
                for key, task in tuple(self.children.items()):
                    if task.done():
                        task.result()
                        raise RuntimeError("A continuous source controller exited unexpectedly.")
                    if key not in desired:
                        task.cancel()
                        result = await asyncio.gather(task, return_exceptions=True)
                        if isinstance(result[0], Exception):
                            raise result[0]
                        del self.children[key]
                        await self.broker.publish(
                            key[0],
                            {"kind": "coverage", "state": "target-ended", "pod_uid": key[1]},
                        )
                for key, target in desired.items():
                    if key not in self.children:
                        self.children[key] = asyncio.create_task(self.supervise(key[0], target))
                await asyncio.sleep(3)
        finally:
            for task in self.children.values():
                task.cancel()
            results = await asyncio.gather(*self.children.values(), return_exceptions=True)
            errors = [str(error) for error in results if isinstance(error, Exception)]
            if errors:
                raise RuntimeError("Source cleanup failed: " + "; ".join(errors))
