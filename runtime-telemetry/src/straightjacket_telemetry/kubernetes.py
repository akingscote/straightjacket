"""Reusable explicit-context Kubernetes transport with bounded child processes."""

import asyncio
import json
import os
import signal
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from straightjacket_telemetry.client import (
    select_target,
    validate_target,
)
from straightjacket_telemetry.session import ExecTransport, Session, exec_command
from straightjacket_telemetry.wire import MAX_RESPONSE


async def terminate(process: asyncio.subprocess.Process) -> None:
    if process.returncode is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            await asyncio.wait_for(process.wait(), 3)
        except TimeoutError:
            os.killpg(process.pid, signal.SIGKILL)
            await process.wait()
    except ProcessLookupError:
        await process.wait()


async def bounded(reader: asyncio.StreamReader, limit: int) -> bytes:
    result = bytearray()
    while data := await reader.read(65_536):
        result.extend(data)
        if len(result) > limit:
            raise RuntimeError("Kubernetes command output exceeded its limit.")
    return bytes(result)


async def capture(arguments: list[str], timeout: float = 25) -> bytes:
    process = await asyncio.create_subprocess_exec(
        *arguments,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    assert process.stdout is not None and process.stderr is not None
    readers = [
        asyncio.create_task(bounded(process.stdout, 2_097_152)),
        asyncio.create_task(bounded(process.stderr, 8192)),
    ]
    try:
        async with asyncio.timeout(timeout):
            output, error = await asyncio.gather(*readers)
            if await process.wait():
                raise RuntimeError(error.decode(errors="replace")[-2000:])
            return output
    finally:
        await terminate(process)
        for reader in readers:
            if not reader.done():
                reader.cancel()
        await asyncio.gather(*readers, return_exceptions=True)


async def lines(arguments: list[str]) -> AsyncGenerator[bytes, None]:
    process = await asyncio.create_subprocess_exec(
        *arguments,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        limit=MAX_RESPONSE + 1,
        start_new_session=True,
    )
    assert process.stdout is not None and process.stderr is not None
    errors = asyncio.create_task(bounded(process.stderr, 8192))
    try:
        while line := await process.stdout.readline():
            if errors.done():
                errors.result()
            if len(line) > MAX_RESPONSE:
                raise RuntimeError("Telemetry message exceeded its wire limit.")
            yield line
        error = await errors
        if await process.wait():
            raise RuntimeError(error.decode(errors="replace")[-2000:])
    finally:
        await terminate(process)
        if not errors.done():
            errors.cancel()
        await asyncio.gather(errors, return_exceptions=True)


class Kubernetes:
    def __init__(
        self, binary: str, context: str, kubeconfig: str | None, server: str | None = None
    ) -> None:
        self.base = [binary, "--context", context]
        if kubeconfig:
            self.base += ["--kubeconfig", str(Path(kubeconfig).resolve())]
        self.cluster_uid = ""
        self.expected_server = server

    async def raw(self, path: str) -> dict[str, Any]:
        value = json.loads(
            await capture([*self.base, "--request-timeout=20s", "get", "--raw", path])
        )
        if not isinstance(value, dict):
            raise RuntimeError("Expected a Kubernetes resource.")
        return value

    async def connect(self) -> None:
        config = json.loads(
            await capture([*self.base, "config", "view", "--minify", "-o", "json"])
        )["clusters"][0]["cluster"]
        server = config["server"]
        if self.expected_server is not None and server != self.expected_server:
            raise RuntimeError("The selected context no longer matches the expected API server.")
        if (
            urlsplit(server).scheme != "https"
            or config.get("insecure-skip-tls-verify")
            or urlsplit(server).username is not None
        ):
            raise RuntimeError("Telemetry requires an HTTPS context with TLS verification.")
        self.base += ["--server", server]
        self.cluster_uid = (await self.raw("/api/v1/namespaces/kube-system"))["metadata"]["uid"]

    async def check_identity(self) -> None:
        current = (await self.raw("/api/v1/namespaces/kube-system"))["metadata"]["uid"]
        if current != self.cluster_uid:
            raise RuntimeError("Cluster identity changed; refusing to continue telemetry.")

    async def target(self, namespace: str, name: str, uid: str) -> dict[str, Any]:
        validate_target(namespace, name, uid)
        daemon = await self.raw(
            "/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/gvisor-installer"
        )
        environment = daemon["spec"]["template"]["spec"]["containers"][0]["env"]
        exclusions = next(
            (item.get("value") for item in environment if item["name"] == "SYSTEM_NAMESPACES"), None
        )
        if not exclusions:
            raise RuntimeError("The installer does not publish its authoritative namespace scope.")
        system_namespaces = json.loads(exclusions)
        if (
            not isinstance(system_namespaces, list)
            or not system_namespaces
            or not all(isinstance(item, str) for item in system_namespaces)
        ):
            raise RuntimeError("Invalid installer system-namespace configuration.")
        pod = await self.raw(f"/api/v1/namespaces/{namespace}/pods/{name}")
        query = urlencode(
            {
                "labelSelector": "app=gvisor-installer",
                "fieldSelector": "spec.nodeName=" + pod["spec"]["nodeName"],
                "limit": 100,
            }
        )
        page = await self.raw("/api/v1/namespaces/straightjacket-runtime/pods?" + query)
        if page.get("metadata", {}).get("continue"):
            raise RuntimeError("Installer discovery exceeded its bounded page.")
        return select_target(namespace, name, uid, system_namespaces, pod, daemon, page["items"])

    async def command(self, target: dict[str, Any], value: dict[str, Any]) -> list[str]:
        return exec_command([*self.base, "--request-timeout=0"], target["installer"], value)

    async def session(
        self,
        namespace: str,
        pod: str,
        uid: str,
        *,
        source: str = "runtime",
    ) -> Session:
        target = await self.target(namespace, pod, uid)

        async def command(value: dict[str, Any]) -> list[str]:
            return await self.command(target, value)

        async def control(argv: list[str]) -> bytes:
            return await capture(argv, timeout=65)

        return Session(
            ExecTransport(command, control, lines, self.check_identity),
            {
                key: target["options"][key]
                for key in ("namespace", "pod", "pod_uid", "container_id")
            },
            source=source,
        )
