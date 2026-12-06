"""Acknowledged daemon-owned decrypted HTTPS source, independent of subscribers.

The caller persists every observation and loss indication. This adapter does not
create payload files, pause workloads, retry, or hide the gap at lease rollover.
"""

import asyncio
import json
import os
import secrets
import tomllib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from straightjacket_telemetry.client import validate_target
from straightjacket_telemetry.http_capture import REPOSITORY, HttpCapture
from straightjacket_telemetry.kubernetes import Kubernetes
from straightjacket_telemetry.processes import OperationError, Processes


@dataclass
class _Connection:
    context: str
    cluster_uid: str
    id: str = field(default_factory=lambda: secrets.token_hex(16))
    owner: str = "http-source"


@dataclass
class _Selection:
    namespace: str
    pod: str
    pod_uid: str
    capture_plan: str = ""


@dataclass
class _Stream:
    connection: _Connection
    selection: _Selection
    state: str = "starting"
    changed: asyncio.Event = field(default_factory=asyncio.Event)
    capture_control: dict[str, Any] | None = None
    capture_status: dict[str, Any] = field(default_factory=dict)
    cleanup_error: str | None = None

    def status(self, state: str, message: str) -> None:
        self.state = state
        self.changed.set()

    def emit(self, kind: str, summary: str, details: dict[str, Any], **target: str) -> None:
        raise RuntimeError("Daemon HTTP captures must publish full records, not browser previews.")


class _Tools:
    def __init__(self, resolve: Callable[[str], Awaitable[str]]) -> None:
        self._resolve = resolve
        self.pins = tomllib.loads((REPOSITORY / "runtime-telemetry/mise.live.toml").read_text())[
            "tools"
        ]

    async def resolve(self, name: str) -> str:
        if name not in ("go", "kubectl"):
            raise OperationError("Unreviewed HTTP collector tool.", 409)
        return await self._resolve(name)


class _Host:
    def __init__(
        self, kube: Kubernetes, directory: Path, tools: _Tools, system_namespaces: list[str]
    ) -> None:
        self.kube, self.tools = kube, tools
        self.system_namespaces = system_namespaces
        self.directory = directory / "http-control"
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.directory.is_symlink():
            raise OperationError("HTTP control directory must not be a symbolic link.", 409)
        self.directory.chmod(0o700)
        self.processes = Processes()
        self.environment = dict(os.environ)

    def environment_for(self, context: str) -> dict[str, str]:
        return self.environment

    async def base(self, connection: _Connection, request_timeout: str = "40s") -> list[str]:
        return [*self.kube.base, "--request-timeout=" + request_timeout]

    async def check_identity(self, connection: _Connection) -> None:
        if self.kube.cluster_uid != connection.cluster_uid:
            raise OperationError("HTTP capture cluster identity changed.", 409)
        await self.kube.check_identity()

    async def raw(self, connection: _Connection, path: str) -> dict[str, Any]:
        return await self.kube.raw(path)

    async def items(
        self, connection: _Connection, path: str, **filters: str
    ) -> tuple[list[dict[str, Any]], str]:
        items: list[dict[str, Any]] = []
        continuation = ""
        for _ in range(10):
            query = {**filters, "limit": "200"}
            if continuation:
                query["continue"] = continuation
            page = await self.raw(connection, path + "?" + urlencode(query))
            items.extend(page["items"])
            metadata = page["metadata"]
            continuation = metadata.get("continue", "")
            if not continuation:
                return items, metadata.get("resourceVersion", "")
        raise OperationError("HTTP capture discovery exceeded its bounded page limit.", 413)


class _Job:
    def progress(self, message: str) -> None:
        pass


async def follow_http(
    kube: Kubernetes,
    pod: dict[str, Any],
    directory: Path,
    resolve: Callable[[str], Awaitable[str]],
    publish: Callable[[dict[str, Any]], Awaitable[None]],
) -> None:
    """Run one exact-Pod safety lease; the caller acknowledges policy activation.

    ``kube`` must already be connected using the pinned, verified HTTPS transport.
    ``publish`` owns durable buffering; complete node messages are preserved,
    including cumulative queue loss. Expiry is explicit and returns only after
    cleanup; failures and cancellation propagate, and cleanup failures are errors.
    """
    try:
        await _follow_http(kube, pod, directory, resolve, publish)
    except (OperationError, ValueError, KeyError, TypeError) as error:
        raise RuntimeError("HTTP capture failed: " + str(error)) from error


async def _follow_http(
    kube: Kubernetes,
    pod: dict[str, Any],
    directory: Path,
    resolve: Callable[[str], Awaitable[str]],
    publish: Callable[[dict[str, Any]], Awaitable[None]],
) -> None:
    metadata = pod["metadata"]
    selection = _Selection(metadata["namespace"], metadata["name"], metadata["uid"])
    validate_target(selection.namespace, selection.pod, selection.pod_uid)
    tools = _Tools(resolve)
    if not kube.cluster_uid or "--context" not in kube.base or "--server" not in kube.base:
        raise OperationError("Connect an identity-verified Kubernetes transport first.", 409)
    context = kube.base[kube.base.index("--context") + 1]
    server = kube.base[kube.base.index("--server") + 1]
    if (
        not context
        or urlsplit(server).scheme != "https"
        or urlsplit(server).username is not None
        or any(arg.startswith("--insecure-skip-tls-verify") for arg in kube.base)
        or Path(kube.base[0]).resolve() != Path(await tools.resolve("kubectl")).resolve()
    ):
        raise OperationError("HTTP capture requires pinned kubectl and verified HTTPS.", 409)
    await kube.check_identity()
    await kube.target(selection.namespace, selection.pod, selection.pod_uid)
    namespace = await kube.raw("/api/v1/namespaces/" + selection.namespace)
    if (
        namespace["metadata"].get("labels", {}).get("pod-security.kubernetes.io/enforce")
        != "restricted"
    ):
        raise OperationError("HTTP capture requires a restricted workload namespace.", 409)
    daemon = await kube.raw(
        "/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/gvisor-installer"
    )
    environment = daemon["spec"]["template"]["spec"]["containers"][0]["env"]
    exclusions = json.loads(
        next(item["value"] for item in environment if item["name"] == "SYSTEM_NAMESPACES")
    )
    if (
        not isinstance(exclusions, list)
        or not exclusions
        or not all(isinstance(item, str) for item in exclusions)
        or selection.namespace in exclusions
    ):
        raise OperationError("Invalid authoritative workload namespace scope.", 409)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink() or directory.stat().st_uid != os.getuid():
        raise OperationError("HTTP capture requires an owned, private data directory.", 409)
    directory.chmod(0o700)
    connection = _Connection(context, kube.cluster_uid)
    host = _Host(kube, directory, tools, exclusions)
    controller = HttpCapture(host)
    stream = _Stream(connection, selection)

    async def forward(value: dict[str, Any]) -> None:
        await publish(
            {
                **value,
                "source": "tls-http",
                "collector": "envoy.ext_proc",
                "context": connection.context,
                "cluster_uid": connection.cluster_uid,
                "namespace": selection.namespace,
                "pod": selection.pod,
                "pod_uid": selection.pod_uid,
                "lease": stream.capture_control["lease"] if stream.capture_control else None,
            }
        )

    try:
        await forward(
            {
                "kind": "capture-state",
                "state": "preflight",
                "message": "Validating and dry-running the acknowledged HTTPS observation policy.",
            }
        )
        review = await controller.plan(_Job(), connection, selection)
        selection.capture_plan = review["id"]
        stream.capture_control = controller.take(connection, selection)
        await controller.run(stream, publish=forward)
    except asyncio.CancelledError:
        await forward(
            {
                "kind": "capture-state",
                "state": "stopped",
                "message": "HTTP source cancelled; owned capture cleanup confirmed.",
            }
        )
        raise
    except Exception as error:
        await forward(
            {
                "kind": "capture-state",
                "state": "failed",
                "message": str(error),
                "cleanup_error": stream.cleanup_error,
            }
        )
        raise
    finally:
        await host.processes.close()
