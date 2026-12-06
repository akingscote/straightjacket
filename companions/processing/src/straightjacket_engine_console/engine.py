"""One configured processing target with bounded, identity-checked local access."""

import asyncio
import json
import os
import re
import secrets
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field
from straightjacket_telemetry.processes import OperationError, Processes
from straightjacket_telemetry.readiness import calico_readiness

if TYPE_CHECKING:
    from .processing_interfaces import InterfaceTunnel

DIRECTORY = Path(__file__).resolve().parents[2]
ENGINE_DIRECTORY = DIRECTORY.parents[1] / "correlation-engine"


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    name: str = Field(min_length=1, max_length=100)
    context: str = Field(min_length=1, max_length=512, pattern=r"^[^\x00-\x1f\x7f]+$")
    kubeconfig: Path
    engine_cluster_uid: UUID

    @classmethod
    def load(cls, path: Path) -> "Settings":
        value = cls.model_validate_json(path.read_text())
        kubeconfig = value.kubeconfig
        if not kubeconfig.is_absolute():
            kubeconfig = path.resolve().parent / kubeconfig
        if not kubeconfig.is_file():
            raise ValueError("The configured engine kubeconfig does not exist.")
        return value.model_copy(update={"kubeconfig": kubeconfig.resolve()})


@dataclass
class Connection:
    id: str
    owner: str
    context: str
    server: str
    cluster_uid: str
    touched: float = field(default_factory=time.monotonic)
    control: asyncio.Lock = field(default_factory=asyncio.Lock)
    processing_interfaces: dict[str, "InterfaceTunnel"] = field(default_factory=dict)
    networking: dict[str, Any] = field(default_factory=lambda: {"state": "unknown"})


class Engine:
    def __init__(self, settings: Settings, processes: Processes | None = None) -> None:
        self.settings = settings
        self.processes = processes or Processes()
        self.connections: dict[str, Connection] = {}
        self.paths: dict[str, str] = {}
        self.lock = asyncio.Lock()
        self.mise = shutil.which("mise")
        if self.mise is None:
            raise RuntimeError("mise is required to run the processing companion.")

    def environment_for(self, context: str) -> dict[str, str]:
        if context != self.settings.context:
            raise OperationError("Only the configured processing context is allowed.", 409)
        paths = list(dict.fromkeys(str(Path(path).parent) for path in self.paths.values()))
        return {
            **os.environ,
            "PATH": os.pathsep.join([*paths, os.environ.get("PATH", "")]),
            "KUBECONFIG": str(self.settings.kubeconfig),
            "MISE_AUTO_INSTALL": "0",
            "MISE_EXEC_AUTO_INSTALL": "0",
            "AZURE_EXTENSION_USE_DYNAMIC_INSTALL": "no",
        }

    async def resolve(self, binary: str) -> str:
        if binary not in ("kubectl", "kubelogin", "az"):
            raise OperationError("Unknown managed tool.", 422)
        if binary not in self.paths:
            output = await self.processes.capture(
                [str(self.mise), "-C", str(ENGINE_DIRECTORY), "which", binary],
                env=self.environment_for(self.settings.context),
                timeout=10,
                limit=4096,
            )
            path = output.decode().strip()
            if not Path(path).is_absolute() or not os.access(path, os.X_OK):
                raise OperationError(f"Install the engine's pinned {binary} through mise.", 503)
            self.paths[binary] = path
        return self.paths[binary]

    async def inspect(self, context: str) -> dict[str, str]:
        environment = self.environment_for(context)
        output = await self.processes.capture(
            [
                await self.resolve("kubectl"),
                "--kubeconfig",
                str(self.settings.kubeconfig),
                "--context",
                context,
                "config",
                "view",
                "--minify",
                "-o",
                'jsonpath={.clusters[0].cluster.server}{"\\n"}'
                '{.clusters[0].cluster.insecure-skip-tls-verify}{"\\n"}'
                '{.users[0].user.exec.command}{"\\n"}{.users[0].user.auth-provider.name}',
            ],
            env=environment,
            timeout=5,
            limit=4096,
        )
        parts = output.decode().split("\n")
        server = parts[0]
        parsed = urlsplit(server)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or re.search(r"[\x00-\x1f\x7f]", server)
            or (len(parts) > 1 and parts[1].strip() == "true")
        ):
            raise OperationError(
                "The engine API requires HTTPS with certificate verification.", 409
            )
        if len(parts) > 2 and parts[2] == "kubelogin":
            await self.resolve("kubelogin")
            await self.resolve("az")
        if len(parts) > 3 and parts[3] == "azure":
            raise OperationError("Replace legacy Azure authentication with pinned kubelogin.", 409)
        return {"context": context, "server": server}

    async def base(self, connection: Connection, request_timeout: str = "10s") -> list[str]:
        return [
            await self.resolve("kubectl"),
            "--kubeconfig",
            str(self.settings.kubeconfig),
            "--context",
            connection.context,
            "--server",
            connection.server,
            "--request-timeout=" + request_timeout,
        ]

    async def raw(self, connection: Connection, path: str) -> dict[str, Any]:
        output = await self.processes.capture(
            [*await self.base(connection), "get", "--raw=" + path],
            env=self.environment_for(connection.context),
            timeout=12,
            limit=1_048_576,
        )
        value = json.loads(output)
        if not isinstance(value, dict):
            raise OperationError("Unexpected Kubernetes response.", 502)
        return value

    async def check_identity(self, connection: Connection) -> None:
        inspected = await self.inspect(connection.context)
        if inspected["server"] != connection.server:
            raise OperationError("The engine API target changed. Reconnect.", 409)
        identity = await self.raw(connection, "/api/v1/namespaces/kube-system")
        if identity["metadata"]["uid"] != connection.cluster_uid:
            raise OperationError("The engine cluster identity changed. Access refused.", 409)
        if connection.cluster_uid != str(self.settings.engine_cluster_uid):
            raise OperationError("This is not the configured processing cluster.", 409)

    async def connect(self, owner: str) -> Connection:
        from .processing import Processing

        async with asyncio.timeout(25), self.lock:
            for existing in tuple(self.connections.values()):
                if existing.owner == owner:
                    await self.disconnect(existing)
            if len(self.connections) >= 4:
                raise OperationError("Close another processing-companion tab first.", 429)
            inspected = await self.inspect(self.settings.context)
            connection = Connection(
                secrets.token_urlsafe(24),
                owner,
                self.settings.context,
                inspected["server"],
                str(self.settings.engine_cluster_uid),
            )
            try:
                await Processing(self).engine(connection)
                await self.networking(connection)
            except (ValueError, KeyError, TypeError) as error:
                raise OperationError(
                    "Invalid engine identity or public configuration.", 502
                ) from error
            self.connections[connection.id] = connection
            return connection

    async def networking(self, connection: Connection) -> None:
        connection.networking = await calico_readiness(
            lambda path: self.raw(connection, path),
            api_policy=("straightjacket-processing", "engine-api-only"),
        )

    def get(self, identifier: str, owner: str) -> Connection:
        connection = self.connections.get(identifier)
        if connection is None or connection.owner != owner:
            raise OperationError("Engine connection expired. Reconnect.", 404)
        connection.touched = time.monotonic()
        return connection

    async def disconnect(self, connection: Connection) -> None:
        async with connection.control:
            for tunnel in tuple(connection.processing_interfaces.values()):
                await tunnel.close()
            connection.processing_interfaces.clear()
            self.connections.pop(connection.id, None)

    async def reap(self) -> None:
        for connection in tuple(self.connections.values()):
            if time.monotonic() - connection.touched > 120:
                await self.disconnect(connection)

    async def close(self) -> None:
        try:
            results = await asyncio.gather(
                *(self.disconnect(connection) for connection in tuple(self.connections.values())),
                return_exceptions=True,
            )
            for result in results:
                if isinstance(result, BaseException):
                    raise result
        finally:
            await self.processes.close()
