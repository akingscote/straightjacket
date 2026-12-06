"""Explicit, connection-owned loopback access to the two fixed engine interfaces."""

import asyncio
import logging
import re
import secrets
import ssl
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import httpx
from straightjacket_telemetry.processes import OperationError

from .engine import Connection, Engine
from .processing import NAMESPACE, Processing

LOGGER = logging.getLogger(__name__)
Interface = Literal["grafana", "flink"]
SERVICES: dict[Interface, tuple[str, int, str]] = {
    "grafana": ("grafana", 3000, "/api/health"),
    "flink": ("flink-rest", 8081, "/overview"),
}
LIFETIME = 30 * 60
IDENTITY_INTERVAL = 30


@dataclass
class InterfaceTunnel:
    service: Interface
    id: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    ready: asyncio.Event = field(default_factory=asyncio.Event)
    task: asyncio.Task[None] | None = None
    state: str = "connecting"
    message: str = "Connecting..."
    url: str | None = None
    expires_at: str | None = None
    public_ca: str | None = None
    failure: OperationError | None = None

    def snapshot(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "service": self.service,
            "state": self.state,
            "message": self.message,
            "url": self.url if self.state == "connected" else None,
            "expires_at": self.expires_at,
            "public_ca": self.public_ca if self.state == "connected" else None,
        }

    async def close(self) -> None:
        if self.task:
            if not self.task.done():
                self.task.cancel()
            try:
                await self.task
            except asyncio.CancelledError:
                pass


class ProcessingInterfaces:
    def __init__(self, live: Engine) -> None:
        self.live = live

    async def connect(self, connection: Connection, service: Interface) -> dict[str, Any]:
        if service not in SERVICES:
            raise OperationError("Unknown processing interface.", 422)
        async with connection.control:
            if previous := connection.processing_interfaces.get(service):
                await previous.close()
            tunnel = InterfaceTunnel(service)
            connection.processing_interfaces[service] = tunnel
            tunnel.task = asyncio.create_task(self.run(connection, tunnel))
            committed = False
            try:
                await asyncio.wait_for(tunnel.ready.wait(), 25)
                if tunnel.task.done():
                    await tunnel.task
                if tunnel.failure:
                    raise tunnel.failure
                if tunnel.state != "connected":
                    raise OperationError("The dashboard connection closed during startup.", 502)
                committed = True
                return tunnel.snapshot()
            except TimeoutError as error:
                raise OperationError(
                    "Dashboard connection timed out. Try connecting again.", 504
                ) from error
            finally:
                if not committed:
                    await tunnel.close()

    async def disconnect(self, connection: Connection, service: Interface, identifier: str) -> None:
        async with connection.control:
            tunnel = connection.processing_interfaces.get(service)
            if tunnel and tunnel.id == identifier:
                await tunnel.close()
                connection.processing_interfaces.pop(service, None)

    async def run(self, connection: Connection, tunnel: InterfaceTunnel) -> None:
        try:
            _, certificate = await Processing(self.live).engine(connection)
            trust = ssl.create_default_context(cadata=certificate)
            service, remote_port, health = SERVICES[tunnel.service]
            environment = {
                **self.live.environment_for(connection.context),
                "KUBECTL_PORT_FORWARD_WEBSOCKETS": "false",
            }
            async with self.live.processes.spawn(
                [
                    *await self.live.base(connection, "0"),
                    "-n",
                    NAMESPACE,
                    "port-forward",
                    "--address",
                    "127.0.0.1",
                    "service/" + service,
                    ":" + str(remote_port),
                ],
                env=environment,
            ) as running:
                output = running.process.stdout
                assert output is not None
                line = await output.readline()
                match = re.fullmatch(
                    rb"Forwarding from 127\.0\.0\.1:(\d+) -> "
                    + str(remote_port).encode()
                    + rb"\r?\n",
                    line,
                )
                if not match or not 1 <= int(match[1]) <= 65535:
                    raise OperationError(
                        "Could not open the dashboard tunnel. Check service readiness.", 502
                    )
                protocol = "https" if tunnel.service == "grafana" else "http"
                url = f"{protocol}://127.0.0.1:{int(match[1])}/"
                async with httpx.AsyncClient(
                    base_url=url, verify=trust, trust_env=False, follow_redirects=False, timeout=8
                ) as client:
                    result = await Processing.fetch(client, health)
                if (
                    not isinstance(result, dict)
                    or (tunnel.service == "grafana" and result.get("database") != "ok")
                    or (
                        tunnel.service == "flink"
                        and not isinstance(result.get("taskmanagers"), int)
                    )
                ):
                    raise OperationError("The dashboard did not pass its readiness check.", 502)
                await self.live.check_identity(connection)
                self.live.get(connection.id, connection.owner)
                tunnel.url = url
                tunnel.public_ca = certificate if tunnel.service == "grafana" else None
                tunnel.expires_at = (datetime.now(UTC) + timedelta(seconds=LIFETIME)).isoformat()
                tunnel.state, tunnel.message = "connected", "Connected"
                tunnel.ready.set()
                deadline = time.monotonic() + LIFETIME
                next_identity = time.monotonic() + IDENTITY_INTERVAL
                while (remaining := deadline - time.monotonic()) > 0:
                    try:
                        chunk = await asyncio.wait_for(output.read(4096), min(5, remaining))
                        if not chunk:
                            raise OperationError("The dashboard tunnel closed. Connect again.", 502)
                    except TimeoutError:
                        pass
                    if time.monotonic() >= next_identity:
                        async with asyncio.timeout(15):
                            await self.live.check_identity(connection)
                        self.live.get(connection.id, connection.owner)
                        next_identity = time.monotonic() + IDENTITY_INTERVAL
                tunnel.message = "Connection expired after 30 minutes. Connect again."
        except OperationError as error:
            tunnel.failure = error
        except (httpx.HTTPError, TimeoutError) as error:
            tunnel.failure = OperationError(
                "The dashboard is unreachable. Check service readiness and the engine CA.", 502
            )
            LOGGER.warning(
                "Processing interface %s failed: %s", tunnel.service, type(error).__name__
            )
        except (ValueError, KeyError, TypeError, ssl.SSLError):
            tunnel.failure = OperationError("Invalid engine dashboard configuration.", 502)
        finally:
            if tunnel.failure:
                tunnel.state, tunnel.message = "error", tunnel.failure.detail
                LOGGER.warning("Processing interface %s: %s", tunnel.service, tunnel.message)
            else:
                tunnel.state = "closed"
                if tunnel.message in ("Connecting...", "Connected"):
                    tunnel.message = "Disconnected"
            tunnel.url = tunnel.public_ca = None
            tunnel.ready.set()
