"""Read-only, identity-checked snapshots of the independent processing engine."""

import asyncio
import json
import re
import ssl
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

import httpx
from pydantic import AwareDatetime, BaseModel, Field
from straightjacket_telemetry.processes import OperationError

from .engine import Connection, Engine

NAMESPACE = "straightjacket-processing"
Count = Annotated[int, Field(strict=True, ge=0, le=9_007_199_254_740_991)]


class Pipeline(BaseModel):
    pending: Count
    errors: Count
    pending_actions: Count


class Status(BaseModel):
    control_enabled: bool = Field(strict=True)
    automatic_release: bool = Field(strict=True)
    judge: str = Field(max_length=128)
    pipeline: Pipeline


class Source(BaseModel):
    source: Literal[
        "network", "dns", "http", "packets", "activity", "runtime", "tetragon", "application"
    ]
    broker_id: str = Field(min_length=1, max_length=253)
    mode: Literal["live", "replay"]
    accepted: Count
    projected: Count
    coverage_records: Count
    latest_acceptance: AwareDatetime | None
    latest_projection: AwareDatetime | None


class Telemetry(BaseModel):
    sources: list[Source] = Field(max_length=1024)
    control_enabled: bool = Field(strict=True)


class Processing:
    def __init__(self, live: Engine) -> None:
        self.live = live

    async def engine(self, connection: Connection) -> tuple[str, str]:
        await self.live.check_identity(connection)
        config = await self.live.raw(
            connection, f"/api/v1/namespaces/{NAMESPACE}/configmaps/engine-config"
        )
        settings = json.loads(config["data"]["config.json"])
        if not isinstance(settings, dict):
            raise OperationError("Engine configuration is not an object.", 502)
        if settings.get("engine_cluster_uid") != connection.cluster_uid:
            raise OperationError(
                "Select the processing cluster, not the workload cluster. "
                "The engine configuration must match this connected cluster's UID.",
                409,
            )
        workload = settings.get("cluster_uid")
        if not isinstance(workload, str) or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,253}", workload):
            raise OperationError("Engine workload identity is missing or invalid.", 502)
        ca = await self.live.raw(connection, f"/api/v1/namespaces/{NAMESPACE}/configmaps/engine-ca")
        certificate = ca["data"]["ca.crt"]
        if not isinstance(certificate, str) or len(certificate) > 65_536:
            raise OperationError("Engine public CA exceeds the supported bound.", 502)
        return workload, certificate

    async def read(self, connection: Connection) -> dict[str, Any]:
        try:
            async with asyncio.timeout(25), connection.control:
                workload, certificate = await self.engine(connection)
                trust = ssl.create_default_context(cadata=certificate)
                base = await self.live.base(connection, "10s")
                environment = self.live.environment_for(connection.context)
                token = (
                    (
                        await self.live.processes.capture(
                            [
                                *base,
                                "-n",
                                NAMESPACE,
                                "create",
                                "token",
                                "engine-reader",
                                "--audience=straightjacket-engine",
                                "--duration=10m",
                            ],
                            env=environment,
                            timeout=10,
                            limit=16_384,
                        )
                    )
                    .decode()
                    .strip()
                )
                if not re.fullmatch(r"[a-zA-Z0-9_.-]{20,8192}", token):
                    raise OperationError("Kubernetes returned an invalid reader credential.", 502)
                async with self.live.processes.spawn(
                    [
                        *await self.live.base(connection, "0"),
                        "-n",
                        NAMESPACE,
                        "port-forward",
                        "--address",
                        "127.0.0.1",
                        "service/engine-operator",
                        ":8443",
                    ],
                    env={**environment, "KUBECTL_PORT_FORWARD_WEBSOCKETS": "false"},
                ) as running:
                    assert running.process.stdout is not None
                    port = None
                    for _ in range(8):
                        line = await running.process.stdout.readline()
                        if not line or len(line) > 4096:
                            break
                        match = re.fullmatch(
                            rb"Forwarding from 127\.0\.0\.1:(\d+) -> 8443\r?\n", line
                        )
                        if match and 1 <= int(match[1]) <= 65535:
                            port = int(match[1])
                            break
                    if port is None:
                        raise OperationError(
                            "Could not open the private operator tunnel. Check engine service "
                            "readiness and Kubernetes port-forward permission.",
                            502,
                        )
                    async with httpx.AsyncClient(
                        base_url=f"https://127.0.0.1:{port}",
                        verify=trust,
                        trust_env=False,
                        timeout=8,
                        follow_redirects=False,
                        headers={"Authorization": "Bearer " + token},
                    ) as client:
                        status = Status.model_validate(await self.fetch(client, "/v1/status"))
                        telemetry = Telemetry.model_validate(
                            await self.fetch(client, "/v1/telemetry")
                        )
                if status.control_enabled != telemetry.control_enabled:
                    raise OperationError(
                        "Engine configuration changed during the read. Refresh.", 409
                    )
                positions = {(row.source, row.broker_id, row.mode) for row in telemetry.sources}
                if len(positions) != len(telemetry.sources) or any(
                    row.projected > row.accepted or row.coverage_records > row.accepted
                    for row in telemetry.sources
                ):
                    raise OperationError("Engine returned inconsistent source counters.", 502)
                await self.live.check_identity(connection)
                self.live.get(connection.id, connection.owner)
                return {
                    "observed_at": datetime.now(UTC).isoformat(),
                    "context": connection.context,
                    "engine_cluster_uid": connection.cluster_uid,
                    "workload_cluster_uid": workload,
                    **status.model_dump(mode="json"),
                    "sources": [row.model_dump(mode="json") for row in telemetry.sources],
                }
        except TimeoutError as error:
            raise OperationError(
                "Engine overview timed out; its temporary tunnel was closed.", 504
            ) from error
        except httpx.HTTPError as error:
            raise OperationError(
                "Could not read the engine over verified HTTPS. Check service readiness, "
                "its public CA and engine-reader authorization.",
                502,
            ) from error
        except (ValueError, KeyError, TypeError, ssl.SSLError) as error:
            raise OperationError(
                "Invalid engine overview/configuration; check release compatibility.", 502
            ) from error

    @staticmethod
    async def fetch(client: httpx.AsyncClient, path: str) -> Any:
        async with client.stream("GET", path) as response:
            response.raise_for_status()
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body.extend(chunk)
                if len(body) > 1_048_576:
                    raise OperationError("Engine overview exceeds its 1 MiB response limit.", 413)
            return json.loads(body)
