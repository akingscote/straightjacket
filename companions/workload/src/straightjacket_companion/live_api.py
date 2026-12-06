"""Trusted-localhost cluster routes, without a generic command runner."""

import asyncio
import fcntl
import json
import logging
import re
import secrets
import time
from collections.abc import AsyncGenerator, Callable
from typing import Annotated, Any, Literal

import yaml
from fastapi import APIRouter, Depends, Header, Query, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.types import Message, Receive, Scope, Send

from straightjacket_companion.certificates import Certificates
from straightjacket_companion.credential_gateway import CredentialGateway, CredentialRoute
from straightjacket_companion.guest import GuestMonitor
from straightjacket_companion.library import PodLibrary
from straightjacket_companion.live import SOURCE_NAMES, Connection, Live, StreamInput
from straightjacket_companion.monitoring import Monitoring
from straightjacket_companion.operations import Operations
from straightjacket_companion.policy_workbench import NetworkBundle, PolicyWorkbench
from straightjacket_companion.processes import OperationError
from straightjacket_companion.profile_loader import ProfileLoader
from straightjacket_companion.profiles import PolicyProfiles
from straightjacket_companion.redaction import Redaction
from straightjacket_companion.sandbox_controller import (
    SandboxController,
    SandboxOperationApplyInput,
    SandboxOperationInput,
    SnapshotDownloadInput,
)
from straightjacket_companion.store import Store
from straightjacket_companion.workloads import ToolboxInput, Workloads

LOGGER = logging.getLogger(__name__)


class ProfileInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: str = Field(min_length=1, max_length=100)


class ConnectInput(ProfileInput):
    context: str = Field(min_length=1, max_length=512)
    server: str = Field(min_length=1, max_length=2048)
    attempt: str = Field(
        default_factory=lambda: secrets.token_urlsafe(24), min_length=1, max_length=100
    )


class InstallInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tools: list[str] = Field(min_length=1, max_length=9)
    confirmed: bool = Field(strict=True)


class ImportInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cluster: str = Field(pattern=r"^[a-f0-9]{24}$")
    confirmed: bool = Field(strict=True)


class RedactionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = Field(strict=True)


class ApplyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan: str = Field(min_length=1, max_length=100)
    acknowledge_rollout: bool = Field(strict=True)


class NetworkApplyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan: str = Field(min_length=1, max_length=100)
    acknowledge_network_change: bool = Field(strict=True)


class CredentialApplyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan: str = Field(min_length=1, max_length=100)
    acknowledge_credential_route: bool = Field(strict=True)


class GuestCaptureInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: Literal["detailed", "summary", "filesystem", "network", "process"]


class RuntimeLevelInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    level: Literal["warning", "info", "debug"]


class ToolboxApplyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan: str = Field(min_length=1, max_length=100)
    confirmed: bool = Field(strict=True)


class ProfilePlanInput(ProfileInput):
    revision: int = Field(ge=1, strict=True)


class ProfileApplyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan: str = Field(min_length=1, max_length=100)
    confirmed: bool = Field(strict=True)


def same_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    expected = f"{request.url.scheme}://{request.url.netloc}"
    if origin and origin != expected:
        raise OperationError("Cross-origin live access is not allowed.", 403)
    if request.headers.get("sec-fetch-site") not in (None, "same-origin", "none"):
        raise OperationError("Cross-site live access is not allowed.", 403)
    if request.method not in ("GET", "HEAD") and origin != expected:
        raise OperationError("Live actions require the companion's explicit Origin header.", 403)


class EventResponse(StreamingResponse):
    on_close: Callable[[], None] | None = None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            if self.on_close:
                self.on_close()

    async def stream_response(self, send: Send) -> None:
        async def bounded(message: Message) -> None:
            await asyncio.wait_for(send(message), 5)

        try:
            await super().stream_response(bounded)
        except TimeoutError:
            LOGGER.warning("Disconnected a live viewer after a five-second send timeout")
        finally:
            if isinstance(self.body_iterator, AsyncGenerator):
                await self.body_iterator.aclose()


def routes(
    live: Live, operations: Operations, store: Store, profiles: PolicyProfiles, library: PodLibrary
) -> APIRouter:
    router = APIRouter(prefix="/api/live", dependencies=[Depends(same_origin)])
    redaction = Redaction(live)
    monitoring = Monitoring(operations)
    certificates = Certificates(operations)
    system_namespaces = next(
        item["configuration"]["system_namespaces"]
        for item in store.technologies()
        if item["id"] == "gvisor"
    )
    workbench = PolicyWorkbench(live, system_namespaces)
    credential_gateway = CredentialGateway(live, system_namespaces, store.repository)
    sandbox_controller = SandboxController(live, system_namespaces)
    workloads = Workloads(live, store.repository, system_namespaces, library)
    profile_loader = ProfileLoader(live, profiles, system_namespaces)
    live.system_namespaces = frozenset(system_namespaces)

    async def tab(
        x_companion_tab: Annotated[str, Header(max_length=100)] = "local",
    ) -> str:
        # Correlates cleanup between tabs; it is not an authentication credential.
        return x_companion_tab

    Owner = Annotated[str, Depends(tab)]

    def context_for(profile_id: str) -> str:
        profile = store.cluster(profile_id)
        return profile["context"] or profile["name"]

    async def connection_for(identifier: str, owner: str) -> Connection:
        connection = live.get(identifier, owner)
        if context_for(connection.profile) != connection.context:
            await live.disconnect(connection)
            raise OperationError(
                "The workspace was remapped. Its old live connection was closed; inspect again.",
                409,
            )
        return connection

    def snapshot(connection: Connection) -> dict[str, Any]:
        return {
            "id": connection.id,
            "profile": connection.profile,
            "context": connection.context,
            "server": connection.server,
            "cluster_uid": connection.cluster_uid,
            "nodes": connection.nodes,
            "system_namespaces": system_namespaces,
            "stream": connection.stream.snapshot() if connection.stream else None,
        }

    @router.get("/status")
    async def status() -> dict[str, Any]:
        return {
            "access": "trusted-localhost",
            "sources": SOURCE_NAMES,
            "limits": {
                "connections": 4,
                "processes": live.processes.limit,
                "events": 2000,
                "bytes_per_stream": 8 * 1024 * 1024,
                "minutes": 30,
            },
        }

    @router.post("/release", status_code=204)
    async def release_tab(owner: Owner) -> None:
        for pending_owner, attempt in tuple(live.pending_connections):
            if pending_owner == owner:
                await live.cancel_connection(owner, attempt)
        for connection in tuple(live.connections.values()):
            if connection.owner == owner:
                await live.disconnect(connection)
        for job in tuple(operations.jobs.values()):
            if job.owner == owner:
                await operations.cancel(job)

    @router.get("/tools")
    async def tools(owner: Owner) -> list[dict[str, Any]]:
        return await live.tools.inventory()

    @router.post("/tools/install", status_code=202)
    async def install(value: InstallInput, owner: Owner) -> dict[str, Any]:
        if not value.confirmed:
            raise OperationError("Confirm the local tool installation first.", 422)
        live.tools.install_command(value.tools)
        return operations.start(
            owner, "install", lambda job: operations.install(job, value.tools)
        ).snapshot()

    @router.get("/jobs/{identifier}")
    async def job(identifier: str, owner: Owner) -> dict[str, Any]:
        return operations.get(identifier, owner).snapshot()

    @router.delete("/jobs/{identifier}", status_code=204)
    async def cancel_job(identifier: str, owner: Owner) -> None:
        await operations.cancel(operations.get(identifier, owner))

    @router.post("/azure/discover", status_code=202)
    async def discover(owner: Owner) -> dict[str, Any]:
        return operations.start(owner, "discovery", operations.discover).snapshot()

    @router.get("/azure/discovered")
    def discovered_clusters() -> dict[str, Any]:
        return operations.discovered()

    @router.post("/azure/import", status_code=202)
    async def import_cluster(value: ImportInput, owner: Owner) -> dict[str, Any]:
        if not value.confirmed:
            raise OperationError("Confirm the companion-only credential write first.", 422)
        await operations.connectable_cluster(value.cluster)
        return operations.start(
            owner, "credentials", lambda job: operations.import_cluster(job, value.cluster)
        ).snapshot()

    @router.post("/inspect")
    async def inspect(value: ProfileInput, owner: Owner) -> dict[str, str]:
        return await operations.inspect_context(context_for(value.profile))

    @router.post("/connections", status_code=201)
    async def connect(value: ConnectInput, owner: Owner) -> dict[str, Any]:
        if context_for(value.profile) != value.context:
            raise OperationError("The workspace context mapping changed. Inspect it again.", 409)
        if value.context.startswith("sj-aks-"):
            await operations.inspect_context(value.context)
        key = (owner, value.attempt)
        if key in live.pending_connections or (
            key in live.cancelled_connections
            and time.monotonic() - live.cancelled_connections[key] < 120
        ):
            raise OperationError(
                "This connection attempt was cancelled or is already running.", 409
            )
        task = asyncio.create_task(live.connect(owner, value.profile, value.context, value.server))
        live.pending_connections[key] = task
        try:
            connection = await task
            if (
                key in live.cancelled_connections
                and time.monotonic() - live.cancelled_connections[key] < 120
            ):
                await live.disconnect(connection)
                raise OperationError("Connection cancelled by the browser.", 499)
            return snapshot(connection)
        except asyncio.CancelledError as error:
            raise OperationError("Connection cancelled by the browser.", 499) from error
        finally:
            live.pending_connections.pop(key, None)
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    @router.delete("/connections/pending/{attempt}", status_code=204)
    async def cancel_connection(attempt: str, owner: Owner) -> None:
        if not 1 <= len(attempt) <= 100:
            raise OperationError("Invalid connection attempt.", 422)
        await live.cancel_connection(owner, attempt)

    @router.get("/connections/{identifier}")
    async def connection(identifier: str, owner: Owner) -> dict[str, Any]:
        value = await connection_for(identifier, owner)
        try:
            await live.check_identity(value)
        except OperationError as error:
            if error.status == 409:
                await live.disconnect(value)
            raise
        value.nodes = await live.nodes(value)
        return snapshot(value)

    @router.delete("/connections/{identifier}", status_code=204)
    async def disconnect(identifier: str, owner: Owner) -> None:
        value = live.connections.get(identifier)
        if value is not None and value.owner == owner:
            await live.disconnect(value)

    @router.get("/connections/{identifier}/namespaces")
    async def namespaces(identifier: str, owner: Owner) -> list[str]:
        value = await connection_for(identifier, owner)
        items, _ = await live.items(value, "/api/v1/namespaces")
        return sorted(item["metadata"]["name"] for item in items)

    @router.get("/connections/{identifier}/profiles/{profile}/status")
    async def profile_status(identifier: str, profile: str, owner: Owner) -> dict[str, Any]:
        return await profile_loader.observe(await connection_for(identifier, owner), profile)

    @router.get("/connections/{identifier}/profiles/active")
    async def active_profile(identifier: str, owner: Owner) -> dict[str, Any]:
        return await profile_loader.active(await connection_for(identifier, owner))

    @router.post("/connections/{identifier}/profiles/plan")
    async def profile_plan(
        identifier: str, value: ProfilePlanInput, owner: Owner
    ) -> dict[str, Any]:
        try:
            async with asyncio.timeout(120):
                return await profile_loader.plan(
                    await connection_for(identifier, owner), value.profile, value.revision
                )
        except TimeoutError as error:
            raise OperationError("Profile review timed out after two minutes.", 504) from error

    @router.post("/connections/{identifier}/profiles/apply", status_code=202)
    async def profile_apply(
        identifier: str, value: ProfileApplyInput, owner: Owner
    ) -> dict[str, Any]:
        if not value.confirmed:
            raise OperationError("Confirm the reviewed profile reconciliation first.", 422)
        connection = await connection_for(identifier, owner)

        async def apply(job: Any) -> dict[str, Any]:
            async with connection.control:
                return await profile_loader.apply(job, connection, value.plan)

        return operations.start(owner, "profile-load", apply).snapshot()

    @router.get("/connections/{identifier}/pods")
    async def pods(
        identifier: str,
        owner: Owner,
        namespace: str = "",
        workload_only: bool = False,
        guest_only: bool = False,
    ) -> list[dict[str, Any]]:
        connection = await connection_for(identifier, owner)
        result = await live.pods(connection, namespace)
        if guest_only:
            result = [pod for pod in result if pod["guest_eligible"]]
        if workload_only or guest_only:
            await live.check_identity(connection)
            nodes = {
                node["name"] for node in await live.nodes(connection) if node["pool"] == "workloads"
            }
            result = [
                pod
                for pod in result
                if pod["namespace"] not in system_namespaces
                and pod["node"] in nodes
                and pod["phase"] == "Running"
                and not pod["deleting"]
            ]
        if workload_only:
            for pod in result:
                pod["containers"] = [
                    container["name"]
                    for container in pod["container_details"]
                    if "running" in container["state"]
                ]
            result = [pod for pod in result if pod["containers"]]
        return result

    @router.get("/connections/{identifier}/pods/{namespace}/{name}")
    async def pod(
        identifier: str,
        namespace: str,
        name: str,
        owner: Owner,
        uid: str = Query(min_length=1, max_length=100),
    ) -> dict[str, Any]:
        return await live.pod(await connection_for(identifier, owner), namespace, name, uid)

    @router.get("/connections/{identifier}/pods/{namespace}/{name}/logs")
    async def pod_logs(
        identifier: str,
        namespace: str,
        name: str,
        owner: Owner,
        uid: str = Query(min_length=1, max_length=100),
        container: str = Query(min_length=1, max_length=63),
        previous: bool = False,
    ) -> dict[str, Any]:
        return await live.pod_logs(
            await connection_for(identifier, owner), namespace, name, uid, container, previous
        )

    @router.get("/connections/{identifier}/pods/{namespace}/{name}/shell")
    async def pod_shell(
        identifier: str,
        namespace: str,
        name: str,
        owner: Owner,
        uid: str = Query(min_length=1, max_length=100),
        container: str = Query(min_length=1, max_length=63),
    ) -> dict[str, str]:
        connection = await connection_for(identifier, owner)
        pod = await live.pod(connection, namespace, name, uid)
        if not any(
            item["name"] == container and "running" in item["state"]
            for item in pod["container_details"]
        ):
            raise OperationError("Select a running container before copying a shell command.", 409)
        return {
            "command": live.kubectl_recipe(
                connection,
                ["-n", namespace, "exec", "-it", name, "-c", container, "--", "/bin/bash"],
            )
        }

    @router.post("/connections/{identifier}/toolbox/template")
    async def toolbox_template(
        identifier: str, value: ToolboxInput, owner: Owner
    ) -> dict[str, Any]:
        connection = await connection_for(identifier, owner)
        return {
            "yaml": yaml.safe_dump(workloads.document(value), sort_keys=False),
            "command": workloads.command(connection, value),
        }

    @router.get("/connections/{identifier}/library/{entry_id}/command")
    async def library_command_template(
        identifier: str, entry_id: str, owner: Owner, revision: int = Query(ge=1)
    ) -> dict[str, str]:
        connection = await connection_for(identifier, owner)
        entry = library.get(entry_id, revision)
        if entry["is_bundle"]:
            return {"command": ""}
        return {
            "command": live.kubectl_recipe(
                connection,
                [
                    "--namespace",
                    "<NAMESPACE>",
                    "create",
                    "-f",
                    str(library.deployment_manifest(entry)),
                ],
            )
        }

    @router.post("/connections/{identifier}/toolbox/plan", status_code=202)
    async def toolbox_plan(identifier: str, value: ToolboxInput, owner: Owner) -> dict[str, Any]:
        connection = await connection_for(identifier, owner)
        workloads.document(value)
        return operations.start(
            owner, "toolbox-review", lambda job: workloads.plan(job, connection, value)
        ).snapshot()

    @router.post("/connections/{identifier}/toolbox/apply", status_code=202)
    async def toolbox_apply(
        identifier: str, value: ToolboxApplyInput, owner: Owner
    ) -> dict[str, Any]:
        if not value.confirmed:
            raise OperationError("Review and confirm Pod creation first.", 422)
        connection = await connection_for(identifier, owner)
        return operations.start(
            owner, "toolbox-create", lambda job: workloads.apply(job, connection, value.plan)
        ).snapshot()

    @router.get("/connections/{identifier}/sandbox/availability")
    async def sandbox_availability(identifier: str, owner: Owner) -> dict[str, Any]:
        return await sandbox_controller.availability(await connection_for(identifier, owner))

    @router.post("/connections/{identifier}/sandbox/plan")
    async def sandbox_plan(
        identifier: str, value: SandboxOperationInput, owner: Owner
    ) -> dict[str, Any]:
        return await sandbox_controller.plan(await connection_for(identifier, owner), value)

    @router.get("/connections/{identifier}/sandbox/states")
    async def sandbox_states(
        identifier: str,
        owner: Owner,
        response: Response,
        namespace: str = Query(default="", max_length=63),
    ) -> list[dict[str, Any]]:
        response.headers["Cache-Control"] = "no-store"
        return await sandbox_controller.states(await connection_for(identifier, owner), namespace)

    @router.post("/connections/{identifier}/sandbox/apply", status_code=201)
    async def sandbox_apply(
        identifier: str, value: SandboxOperationApplyInput, owner: Owner
    ) -> dict[str, Any]:
        if not value.confirmed:
            raise OperationError("Confirm the reviewed sandbox operation first.", 422)
        connection = await connection_for(identifier, owner)
        return await sandbox_controller.apply(
            connection, sandbox_controller.take(connection, value.plan)
        )

    @router.get("/connections/{identifier}/sandbox/operations")
    async def sandbox_operations(
        identifier: str,
        owner: Owner,
        namespace: str = Query(min_length=1, max_length=63),
        pod_uid: str = Query(default="", max_length=100),
    ) -> list[dict[str, Any]]:
        return await sandbox_controller.operations(
            await connection_for(identifier, owner), namespace, pod_uid or None
        )

    @router.get("/connections/{identifier}/sandbox/operations/{namespace}/{name}")
    async def sandbox_operation(
        identifier: str, namespace: str, name: str, owner: Owner
    ) -> dict[str, Any]:
        return await sandbox_controller.operation(
            await connection_for(identifier, owner), namespace, name
        )

    @router.post("/connections/{identifier}/sandbox/operations/{namespace}/{name}/download")
    async def sandbox_download(
        identifier: str, namespace: str, name: str, owner: Owner, response: Response
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        return await sandbox_controller.download(
            await connection_for(identifier, owner), namespace, name
        )

    @router.get("/connections/{identifier}/sandbox/snapshots")
    async def saved_snapshots(
        identifier: str,
        owner: Owner,
        response: Response,
        marker: str = Query(default="", max_length=8192),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        return await sandbox_controller.snapshots(await connection_for(identifier, owner), marker)

    @router.post("/connections/{identifier}/sandbox/snapshots/download")
    async def saved_snapshot_download(
        identifier: str, value: SnapshotDownloadInput, owner: Owner, response: Response
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        return await sandbox_controller.snapshot_download(
            await connection_for(identifier, owner), value.prefix
        )

    @router.get("/connections/{identifier}/azure")
    async def azure_status(identifier: str, owner: Owner) -> dict[str, Any]:
        connection = await connection_for(identifier, owner)
        if not connection.context.startswith("sj-aks-"):
            raise OperationError(
                "Azure sizing is available for Azure-discovered workspaces only.", 409
            )
        return await operations.azure_status(connection.context[7:])

    @router.get("/connections/{identifier}/redaction")
    async def redaction_status(identifier: str, owner: Owner) -> dict[str, Any]:
        return await redaction.status(await connection_for(identifier, owner))

    @router.get("/connections/{identifier}/certificates")
    async def certificate_resources(identifier: str, owner: Owner) -> dict[str, Any]:
        return await certificates.inspect(await connection_for(identifier, owner))

    @router.post("/connections/{identifier}/monitoring", status_code=202)
    async def cloud_monitoring(identifier: str, owner: Owner) -> dict[str, Any]:
        connection = await connection_for(identifier, owner)
        return operations.start(
            owner, "monitoring", lambda job: monitoring.inspect(job, connection)
        ).snapshot()

    @router.post("/connections/{identifier}/network/plan")
    async def network_plan(identifier: str, value: NetworkBundle, owner: Owner) -> dict[str, Any]:
        return await workbench.plan(await connection_for(identifier, owner), value)

    @router.post("/connections/{identifier}/network/apply", status_code=202)
    async def network_apply(
        identifier: str, value: NetworkApplyInput, owner: Owner
    ) -> dict[str, Any]:
        if not value.acknowledge_network_change:
            raise OperationError("Review and confirm the network-policy change first.", 422)
        connection = await connection_for(identifier, owner)
        return operations.start(
            owner, "network-policy", lambda job: workbench.apply(job, connection, value.plan)
        ).snapshot()

    @router.post("/connections/{identifier}/redaction/plan")
    async def redaction_plan(
        identifier: str, value: RedactionInput, owner: Owner
    ) -> dict[str, Any]:
        return await redaction.plan(await connection_for(identifier, owner), value.enabled)

    @router.post("/connections/{identifier}/redaction/apply", status_code=202)
    async def redaction_apply(identifier: str, value: ApplyInput, owner: Owner) -> dict[str, Any]:
        if not value.acknowledge_rollout:
            raise OperationError("Acknowledge the Cilium rollout before applying this change.", 422)
        connection = await connection_for(identifier, owner)
        if any(
            job.kind == "redaction" and job.state == "running" for job in operations.jobs.values()
        ):
            raise OperationError("A redaction change is already running.", 429)
        plan = redaction.take(connection, value.plan)
        return operations.start(
            owner, "redaction", lambda job: redaction.apply(job, connection, plan)
        ).snapshot()

    @router.post("/connections/{identifier}/streams", status_code=201)
    async def start(identifier: str, value: StreamInput, owner: Owner) -> dict[str, Any]:
        return (await live.start(await connection_for(identifier, owner), value)).snapshot()

    @router.get("/connections/{identifier}/network/packets.pcap")
    async def packet_export(identifier: str, owner: Owner) -> Response:
        from straightjacket_companion.network_streams import export_packets

        connection = await connection_for(identifier, owner)
        await live.check_identity(connection)
        data, headers = await export_packets(connection)
        return Response(data, media_type="application/vnd.tcpdump.pcap", headers=headers)

    @router.post("/connections/{identifier}/capture/plan", status_code=202)
    async def capture_plan(identifier: str, value: StreamInput, owner: Owner) -> dict[str, Any]:
        if value.source != "capture":
            raise OperationError("Choose the full HTTP capture source.", 422)
        connection = await connection_for(identifier, owner)
        return operations.start(
            owner, "full-capture-review", lambda job: live.http_capture.plan(job, connection, value)
        ).snapshot()

    @router.get("/captures/{capture_id}/file")
    async def capture_file(capture_id: str, owner: Owner) -> FileResponse:
        if not re.fullmatch(r"[a-f0-9]{32}", capture_id):
            raise OperationError("Invalid capture identifier.", 422)
        directory = live.directory.parent / "captures"
        path, manifest = directory / (capture_id + ".jsonl"), directory / (capture_id + ".json")
        if directory.is_symlink() or path.is_symlink() or manifest.is_symlink():
            raise OperationError("Capture paths must not be symbolic links.", 409)
        if not path.is_file() or not manifest.is_file():
            raise OperationError("Capture file not found.", 404)
        info = json.loads(manifest.read_text())
        with path.open("rb") as handle:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise OperationError(
                    "Stop recording before downloading a stable capture file.", 409
                ) from error
        return FileResponse(
            path,
            media_type="application/x-ndjson",
            filename="http-capture-" + capture_id + ".jsonl",
            headers={
                "Cache-Control": "no-store",
                "X-Capture-State": "interrupted" if info["state"] == "recording" else info["state"],
            },
        )

    @router.get("/connections/{identifier}/credential-gateway")
    async def credential_gateway_status(
        identifier: str, owner: Owner, transparent: bool = False
    ) -> dict[str, Any]:
        connection = await connection_for(identifier, owner)
        return await credential_gateway.status(connection, transparent=transparent)

    @router.post("/connections/{identifier}/credential-gateway/plan", status_code=202)
    async def credential_gateway_plan(
        identifier: str, value: CredentialRoute, owner: Owner
    ) -> dict[str, Any]:
        connection = await connection_for(identifier, owner)
        return operations.start(
            owner,
            "credential-route-review",
            lambda _job: credential_gateway.plan(connection, value),
        ).snapshot()

    @router.post("/connections/{identifier}/credential-gateway/apply", status_code=202)
    async def credential_gateway_apply(
        identifier: str, value: CredentialApplyInput, owner: Owner
    ) -> dict[str, Any]:
        if not value.acknowledge_credential_route:
            raise OperationError(
                "Acknowledge the credential route and partial-write risk first.", 422
            )
        connection = await connection_for(identifier, owner)
        return operations.start(
            owner,
            "credential-route-apply",
            lambda job: credential_gateway.apply(job, connection, value.plan),
        ).snapshot()

    @router.post("/connections/{identifier}/recipe")
    async def recipe(identifier: str, value: StreamInput, owner: Owner) -> dict[str, str]:
        return {"command": live.recipe(await connection_for(identifier, owner), value)}

    @router.delete("/connections/{identifier}/streams", status_code=204)
    async def stop(identifier: str, owner: Owner) -> None:
        value = live.connections.get(identifier)
        if value is not None and value.owner == owner:
            await live.stop_stream(value)

    @router.delete("/connections/{identifier}/streams/{stream_id}", status_code=204)
    async def stop_selected(identifier: str, stream_id: str, owner: Owner) -> None:
        connection = live.connections.get(identifier)
        if connection is None or connection.owner != owner:
            return
        async with connection.control:
            if connection.stream is not None and connection.stream.id == stream_id:
                await live._stop_stream(connection)
                if connection.stream.cleanup_error:
                    raise OperationError(connection.stream.cleanup_error)

    @router.put("/connections/{identifier}/streams/{stream_id}/capture")
    async def guest_capture(
        identifier: str, stream_id: str, value: GuestCaptureInput, owner: Owner
    ) -> dict[str, Any]:
        await connection_for(identifier, owner)
        raise OperationError("Capture is controlled by the installed policy, not this viewer.", 409)

    @router.post("/connections/{identifier}/telemetry/policy")
    async def capture_policy(identifier: str, value: StreamInput, owner: Owner) -> dict[str, Any]:
        return await GuestMonitor(live).policy(await connection_for(identifier, owner), value)

    @router.put("/connections/{identifier}/streams/{stream_id}/runtime-level")
    async def runtime_level(
        identifier: str, stream_id: str, value: RuntimeLevelInput, owner: Owner
    ) -> dict[str, Any]:
        from straightjacket_companion.runtime_logs import RuntimeMonitor

        connection = await connection_for(identifier, owner)
        async with connection.control:
            if connection.stream is None or connection.stream.id != stream_id:
                raise OperationError("This runtime stream is no longer active.", 409)
            return await RuntimeMonitor(live).set_level(connection.stream, value.level)

    @router.get("/connections/{identifier}/streams/{stream_id}")
    async def events(
        identifier: str, stream_id: str, owner: Owner, after: int = 0
    ) -> EventResponse:
        connection = await connection_for(identifier, owner)
        stream = connection.stream
        if stream is None or stream.id != stream_id:
            raise OperationError(
                "That stream was replaced or stopped. Start the selected source again.", 404
            )
        if after < 0 or after > stream.history.sequence:
            raise OperationError("Invalid replay cursor.", 422)
        release = live.claim_reader(stream)
        response = EventResponse(
            live.events(stream, after, release),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )
        response.on_close = release
        return response

    return router
