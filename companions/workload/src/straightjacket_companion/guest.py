"""Thin sandbox-wide viewer for the independent shared-session SDK."""

import asyncio
import logging
from collections.abc import AsyncIterator
from typing import TYPE_CHECKING, Any

from straightjacket_telemetry.client import select_target
from straightjacket_telemetry.guest_protocol import format_syscall
from straightjacket_telemetry.session import ExecTransport, Observation, Session, exec_command
from straightjacket_telemetry.wire import MAX_RESPONSE, TelemetryError

from straightjacket_companion.processes import OperationError

if TYPE_CHECKING:
    from straightjacket_companion.live import Connection, Live, Stream, StreamInput

LOGGER = logging.getLogger(__name__)


def operation_error(error: TelemetryError) -> OperationError:
    return OperationError(
        str(error),
        409
        if error.code
        in (
            "conflict",
            "closed",
            "expired",
            "reset",
            "identity",
            "unsupported",
            "policy",
        )
        else 502,
    )


class GuestMonitor:
    def __init__(self, live: "Live") -> None:
        self.live = live

    async def prepare(self, stream: "Stream") -> None:
        stream.telemetry_session, stream.guest_control = await self.session(
            stream.connection, stream.selection
        )

    async def session(
        self, connection: "Connection", selection: "StreamInput"
    ) -> tuple[Session, dict[str, Any]]:
        if (
            self.live.system_namespaces is None
            or selection.namespace in self.live.system_namespaces
        ):
            raise OperationError("Telemetry requires a non-system workload namespace.", 409)
        pod = await self.live.raw(
            connection,
            f"/api/v1/namespaces/{selection.namespace}/pods/{selection.pod}",
        )
        daemon = await self.live.raw(
            connection,
            "/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/gvisor-installer",
        )
        installers, _ = await self.live.items(
            connection,
            "/api/v1/namespaces/straightjacket-runtime/pods",
            labelSelector="app=gvisor-installer",
            fieldSelector="spec.nodeName=" + pod["spec"]["nodeName"],
        )
        try:
            control = select_target(
                selection.namespace,
                selection.pod,
                selection.pod_uid,
                self.live.system_namespaces,
                pod,
                daemon,
                installers,
            )
        except ValueError as error:
            raise OperationError(str(error), 409) from error
        environment = self.live.environment_for(connection.context)

        async def command(value: dict[str, Any]) -> list[str]:
            return exec_command(
                await self.live.base(connection, request_timeout="0"),
                control["installer"],
                value,
            )

        async def capture(argv: list[str]) -> bytes:
            try:
                return await self.live.processes.capture(
                    argv,
                    env=environment,
                    timeout=65,
                    limit=MAX_RESPONSE,
                )
            except OperationError as error:
                raise TelemetryError(
                    "identity" if error.status in (401, 403, 409) else "transport",
                    error.detail,
                ) from error

        async def lines(argv: list[str]) -> AsyncIterator[bytes | None]:
            try:
                async for line in self.live.processes.lines(
                    argv,
                    env=environment,
                    timeout=1800,
                    record_limit=MAX_RESPONSE,
                ):
                    yield line
            except OperationError as error:
                raise TelemetryError(
                    "identity" if error.status in (401, 403, 409) else "transport",
                    error.detail,
                ) from error

        async def identity() -> None:
            try:
                await self.live.check_identity(connection)
            except OperationError as error:
                raise TelemetryError("identity", error.detail) from error

        session = Session(
            ExecTransport(command, capture, lines, identity),
            {
                key: control["options"][key]
                for key in ("namespace", "pod", "pod_uid", "container_id")
            },
            source="runtime" if selection.source == "gvisor-runtime" else "activity",
            policy_revision=selection.capture_policy_revision or None,
        )
        return session, control

    async def policy(self, connection: "Connection", selection: "StreamInput") -> dict[str, Any]:
        if selection.source != "gvisor":
            raise OperationError(
                "Capture policy inspection applies only to workload syscalls.", 422
            )
        session, _ = await self.session(connection, selection)
        try:
            return await session.policy()
        except TelemetryError as error:
            raise operation_error(error) from error
        finally:
            await session.close()

    async def run(self, stream: "Stream") -> None:
        await self.prepare(stream)
        session = stream.telemetry_session
        assert session is not None
        stream.status("starting", "Joining this Pod's node-owned sandbox telemetry session.")
        try:
            await session.open()
            async for event in session.events():
                stream.telemetry_position = {
                    "telemetry_session_id": event.session_id,
                    "agent_epoch": event.agent_epoch,
                    "collector_sequence": event.sequence,
                    "collector_received_at": event.received_at,
                }
                self.record(stream, event)
            stream.status("stopped", "Telemetry session ended.")
        except TelemetryError as error:
            raise operation_error(error) from error
        finally:
            await self.cleanup(stream)

    def record(self, stream: "Stream", event: Observation) -> None:
        value = event.message
        kind = value["kind"]
        runtime = stream.selection.source == "gvisor-runtime"
        status = stream.runtime_status if runtime else stream.guest_status
        if kind == "session":
            status.update(value.get("attachment") or {})
            status.update(value)
            if value["phase"] == "active":
                stream.status(
                    "streaming",
                    "Sandbox-wide native Sentry diagnostics."
                    if runtime
                    else "Sandbox-wide guest syscalls; numeric arguments are not decoded buffers.",
                )
            stream.changed.set()
        elif kind in ("runtime", "capture"):
            status.update(value)
            if kind == "capture":
                stream.command = self.live.recipe(stream.connection, stream.selection)
                stream.emit(
                    "capture-policy",
                    "Installed capture profile active: " + value["profile"],
                    value,
                )
        elif kind == "health":
            status.update(value)
            stream.changed.set()
        elif kind in (
            "gap",
            "upstream-loss",
            "collector-loss",
            "replay-loss",
            "control-error",
            "reconnect",
        ):
            if kind == "upstream-loss":
                status["upstream_dropped"] = status.get("upstream_dropped", 0) + value["count"]
            stream.emit(kind, value["message"], value)
        elif kind == "guest-syscall":
            if "unsupported_type" in value:
                stream.history.invalid += 1
                stream.changed.set()
                return
            context = value.get("context_data", {})
            stream.emit(
                kind,
                f"{format_syscall(value)} · "
                f"{context.get('process_name', 'guest')} "
                f"pid={context.get('thread_group_id', '?')}",
                value,
                namespace=stream.selection.namespace,
                pod=stream.selection.pod,
                pod_uid=stream.selection.pod_uid,
            )
        elif kind == "runtime-log":
            stream.emit(
                kind,
                value["msg"],
                value,
                namespace=stream.selection.namespace,
                pod=stream.selection.pod,
                pod_uid=stream.selection.pod_uid,
            )

    async def cleanup(self, stream: "Stream") -> None:
        async def release() -> None:
            session = stream.telemetry_session
            if session is None:
                return
            try:
                result = await session.close()
                if result.get("cleanup") == "shared-capture-retained":
                    stream.status(
                        "stopped",
                        "This viewer stopped. Other consumers still use the shared capture.",
                    )
            except TelemetryError as error:
                stream.cleanup_error = (
                    "Telemetry release/cleanup could not be confirmed. "
                    "Do not assume collection stopped. " + str(error)
                )
                LOGGER.error("%s", stream.cleanup_error)
                stream.status("error", stream.cleanup_error)
            stream.guest_control = None

        task = asyncio.create_task(release())
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                continue
        task.result()
