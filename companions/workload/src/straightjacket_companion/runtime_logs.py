"""Native verbosity controls on the shared, companion-independent capture."""

from typing import TYPE_CHECKING, Any

from straightjacket_telemetry.wire import TelemetryError

from straightjacket_companion.guest import GuestMonitor, operation_error
from straightjacket_companion.processes import OperationError

if TYPE_CHECKING:
    from straightjacket_companion.live import Stream


class RuntimeMonitor(GuestMonitor):
    async def set_level(self, stream: "Stream", level: str) -> dict[str, Any]:
        if stream.state != "streaming" or stream.selection.source != "gvisor-runtime":
            raise OperationError(
                "Start a runtime diagnostic stream before changing verbosity.",
                409,
            )
        session = stream.telemetry_session
        if session is None:
            raise OperationError("Runtime telemetry is not attached.", 409)
        try:
            result = await session.control("level", level)
        except TelemetryError as error:
            raise operation_error(error) from error
        stream.runtime_status.update(result)
        value = {
            "requested_level": result["last_requested_level"],
            "status": "applied",
            "revision": result["revision"],
            "restart_required": False,
        }
        stream.emit("runtime-level", "Native runtime verbosity set to " + level, value)
        return value
