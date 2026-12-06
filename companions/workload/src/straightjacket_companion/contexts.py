"""Read kubeconfig context names only; never contact clusters or expose credentials."""

from typing import Literal, TypedDict

from straightjacket_companion.processes import OperationError, Processes
from straightjacket_companion.tools import Tools


class ContextDiscovery(TypedDict):
    status: Literal["available", "partial", "unavailable"]
    contexts: list[str]
    error: str | None


async def discover_contexts(
    tools: Tools, processes: Processes, environment: dict[str, str]
) -> ContextDiscovery:
    try:
        kubectl = await tools.resolve("kubectl")
        output = await processes.capture(
            [kubectl, "config", "get-contexts", "-o", "name"],
            env=environment,
            timeout=5,
            limit=131_072,
        )
    except OperationError as error:
        return {"status": "unavailable", "contexts": [], "error": error.detail}
    return {
        "status": "available",
        "contexts": list(dict.fromkeys(name for name in output.decode().splitlines() if name)),
        "error": None,
    }


def resolve_context(profile: dict, discovery: ContextDiscovery) -> str | None:
    explicit = profile.get("context", "")
    candidate = explicit or profile["name"]
    return candidate if candidate in discovery["contexts"] else None
