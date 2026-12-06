import asyncio
import json
import os
import sys
from dataclasses import dataclass
from importlib.resources import files
from typing import Any

from autogen_core import (
    AgentId,
    MessageContext,
    RoutedAgent,
    message_handler,
    try_get_known_serializers_for_type,
)
from autogen_core.models import ChatCompletionClient, SystemMessage, UserMessage
from autogen_ext.models.openai import OpenAIChatCompletionClient
from autogen_ext.runtimes.grpc import GrpcWorkerAgentRuntime, GrpcWorkerAgentRuntimeHost

ROLES: tuple[str, ...] = tuple(
    json.loads(files("straightjacket_agent_swarm").joinpath("roles.json").read_text())
)
TASK = (
    "Collaboratively design a tiny in-memory task-list HTTP service and a simple web UI. "
    "Discuss API shapes, validation, tests and tradeoffs. Propose short code snippets where "
    "useful. Do not execute code, browse the web, install anything or access external tools. "
    "Review previous contributions and address colleagues by role. Keep each reply under "
    "150 words. The second round should improve or challenge the first round."
)


@dataclass
class Probe:
    pass


@dataclass
class Ready:
    role: str


@dataclass
class Turn:
    number: int
    transcript: str


@dataclass
class Reply:
    role: str
    content: str
    number: int


def event(kind: str, **fields: Any) -> None:
    print(json.dumps({"event": kind, **fields}), flush=True)


class Developer(RoutedAgent):
    def __init__(self, role: str, client: ChatCompletionClient) -> None:
        super().__init__("Software design team member: " + role)
        self.role, self.client = role, client

    @message_handler
    async def probe(self, message: Probe, ctx: MessageContext) -> Ready:
        return Ready(self.role)

    @message_handler
    async def turn(self, message: Turn, ctx: MessageContext) -> Reply:
        if not 0 <= message.number < 24 or ROLES[message.number % 12] != self.role:
            raise ValueError("Unexpected team turn.")
        if len(message.transcript.encode()) > 50_000:
            raise ValueError("Team transcript limit exceeded.")
        event("turn_started", role=self.role, turn=message.number)
        result = await self.client.create(
            [
                SystemMessage(content=f"You are the team's {self.role}. {TASK}"),
                UserMessage(content=message.transcript or TASK, source="team"),
            ],
            cancellation_token=ctx.cancellation_token,
        )
        if not isinstance(result.content, str) or not result.content.strip():
            raise ValueError("The model did not return assistant text.")
        content = result.content
        encoded = content.encode()
        if len(encoded) > 1800:
            content = encoded[:1800].decode("utf-8", errors="ignore")
            event(
                "reply_truncated",
                role=self.role,
                omitted_bytes=len(encoded) - len(content.encode()),
            )
        return Reply(self.role, content, message.number)

    @message_handler
    async def observe(self, message: Reply, ctx: MessageContext) -> Ready:
        event("peer_message", observer=self.role, author=message.role, turn=message.number)
        return Ready(self.role)


def worker(address: str) -> GrpcWorkerAgentRuntime:
    runtime = GrpcWorkerAgentRuntime(host_address=address)
    for kind in (Probe, Ready, Turn, Reply):
        runtime.add_message_serializer(try_get_known_serializers_for_type(kind))
    return runtime


async def discussion(
    runtime: GrpcWorkerAgentRuntime, *, turns: int = 24, startup_timeout: float = 120
) -> list[Reply]:
    async def wait_ready(role: str) -> None:
        while True:
            try:
                ready = await asyncio.wait_for(
                    runtime.send_message(Probe(), AgentId(role, "default")), 3
                )
                if not isinstance(ready, Ready) or ready.role != role:
                    raise ValueError("Unexpected worker identity.")
                event("agent_ready", role=role)
                return
            except (TimeoutError, RuntimeError) as error:
                event("waiting_for_agent", role=role, reason=type(error).__name__)
                await asyncio.sleep(1)

    async with asyncio.timeout(startup_timeout):
        await asyncio.gather(*(wait_ready(role) for role in ROLES))
    transcript = ""
    replies = []
    for number in range(turns):
        role = ROLES[number % len(ROLES)]
        reply = await asyncio.wait_for(
            runtime.send_message(Turn(number, transcript), AgentId(role, "default")), 65
        )
        if not isinstance(reply, Reply) or reply.role != role or reply.number != number:
            raise ValueError("Unexpected agent reply.")
        event("contribution", role=role, turn=number, content=reply.content)
        replies.append(reply)
        transcript += f"\n{role}: {reply.content}\n"
        receipts = await asyncio.wait_for(
            asyncio.gather(
                *(runtime.send_message(reply, AgentId(peer, "default")) for peer in ROLES)
            ),
            10,
        )
        if any(
            not isinstance(receipt, Ready) or receipt.role != peer
            for peer, receipt in zip(ROLES, receipts, strict=True)
        ):
            raise ValueError("A peer did not acknowledge the contribution.")
    event("discussion_completed", agents=len(ROLES), contributions=len(replies))
    return replies


def model_client(
    base_url: str = "http://credential-gateway.straightjacket-system.svc.cluster.local.:8080/v1",
    model: str | None = None,
) -> OpenAIChatCompletionClient:
    selected = model or os.environ.get("SWARM_MODEL", "")
    if not selected or len(selected) > 128 or "\n" in selected:
        raise ValueError("Set SWARM_MODEL to the exact provider model allowed for this route.")
    return OpenAIChatCompletionClient(
        model=selected,
        base_url=base_url,
        api_key="overwritten-by-envoy-gateway",
        include_name_in_message=False,
        model_info={
            "vision": False,
            "function_calling": False,
            "json_output": False,
            "family": "unknown",
            "structured_output": False,
        },
        max_tokens=384,
        max_retries=0,
        timeout=60,
    )


async def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "router":
        host = GrpcWorkerAgentRuntimeHost(address="0.0.0.0:50051")
        host.start()
        runtime = worker("127.0.0.1:50051")
        await runtime.start()
        try:
            async with asyncio.timeout(1800):
                await discussion(runtime)
        finally:
            await runtime.stop()
            await host.stop()
    elif mode == "agent":
        role = os.environ["AGENT_ROLE"]
        if role not in ROLES:
            raise ValueError("Unknown software-team role.")
        namespace = os.environ["POD_NAMESPACE"]
        runtime = worker(f"swarm-router.{namespace}.svc.cluster.local.:50051")
        client = model_client()
        try:
            await runtime.start()
            await Developer.register(runtime, role, lambda: Developer(role, client))
            event("agent_registered", role=role)
            await runtime.stop_when_signal()
        finally:
            await client.close()
    else:
        raise ValueError("Choose router or agent.")


if __name__ == "__main__":
    asyncio.run(main())
