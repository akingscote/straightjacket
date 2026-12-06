"""Independent shared-session SDK with fenced controls, renewal and bounded reconnect."""

import asyncio
import json
import re
import secrets
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .client import decode_message
from .wire import MAX_RESPONSE, TERMINAL, VERSION, TelemetryError, identifier, integer

Command = Callable[[dict[str, Any]], Awaitable[list[str]]]
Capture = Callable[[list[str]], Awaitable[bytes]]
Lines = Callable[[list[str]], AsyncIterator[bytes | None]]


def exec_command(base: list[str], installer: str, value: dict[str, Any]) -> list[str]:
    return [
        *base,
        "-n",
        "straightjacket-runtime",
        "exec",
        installer,
        "-c",
        "installer",
        "--",
        "python",
        "-u",
        "/installer/telemetry_client.py",
        json.dumps(value, separators=(",", ":")),
    ]


class ExecTransport:
    def __init__(
        self,
        command: Command,
        capture: Capture,
        lines: Lines,
        check_identity: Callable[[], Awaitable[None]],
    ) -> None:
        self.command, self.capture, self.lines = command, capture, lines
        self.check_identity = check_identity

    @staticmethod
    def parse(line: bytes | None) -> dict[str, Any]:
        if line is None or len(line) > MAX_RESPONSE:
            raise TelemetryError("protocol", "Exec response exceeded its byte limit.")
        try:
            value = json.loads(line)
        except (ValueError, UnicodeDecodeError) as error:
            raise TelemetryError("protocol", "Exec response is not valid JSON.") from error
        if (
            not isinstance(value, dict)
            or type(value.get("schema_version")) is not int
            or value["schema_version"] != VERSION
            or type(value.get("ok")) is not bool
        ):
            raise TelemetryError("protocol", "Unsupported session response.")
        return value

    async def request(self, value: dict[str, Any]) -> dict[str, Any]:
        try:
            return self.parse(await self.capture(await self.command(value)))
        except (OSError, RuntimeError, TimeoutError) as error:
            raise TelemetryError("transport", str(error)) from error

    async def follow(self, value: dict[str, Any]) -> AsyncIterator[dict[str, Any]]:
        try:
            async for line in self.lines(await self.command(value)):
                yield self.parse(line)
        except (OSError, RuntimeError, TimeoutError) as error:
            raise TelemetryError("transport", str(error)) from error


@dataclass(frozen=True)
class Observation:
    message: dict[str, Any]
    sequence: int | None
    received_at: str
    session_id: str
    agent_epoch: str


class Session:
    def __init__(
        self,
        transport: ExecTransport,
        target: dict[str, Any],
        *,
        source: str,
        policy_revision: str | None = None,
    ) -> None:
        self.transport, self.target = transport, target
        self.source, self.policy_revision = source, policy_revision
        self.opened = False
        self.member = secrets.token_hex(12)
        self.epoch = ""
        self.id = ""
        self.after = 0
        self.snapshot: dict[str, Any] = {}
        self.capabilities: dict[str, Any] = {}
        self.heartbeat: asyncio.Task[None] | None = None
        self.closed = False
        self.release_result: dict[str, Any] | None = None
        self.upstream: dict[int, int] = {}
        self.collector_dropped = 0

    def _reply(self, value: dict[str, Any]) -> dict[str, Any]:
        if not value["ok"]:
            error = value.get("error")
            if not isinstance(error, dict) or not all(
                isinstance(error.get(key), str) for key in ("code", "message")
            ):
                raise TelemetryError("protocol", "Invalid session failure response.")
            raise TelemetryError(error["code"], error["message"])
        epoch = identifier(value.get("epoch"), "agent epoch")
        if self.epoch and epoch != self.epoch:
            raise TelemetryError("reset", "Agent epoch changed; automatic takeover is prohibited.")
        self.epoch = epoch
        if not isinstance(value.get("result"), dict):
            raise TelemetryError("protocol", "Missing session result.")
        return value["result"]

    def _request(self, operation: str, **fields: Any) -> dict[str, Any]:
        return {
            "schema_version": VERSION,
            "operation": operation,
            "epoch": self.epoch,
            "member": self.member,
            "pod_uid": self.target["pod_uid"],
            **fields,
        }

    async def _rpc(self, operation: str, **fields: Any) -> dict[str, Any]:
        return self._reply(await self.transport.request(self._request(operation, **fields)))

    def _snapshot(self, value: dict[str, Any]) -> None:
        session_id = identifier(value.get("session_id"), "session")
        if self.id and session_id != self.id:
            raise TelemetryError("identity", "Membership capture identity changed.")
        if (
            value.get("scope") != "sandbox"
            or value.get("source") != self.source
            or value.get("phase") not in ("starting", "active", "stopping", *TERMINAL)
        ):
            raise TelemetryError("protocol", "Unsupported session state.")
        revision = integer(value.get("revision"), 0, (1 << 63) - 1, "revision")
        if self.source == "activity":
            policy = value.get("policy")
            if not isinstance(policy, dict) or policy.get("revision") != self.policy_revision:
                raise TelemetryError(
                    "policy", "The shared capture does not match the inspected policy."
                )
        self.id = session_id
        if revision >= self.snapshot.get("revision", 0):
            self.snapshot = value

    async def _describe(self) -> None:
        await self.transport.check_identity()
        if self.epoch:
            if self.capabilities.get("scope") != "sandbox":
                raise TelemetryError("unsupported", "This client requires sandbox-wide capture.")
            return
        self.capabilities = self._reply(
            await self.transport.request(
                {
                    "schema_version": VERSION,
                    "operation": "describe",
                }
            )
        )
        if self.capabilities.get("scope") != "sandbox":
            raise TelemetryError("unsupported", "This client requires sandbox-wide capture.")

    async def policy(self) -> dict[str, Any]:
        if self.closed or self.source != "activity":
            raise TelemetryError(
                "unsupported", "Policy inspection requires a guest syscall session."
            )
        await self._describe()
        if self.capabilities.get("capture_policy") != "native-seccheck-v1":
            raise TelemetryError(
                "unsupported", "Upgrade the node telemetry agent for installed capture policies."
            )
        result = await self._rpc("policy", target=self.target)
        installed = result.get("installed")
        if (
            not isinstance(installed, dict)
            or not isinstance(installed.get("revision"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", installed["revision"])
            or not isinstance(installed.get("profile"), str)
            or not isinstance(installed.get("name"), str)
        ):
            raise TelemetryError("protocol", "Invalid installed capture policy response.")
        return result

    async def open(self) -> dict[str, Any]:
        if self.closed or self.opened:
            raise TelemetryError("closed", "A session handle can be opened only once.")
        await self._describe()
        settings = {}
        if self.source == "activity":
            installed = (await self.policy())["installed"]
            revision = installed["revision"]
            if self.policy_revision is not None and revision != self.policy_revision:
                raise TelemetryError(
                    "conflict", "Installed capture policy changed; inspect it again."
                )
            self.policy_revision = revision
            settings["policy_revision"] = revision
        self.opened = True
        self._snapshot(
            await self._rpc(
                "open",
                target=self.target,
                source=self.source,
                lease_seconds=60,
                **settings,
            )
        )
        self.heartbeat = asyncio.create_task(self._renew())
        return self.snapshot

    async def _renew(self) -> None:
        while True:
            await asyncio.sleep(20)
            await self.transport.check_identity()
            self._snapshot(await self._rpc("renew", lease_seconds=60))

    def _observation(
        self, value: dict[str, Any], sequence: int | None = None, received_at: str | None = None
    ) -> Observation:
        return Observation(
            value,
            sequence,
            received_at or datetime.now(UTC).isoformat(),
            self.id,
            self.epoch,
        )

    async def events(self) -> AsyncIterator[Observation]:
        if not self.id or self.closed:
            raise TelemetryError("closed", "Open a session before reading it.")
        yield self._observation({"kind": "session", **self.snapshot})
        failures = 0
        last_state = self._state()
        while not self.closed:
            try:
                async for response in self.transport.follow(
                    self._request("follow", after=self.after)
                ):
                    if self.heartbeat is not None and self.heartbeat.done():
                        self.heartbeat.result()
                    result = self._reply(response)
                    self._snapshot(result["session"])
                    current_state = self._state()
                    if current_state != last_state:
                        last_state = current_state
                        yield self._observation({"kind": "session", **self.snapshot})
                    skipped = integer(result.get("skipped"), 0, (1 << 63) - 1, "replay loss")
                    if skipped:
                        through = integer(
                            result.get("through_sequence"),
                            self.after,
                            (1 << 63) - 1,
                            "gap cursor",
                        )
                        if through - self.after != skipped:
                            raise TelemetryError("protocol", "Inconsistent replay gap.")
                        self.after = through
                        yield self._observation(
                            {
                                "kind": "replay-loss",
                                "count": skipped,
                                "through_sequence": through,
                                "message": f"Replay evicted {skipped} records before this reader.",
                            }
                        )
                    records = result.get("records")
                    if not isinstance(records, list) or len(records) > 128:
                        raise TelemetryError("protocol", "Invalid replay batch.")
                    for record in records:
                        sequence = integer(record.get("sequence"), 1, (1 << 63) - 1, "sequence")
                        if sequence <= self.after:
                            continue
                        if sequence != self.after + 1 or not isinstance(
                            record.get("received_at"), str
                        ):
                            raise TelemetryError(
                                "protocol", "Unreported sequence gap or receipt time."
                            )
                        value = record["message"]
                        if value.get("kind") == "control-error":
                            decoded = value
                        else:
                            decoded = decode_message(json.dumps(value, ensure_ascii=False).encode())
                        self.after = sequence
                        for loss in self._loss(decoded):
                            yield self._observation(loss, received_at=record["received_at"])
                        yield self._observation(decoded, sequence, record["received_at"])
                    failures = 0
                    if (
                        self.snapshot["phase"] in TERMINAL
                        and self.after == self.snapshot["sequence"]
                    ):
                        if self.snapshot["phase"] == "failed":
                            raise TelemetryError(
                                "collector", self.snapshot.get("error") or "Native capture failed."
                            )
                        return
                if self.closed:
                    return
                raise TelemetryError("transport", "Telemetry reader disconnected.")
            except TelemetryError as error:
                if error.code not in ("transport", "unavailable", "busy") or failures >= 3:
                    raise
                failures += 1
                await self.transport.check_identity()
                yield self._observation(
                    {
                        "kind": "reconnect",
                        "attempt": failures,
                        "message": "Reconnecting to the same fenced capture and replay cursor.",
                    }
                )
                await asyncio.sleep(0.2 * (2 ** (failures - 1)))

    def _state(self) -> dict[str, Any]:
        return {
            key: value for key, value in self.snapshot.items() if key not in ("sequence", "evicted")
        }

    def _loss(self, value: dict[str, Any]) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        if value["kind"] == "guest-syscall":
            generation = value["capture_generation"]
            current = value["upstream_dropped_total"]
            previous = self.upstream.get(generation)
            delta = current if previous is None else (current - previous) % (1 << 32)
            if previous is not None:
                if delta == 1 << 31:
                    raise TelemetryError(
                        "protocol", "Native loss counter ordering is ambiguous; loss is unverified."
                    )
                # Concurrent native emitters can deliver older counter snapshots later.
                if delta > 1 << 31:
                    return result
            self.upstream[generation] = current
            if len(self.upstream) > 8:
                del self.upstream[min(self.upstream)]
            if delta:
                result.append(
                    {
                        "kind": "upstream-loss",
                        "count": delta,
                        "capture_generation": generation,
                        "upstream_dropped_total": current,
                        "message": f"gVisor reported {delta} dropped events before the node "
                        "collector received them. Capture is incomplete; "
                        "this is not a viewer filter.",
                    }
                )
        elif value["kind"] == "health":
            current = integer(value.get("collector_dropped"), 0, (1 << 64) - 1, "collector loss")
            if current < self.collector_dropped:
                raise TelemetryError("protocol", "Collector loss counter unexpectedly reset.")
            if current > self.collector_dropped:
                count = current - self.collector_dropped
                result.append(
                    {
                        "kind": "collector-loss",
                        "count": count,
                        "message": f"Node collector evicted {count} queued records.",
                    }
                )
            self.collector_dropped = current
        return result

    async def control(
        self, operation: str, selected: str, revision: int | None = None
    ) -> dict[str, Any]:
        if operation != "level":
            raise TelemetryError("unsupported", "Capture settings belong to the installed policy.")
        if self.closed or not self.id:
            raise TelemetryError("closed", "Controls require an active session.")
        await self.transport.check_identity()
        result = await self._rpc(
            operation,
            **{
                operation: selected,
                "revision": self.snapshot["revision"] if revision is None else revision,
            },
        )
        self._snapshot(result)
        return result

    async def status(self) -> dict[str, Any]:
        if self.closed or not self.id:
            raise TelemetryError("closed", "Status requires an open session.")
        self._snapshot(await self._rpc("status"))
        return self.snapshot

    async def close(self) -> dict[str, Any]:
        if self.release_result is not None:
            return self.release_result
        self.closed = True
        if self.heartbeat is not None:
            self.heartbeat.cancel()
            await asyncio.gather(self.heartbeat, return_exceptions=True)
        if not self.opened:
            self.release_result = {"released": True, "cleanup": "not-opened"}
            return self.release_result
        await self.transport.check_identity()
        self.release_result = await self._rpc("release")
        return self.release_result
