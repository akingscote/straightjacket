import asyncio
import concurrent.futures
import json
import secrets
import threading
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import pytest

from straightjacket_telemetry.agent import Agent
from straightjacket_telemetry.node_client import rpc
from straightjacket_telemetry.policy import load_policy
from straightjacket_telemetry.session import ExecTransport, Session
from straightjacket_telemetry.wire import Replay, TelemetryError

TARGET = {
    "namespace": "default",
    "pod": "toolbox",
    "pod_uid": "pod-uid",
    "container_id": "a" * 64,
}
POLICY = {
    "profile": "workload-observation",
    "policy": "guest-activity",
    "trace_session": {
        "name": "Default",
        "points": [
            {
                "name": "syscall/sysno/1/exit",
                "context_fields": ["time", "group_id", "thread_group_start_time", "container_id"],
            }
        ],
    },
}


@pytest.fixture
def agent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Agent]:
    monkeypatch.setenv("TEST_TELEMETRY_DIRECTORY", str(tmp_path))
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(POLICY))
    instance = Agent(
        tmp_path / "private/agent.sock", Path(__file__).with_name("fake_node.py"), policy_path
    )
    instance.start()
    try:
        yield instance
    finally:
        instance.close()
    assert not list(tmp_path.glob("[a-f0-9]" * 24))


def call(agent: Agent, operation: str, member: str, **fields: Any) -> dict[str, Any]:
    return rpc(
        {
            "schema_version": 1,
            "operation": operation,
            "epoch": agent.epoch,
            "member": member,
            "pod_uid": "pod-uid",
            **fields,
        },
        str(agent.path),
    )


def opened(agent: Agent, member: str, **fields: Any) -> dict[str, Any]:
    value = call(
        agent,
        "open",
        member,
        target=TARGET,
        source="activity",
        policy_revision=load_policy(agent.policy_path).revision,
        **fields,
    )
    assert value["ok"], value
    return value["result"]


def test_shared_capture_survives_reader_disconnect_and_one_consumer_releasing(agent: Agent) -> None:
    first, second = secrets.token_hex(12), secrets.token_hex(12)
    original = opened(agent, first)
    capture = next(iter(agent.captures.values()))
    assert capture.process is not None
    pid = capture.process.pid
    joined = opened(agent, second)
    assert joined["session_id"] == original["session_id"] and joined["members"] == 2
    batch = call(agent, "read", first, after=0)["result"]
    cursor = batch["records"][-1]["sequence"]
    assert call(agent, "release", first)["result"]["cleanup"] == "shared-capture-retained"
    assert capture.process.pid == pid and capture.process.poll() is None
    assert call(agent, "renew", second, lease_seconds=60)["ok"]
    time.sleep(0.03)
    reconnected = call(agent, "read", second, after=cursor)["result"]
    assert reconnected["records"][0]["sequence"] == cursor + 1
    assert call(agent, "release", second)["result"]["cleanup"] == "confirmed"
    assert capture.process.poll() == 0 and not agent.captures


def test_installed_policy_cannot_be_changed_by_consumers_and_native_levels_stay_separate(
    agent: Agent,
) -> None:
    first, second = secrets.token_hex(12), secrets.token_hex(12)
    inspected = call(agent, "policy", first, target=TARGET)["result"]
    assert inspected["installed"]["profile"] == "workload-observation"
    assert inspected["active"] is None and not agent.captures and not agent.members
    opened(agent, first)
    opened(agent, second)
    changed = call(agent, "profile", first, profile="network", revision=0)
    assert changed["error"]["code"] == "unsupported"
    stale = call(agent, "profile", second, profile="summary", revision=0)
    assert stale["error"]["code"] == "unsupported"
    incompatible = call(agent, "open", secrets.token_hex(12), target=TARGET, source="activity")
    assert incompatible["error"]["code"] == "conflict"
    assert call(agent, "level", first, level="debug", revision=1)["error"]["code"] == "unsupported"
    for member in (first, second):
        assert call(agent, "release", member)["ok"]
    runtime = secrets.token_hex(12)
    assert call(agent, "open", runtime, target=TARGET, source="runtime")["ok"]
    level = call(agent, "level", runtime, level="debug", revision=0)
    assert level["result"]["last_requested_level"] == "debug"
    assert level["result"]["revision"] == 1
    assert call(agent, "release", runtime)["ok"]


@pytest.mark.parametrize("change", ["replace", "remove", "invalid"])
def test_policy_change_stops_owned_capture_without_stopping_runtime_diagnostics(
    agent: Agent, change: str
) -> None:
    member, runtime = secrets.token_hex(12), secrets.token_hex(12)
    opened(agent, member)
    capture = agent.members[member]
    assert call(agent, "open", runtime, target=TARGET, source="runtime")["ok"]
    if change == "replace":
        agent.policy_path.write_text(json.dumps({**POLICY, "profile": "revised"}))
    elif change == "remove":
        agent.policy_path.unlink()
    else:
        agent.policy_path.write_text('{"invalid":true}')
    assert capture.closed.wait(5)
    assert capture.phase == "stopped" and capture.process.poll() == 0
    assert any(
        item["message"]["kind"] == "control-error"
        for item in capture.replay.read(max(0, capture.replay.sequence - 128), 128)["records"]
    )
    assert agent.members[runtime].phase == "active"
    assert call(agent, "release", member)["result"]["cleanup"] == "confirmed"
    assert call(agent, "release", runtime)["ok"]


def test_cancel_before_open_epoch_reset_and_identity_mismatch_never_start_or_take_over(
    agent: Agent,
) -> None:
    member = secrets.token_hex(12)
    assert call(agent, "release", member)["ok"]
    assert (
        call(agent, "open", member, target=TARGET, source="runtime")["error"]["code"] == "expired"
    )
    member = secrets.token_hex(12)
    opened(agent, member)
    mismatch = rpc(
        {
            "schema_version": 1,
            "operation": "release",
            "epoch": agent.epoch,
            "member": member,
            "pod_uid": "another-pod",
        },
        str(agent.path),
    )
    assert mismatch["error"]["code"] == "identity"
    reset = rpc(
        {
            "schema_version": 1,
            "operation": "read",
            "epoch": "c" * 24,
            "member": member,
            "pod_uid": "pod-uid",
            "after": 0,
        },
        str(agent.path),
    )
    assert reset["error"]["code"] == "reset"
    assert call(agent, "release", member)["ok"]


def test_abandoned_membership_expires_and_cleans_native_capture(agent: Agent) -> None:
    member = secrets.token_hex(12)
    opened(agent, member, lease_seconds=1)
    capture = next(iter(agent.captures.values()))
    assert capture.closed.wait(4)
    assert capture.phase == "stopped" and capture.error is None
    assert capture.process is not None and capture.process.poll() == 0
    assert call(agent, "read", member, after=0)["error"]["code"] == "expired"
    assert (
        call(
            agent,
            "open",
            member,
            target=TARGET,
            source="activity",
            policy_revision=load_policy(agent.policy_path).revision,
        )["error"]["code"]
        == "expired"
    )


def test_concurrent_final_releases_both_wait_for_native_cleanup(
    agent: Agent,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    member = secrets.token_hex(12)
    opened(agent, member)
    entered, finish = threading.Event(), threading.Event()
    invoke = agent._invoke

    def delayed(capture, mode: str, **settings: Any) -> dict[str, Any]:
        if mode == "stop":
            entered.set()
            assert finish.wait(5)
        return invoke(capture, mode, **settings)

    monkeypatch.setattr(agent, "_invoke", delayed)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(call, agent, "release", member)
        try:
            assert entered.wait(3)
            second = pool.submit(call, agent, "release", member)
            time.sleep(0.05)
            assert not first.done() and not second.done()
        finally:
            finish.set()
        assert first.result()["result"]["cleanup"] == "confirmed"
        assert second.result()["result"]["cleanup"] == "confirmed"


def test_replay_eviction_is_consumer_specific_and_future_cursors_are_rejected() -> None:
    replay = Replay(records=3, byte_limit=2000)
    for number in range(6):
        replay.append({"kind": "health", "number": number})
    old = replay.read(0)
    assert old["skipped"] == 3 and old["through_sequence"] == 3
    assert [record["sequence"] for record in old["records"]] == [4, 5, 6]
    assert replay.read(4)["skipped"] == 0
    with pytest.raises(TelemetryError, match="cursor"):
        replay.read(7)
    assert replay.bytes <= 2000 and replay.evicted == 3


def test_unknown_controls_and_payloads_are_rejected_before_collector_execution(
    agent: Agent,
) -> None:
    member = secrets.token_hex(12)
    for fields in (
        {"command": "reboot"},
        {"path": "/etc/shadow"},
        {"schema_version": True},
        {"target": {**TARGET, "sandbox": "b" * 64}},
    ):
        response = call(
            agent,
            "open",
            member,
            **{
                "target": TARGET,
                "source": "runtime",
                **fields,
            },
        )
        assert not response["ok"]
    assert not agent.captures
    capabilities = rpc({"schema_version": 1, "operation": "describe"}, str(agent.path))["result"]
    assert capabilities["scope"] == "sandbox"
    assert capabilities["native_level_readback"] is False
    assert capabilities["upstream_loss_possible"] is True
    assert capabilities["replay"]["durable"] is False


class LocalTransport(ExecTransport):
    def __init__(self, agent: Agent) -> None:
        self.agent = agent
        self.disconnected = False
        self.requests: list[dict[str, Any]] = []
        super().__init__(self.arguments, self.capture_local, self.lines_local, self.identity)

    async def arguments(self, value: dict[str, Any]) -> list[str]:
        self.requests.append(value)
        return [json.dumps(value)]

    async def identity(self) -> None:
        return None

    async def capture_local(self, arguments: list[str]) -> bytes:
        return json.dumps(
            await asyncio.to_thread(self.agent.dispatch, json.loads(arguments[0]))
        ).encode()

    async def lines_local(self, arguments: list[str]) -> AsyncIterator[bytes]:
        value = {**json.loads(arguments[0]), "operation": "read", "wait": 0}
        result = await self.capture_local([json.dumps(value)])
        yield result
        if not self.disconnected:
            self.disconnected = True
            raise RuntimeError("Synthetic detached reader.")
        while True:
            await asyncio.sleep(0.02)
            response = json.loads(await self.capture_local([json.dumps(value)]))
            yield json.dumps(response).encode()


def test_sdk_reconnects_to_same_membership_cursor_without_restarting_capture(agent: Agent) -> None:
    async def exercise() -> None:
        transport = LocalTransport(agent)
        session = Session(transport, TARGET, source="activity")
        try:
            await session.open()
            capture = next(iter(agent.captures.values()))
            assert capture.process is not None
            pid = capture.process.pid
            sequences = []
            reconnects = 0
            states = 0
            async with asyncio.timeout(5):
                async for event in session.events():
                    if event.sequence is not None:
                        sequences.append(event.sequence)
                    if event.message["kind"] == "reconnect":
                        reconnects += 1
                    if event.message["kind"] == "session":
                        states += 1
                    if reconnects and len(sequences) >= 5:
                        break
            assert reconnects == 1
            assert states == 1
            assert sequences == sorted(set(sequences))
            follows = [item for item in transport.requests if item["operation"] == "follow"]
            assert len(follows) == 2 and follows[1]["after"] > 0
            assert len({item["member"] for item in follows}) == 1
            assert capture.process.pid == pid
        finally:
            assert (await session.close())["cleanup"] == "confirmed"

    asyncio.run(exercise())


def test_sdk_policy_inspection_has_no_capture_or_cleanup_side_effects(agent: Agent) -> None:
    async def exercise() -> None:
        session = Session(LocalTransport(agent), TARGET, source="activity")
        observed = await session.policy()
        assert observed["installed"]["revision"] == load_policy(agent.policy_path).revision
        assert not agent.captures and not agent.members
        assert (await session.close())["cleanup"] == "not-opened"
        assert not agent.cancelled
        stale = Session(LocalTransport(agent), TARGET, source="activity", policy_revision="0" * 64)
        with pytest.raises(TelemetryError, match="changed"):
            await stale.open()
        await stale.close()
        assert not agent.captures and not agent.members

    asyncio.run(exercise())


def test_upstream_loss_reports_native_counter_separately_for_each_capture(agent: Agent) -> None:
    session = Session(LocalTransport(agent), TARGET, source="activity")
    frame = {"kind": "guest-syscall", "capture_generation": 1, "upstream_dropped_total": 64}
    loss = session._loss(frame)
    assert len(loss) == 1
    assert loss[0]["count"] == 64 and loss[0]["upstream_dropped_total"] == 64
    assert loss[0]["capture_generation"] == 1
    assert "node collector" in loss[0]["message"] and "not a viewer filter" in loss[0]["message"]
    assert session._loss(frame) == []
    assert session._loss({**frame, "upstream_dropped_total": 70})[0]["count"] == 6
    assert session._loss({**frame, "capture_generation": 2})[0]["count"] == 64


def test_native_loss_counter_ignores_reordered_snapshots_without_double_counting(
    agent: Agent,
) -> None:
    session = Session(LocalTransport(agent), TARGET, source="activity")
    frame = {"kind": "guest-syscall", "capture_generation": 1}
    counts = [
        session._loss({**frame, "upstream_dropped_total": total})
        for total in (64, 63, 64, 70, 65, 71)
    ]
    assert [[event["count"] for event in events] for events in counts] == [
        [64],
        [],
        [],
        [6],
        [],
        [1],
    ]


def test_native_loss_counter_handles_wrap_and_rejects_ambiguous_half_range(agent: Agent) -> None:
    session = Session(LocalTransport(agent), TARGET, source="activity")
    frame = {"kind": "guest-syscall", "capture_generation": 1}
    maximum = (1 << 32) - 1
    assert (
        session._loss({**frame, "upstream_dropped_total": maximum - 2})[0]["count"] == maximum - 2
    )
    assert session._loss({**frame, "upstream_dropped_total": 3})[0]["count"] == 6
    assert session._loss({**frame, "upstream_dropped_total": maximum - 1}) == []
    assert session._loss({**frame, "upstream_dropped_total": 4})[0]["count"] == 1
    with pytest.raises(TelemetryError, match="ordering is ambiguous"):
        session._loss({**frame, "upstream_dropped_total": 4 + (1 << 31)})
    assert session.upstream[1] == 4
