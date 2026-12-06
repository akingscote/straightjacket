import asyncio
import base64
import copy
import json
import os
import socket
import struct
import sys
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from straightjacket_telemetry import kubernetes, packet, packet_source
from straightjacket_telemetry.node import Output


def options() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "namespace": "default",
        "pod": "workload",
        "pod_uid": "pod-uid",
        "container_id": "a" * 64,
        "node": "workload-node",
    }


def identity() -> dict[str, Any]:
    return {
        **options(),
        "source": "packet",
        "capture_id": "b" * 32,
        "sandbox_id": "c" * 64,
    }


def capture() -> dict[str, Any]:
    return {
        **identity(),
        "kind": "capture",
        "link_type": 1,
        "snaplen": packet.SNAPLEN,
        "interfaces": ["eth0"],
        "capture_point": "sandbox-network-namespace-ethernet-af_packet",
        "limitations": ["Not complete; no guarantee of pre-policy observation."],
    }


def record() -> dict[str, Any]:
    return {
        **identity(),
        "kind": "packet",
        "data": base64.b64encode(b"\x00" * 14).decode(),
        "captured_length": 14,
        "original_length": 14,
        "truncated": False,
        "link_type": 1,
        "interface": "eth0",
        "direction": "egress",
        "timestamp_ns": "1700000000123456789",
        "timestamp_source": "kernel_software_realtime",
        "sequence": 1,
    }


def health() -> dict[str, Any]:
    return {
        **identity(),
        "kind": "health",
        "received": 1,
        "kernel_packets": 4,
        "kernel_socket_drops": 2,
        "collector_dropped": 1,
        "truncated_packets": 0,
        "malformed_packets": 0,
        "final": True,
        "stop_reason": "lifetime-expired",
    }


def inspected() -> dict[str, Any]:
    return {
        "status": {
            "id": "c" * 64,
            "state": "SANDBOX_READY",
            "metadata": {"uid": "pod-uid", "namespace": "default", "name": "workload"},
        },
        "info": {
            "runtimeSpec": {
                "linux": {"namespaces": [{"type": "network", "path": "/var/run/netns/cni-123"}]}
            }
        },
    }


def test_packet_options_never_accept_paths_commands_filters_or_wrong_nodes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NODE_NAME", "workload-node")
    packet.validate_options(options())
    for changed in (
        {"path": "/proc/1/ns/net"},
        {"interface": "eth0"},
        {"filter": "tcp"},
        {"command": ["tcpdump"]},
        {"node": "wrong"},
        {"namespace": "bad/name"},
        {"container_id": ";exec"},
        {"schema_version": True},
        {"pod_uid": None},
    ):
        with pytest.raises(ValueError):
            packet.validate_options({**options(), **changed})


def test_namespace_is_derived_only_from_matching_ready_cri_sandbox(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    value = inspected()
    commands: list[list[str]] = []

    def command(argv: list[str]) -> bytes:
        commands.append(argv)
        return json.dumps(value).encode()

    monkeypatch.setattr(packet.node, "host_command", command)
    assert packet.namespace_path(options(), "c" * 64) == "cni-123"
    assert commands == [[*packet.CRICTL, "inspectp", "c" * 64]]
    for bad in (
        {"uid": "new-uid"},
        {"namespace": "kube-system"},
        {"name": "another"},
    ):
        value = inspected()
        value["status"]["metadata"].update(bad)
        with pytest.raises(RuntimeError, match="identity"):
            packet.namespace_path(options(), "c" * 64)
    for path in ("/proc/1/ns/net", "/run/netns/../../proc/1/ns/net", "", "/run/netns/user"):
        value = inspected()
        value["info"]["runtimeSpec"]["linux"]["namespaces"][0]["path"] = path
        with pytest.raises(RuntimeError, match="CNI-owned"):
            packet.namespace_path(options(), "c" * 64)
    value = inspected()
    value["status"]["state"] = "SANDBOX_NOTREADY"
    with pytest.raises(RuntimeError, match="readiness"):
        packet.namespace_path(options(), "c" * 64)
    value = inspected()
    value["info"]["runtimeSpec"]["linux"]["namespaces"] *= 2
    with pytest.raises(RuntimeError, match="unique"):
        packet.namespace_path(options(), "c" * 64)


def test_namespace_opens_root_owned_nofollow_paths_and_closes_all_fds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opened: list[tuple[str, int, int | None]] = []
    closed: list[int] = []

    def open_fd(path: str, flags: int, *, dir_fd: int | None = None) -> int:
        opened.append((path, flags, dir_fd))
        return len(opened) + 10

    monkeypatch.setattr(packet, "os", SimpleNamespace(**vars(os)))
    monkeypatch.setattr(packet.os, "open", open_fd)
    monkeypatch.setattr(packet.os, "close", closed.append)
    monkeypatch.setattr(
        packet.os, "fstat", lambda fd: SimpleNamespace(st_uid=0, st_mode=0o444, st_dev=4, st_ino=fd)
    )
    monkeypatch.setattr(packet.fcntl, "ioctl", lambda *_args: packet.CLONE_NEWNET)
    with packet.open_namespace("cni-123") as fd:
        assert fd == 14
    assert [item[0] for item in opened] == ["/proc/1/root", "run", "netns", "cni-123"]
    assert all(flags & os.O_NOFOLLOW for _, flags, _ in opened[1:])
    assert closed == [14, 13, 12, 11]
    monkeypatch.setattr(packet.os, "fstat", lambda fd: SimpleNamespace(st_uid=1000, st_mode=0o777))
    with pytest.raises(RuntimeError, match="root-owned"):
        with packet.open_namespace("cni-123"):
            pytest.fail("untrusted path accepted")
    assert len(closed) == 5
    with pytest.raises(ValueError, match="CRI-derived"):
        with packet.open_namespace("../unreviewed"):
            pytest.fail("unreviewed path accepted")


def test_namespace_revalidation_refuses_sandbox_and_inode_replacement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(packet.node, "verified_identity", lambda _: ("a" * 64, "c" * 64))
    monkeypatch.setattr(packet, "namespace_path", lambda *_: "cni-123")

    @contextmanager
    def opened(_name: str) -> Iterator[int]:
        yield 10

    monkeypatch.setattr(packet, "open_namespace", opened)
    monkeypatch.setattr(packet, "namespace_identity", lambda _: (1, 2))
    packet.revalidate(options(), "c" * 64, "cni-123", (1, 2))
    with pytest.raises(RuntimeError, match="replaced"):
        packet.revalidate(options(), "c" * 64, "cni-123", (1, 3))
    monkeypatch.setattr(packet.node, "verified_identity", lambda _: ("a" * 64, "d" * 64))
    with pytest.raises(RuntimeError, match="will not retarget"):
        packet.revalidate(options(), "c" * 64, "cni-123", (1, 2))


def test_namespace_switch_is_restored_on_errors_and_fd_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    switched: list[int] = []
    closed: list[int] = []
    monkeypatch.setattr(packet, "os", SimpleNamespace(**vars(os)))
    monkeypatch.setattr(packet.os, "open", lambda *_: 30)
    monkeypatch.setattr(packet.os, "close", closed.append)
    monkeypatch.setattr(packet.os, "setns", lambda fd, _: switched.append(fd))
    with pytest.raises(RuntimeError, match="test"):
        with packet.entered_namespace(40):
            raise RuntimeError("test")
    assert switched == [40, 30] and closed == [30]


class Datagram:
    def __init__(
        self,
        payload: bytes,
        *,
        direction: int = 4,
        original: int | None = None,
        ancillary: list[tuple[int, int, bytes]] | None = None,
    ) -> None:
        self.payload = payload
        self.original = original if original is not None else len(payload)
        self.direction = direction
        self.ancillary = (
            [(socket.SOL_SOCKET, packet.SO_TIMESTAMPNS, struct.pack("=qq", 1700000000, 123456789))]
            if ancillary is None
            else ancillary
        )

    def recvmsg_into(
        self, buffers: list[bytearray], control: int, flags: int
    ) -> tuple[int, list[tuple[int, int, bytes]], int, tuple[Any, ...]]:
        assert control >= 16 and flags == socket.MSG_TRUNC
        copied = min(len(self.payload), len(buffers[0]))
        buffers[0][:copied] = self.payload[:copied]
        return (
            self.original,
            self.ancillary,
            socket.MSG_TRUNC if self.original > len(buffers[0]) else 0,
            ("eth0", 3, self.direction, 1, b"\x00" * 6),
        )


@pytest.mark.parametrize(("direction", "expected"), [(4, "egress"), (0, "ingress"), (9, "unknown")])
def test_packet_receiver_preserves_raw_bytes_length_timestamp_and_direction(
    direction: int,
    expected: str,
) -> None:
    data = bytes(range(256)) * 256
    source = Datagram(data, direction=direction)
    value = packet.packet_record(source, "eth0", bytearray(packet.SNAPLEN))  # type: ignore[arg-type]
    assert base64.b64decode(value["data"]) == data
    assert value["captured_length"] == value["original_length"] == 65536
    assert value["timestamp_ns"] == "1700000000123456789"
    assert value["timestamp_source"] == "kernel_software_realtime"
    assert value["direction"] == expected and not value["truncated"]


def test_packet_receiver_explicitly_truncates_oversized_datagrams_and_names_fallback_time() -> None:
    source = Datagram(b"x" * 200_000, ancillary=[])
    value = packet.packet_record(source, "eth0", bytearray(packet.SNAPLEN))  # type: ignore[arg-type]
    assert value["original_length"] == 200_000
    assert value["captured_length"] == packet.SNAPLEN and value["truncated"] is True
    assert value["timestamp_source"] == "collector_realtime_after_recvmsg"
    assert len(json.dumps({**identity(), **value}).encode()) < packet.MAX_RECORD
    for invalid in (
        Datagram(b"tiny"),
        Datagram(b"x" * 14, ancillary=[(socket.SOL_SOCKET, packet.SO_TIMESTAMPNS, b"bad")]),
    ):
        with pytest.raises(ValueError):
            packet.packet_record(invalid, "eth0", bytearray(packet.SNAPLEN))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="interface"):
        packet.packet_record(source, "host-eth0", bytearray(packet.SNAPLEN))  # type: ignore[arg-type]


def test_socket_drops_and_output_queue_loss_are_independent_and_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    counters = {"kernel_packets": 0, "kernel_socket_drops": 0}
    sock = Mock()
    sock.getsockopt.side_effect = [struct.pack("=II", 20, 7), struct.pack("=II", 10, 2)]
    packet.statistics([(sock, "eth0")], counters)
    packet.statistics([(sock, "eth0")], counters)
    assert counters == {"kernel_packets": 30, "kernel_socket_drops": 9}
    output = Output()
    output.enqueue(capture())

    def blocked(*_args: Any) -> int:
        raise BlockingIOError

    monkeypatch.setattr(os, "write", blocked)
    for _ in range(50):
        output.enqueue({**record(), "data": "A" * 174_764})
        output.flush_ready()
    assert output.bytes <= 1_048_576 and len(output.pending) < packet.MAX_RECORD
    assert output.dropped > 0
    assert b'"kind":"capture"' in output.pending
    assert counters["kernel_socket_drops"] == 9


@pytest.mark.parametrize(
    "changed",
    [
        {"pod_uid": "new"},
        {"sandbox_id": "d" * 64},
        {"capture_id": "e" * 32},
        {"schema_version": True},
        {"link_type": 113},
        {"data": "!!!"},
        {"captured_length": 15},
        {"original_length": 13},
        {"truncated": True},
        {"original_length": 100, "truncated": True},
        {"interface": "host-eth0"},
        {"direction": "both"},
        {"timestamp_ns": 10},
        {"timestamp_source": "wire"},
        {"sequence": True},
    ],
)
def test_packet_adapter_rejects_malformed_and_mismatched_records(changed: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        packet_source.validate_record(
            json.dumps({**record(), **changed}).encode(), options(), capture()
        )


class Kube:
    cluster_uid = "synthetic-cluster"
    base = ["kubectl", "--context", "synthetic-context", "--server", "https://synthetic.invalid"]

    def __init__(self) -> None:
        self.checked = 0
        self.targets: list[tuple[str, str, str]] = []

    async def check_identity(self) -> None:
        self.checked += 1

    async def target(self, namespace: str, name: str, uid: str) -> dict[str, Any]:
        self.targets.append((namespace, name, uid))
        return {"installer": "owned-installer", "options": options()}


POD = {
    "metadata": {"namespace": "default", "name": "workload", "uid": "pod-uid"},
    "spec": {"nodeName": "workload-node"},
}


def test_follow_uses_identity_checked_fixed_exec_and_preserves_full_records(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands: list[list[str]] = []
    records: list[dict[str, Any]] = []
    closed: list[bool] = []

    async def lines(argv: list[str]) -> AsyncIterator[bytes]:
        commands.append(argv)
        try:
            for value in (capture(), record(), health()):
                yield json.dumps(value).encode()
        finally:
            closed.append(True)

    async def publish(value: dict[str, Any]) -> None:
        records.append(value)

    monkeypatch.setattr(kubernetes, "lines", lines)
    kube = Kube()
    asyncio.run(packet_source.follow_packets(kube, copy.deepcopy(POD), publish))  # type: ignore[arg-type]
    assert kube.checked == 2 and kube.targets == [("default", "workload", "pod-uid")]
    assert commands[0][: len(kube.base)] == kube.base
    assert commands[0][-3:-1] == ["python", "/installer/telemetry_packet.py"]
    assert json.loads(commands[0][-1]) == options()
    assert records == [capture(), record(), health()] and closed == [True]


def test_follow_cancellation_closes_owned_transport_and_unexpected_eof_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed: list[bool] = []

    async def lines(_argv: list[str]) -> AsyncIterator[bytes]:
        try:
            yield json.dumps(capture()).encode()
        finally:
            closed.append(True)

    async def publish(_value: dict[str, Any]) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(kubernetes, "lines", lines)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(packet_source.follow_packets(Kube(), POD, publish))  # type: ignore[arg-type]
    assert closed == [True]

    async def receive(_value: dict[str, Any]) -> None:
        pass

    with pytest.raises(RuntimeError, match="unmeasured gap"):
        asyncio.run(packet_source.follow_packets(Kube(), POD, receive))  # type: ignore[arg-type]
    assert closed == [True, True]


def test_packet_discovery_timeout_is_a_retriable_source_error() -> None:
    class TimeoutKube(Kube):
        async def check_identity(self) -> None:
            raise TimeoutError("request timed out")

    async def publish(_value: dict[str, Any]) -> None:
        pytest.fail("No records should be published without verified discovery.")

    with pytest.raises(RuntimeError, match="discovery timed out"):
        asyncio.run(packet_source.follow_packets(TimeoutKube(), POD, publish))  # type: ignore[arg-type]


def test_large_packet_transport_cancellation_terminates_owned_exec_child(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    actual_create = asyncio.create_subprocess_exec
    children: list[asyncio.subprocess.Process] = []
    full = {
        **record(),
        "data": base64.b64encode(b"\xff" * packet.SNAPLEN).decode(),
        "captured_length": packet.SNAPLEN,
        "original_length": packet.SNAPLEN,
    }
    script = (
        "import sys,time;"
        f"print({json.dumps(capture())!r},flush=True);"
        f"print({json.dumps(full)!r},flush=True);"
        "time.sleep(60)"
    )

    async def create(*argv: str, **kwargs: Any) -> asyncio.subprocess.Process:
        assert argv[-2] == "/installer/telemetry_packet.py"
        # Keep individual argv below Linux's per-argument size limit.
        child = await actual_create(
            sys.executable,
            "-B",
            "-c",
            "import sys;exec(sys.stdin.read())",
            stdin=asyncio.subprocess.PIPE,
            **kwargs,
        )
        children.append(child)
        assert child.stdin is not None
        child.stdin.write(script.encode())
        await child.stdin.drain()
        child.stdin.close()
        return child

    received: list[dict[str, Any]] = []

    async def publish(value: dict[str, Any]) -> None:
        received.append(value)
        if value["kind"] == "packet":
            raise asyncio.CancelledError

    monkeypatch.setattr(asyncio, "create_subprocess_exec", create)

    async def run() -> None:
        await asyncio.wait_for(
            packet_source.follow_packets(Kube(), POD, publish),  # type: ignore[arg-type]
            10,
        )

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(run())
    assert received == [capture(), full]
    assert len(children) == 1 and children[0].returncode is not None


@pytest.mark.parametrize("reason", ["lifetime-expired", "cancelled", "host-namespace"])
def test_collector_scopes_sockets_and_cleans_up_without_host_capture(
    reason: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NODE_NAME", "workload-node")
    emitted: list[dict[str, Any]] = []
    switches: list[str] = []
    closed: list[int] = []
    created: list[tuple[int, int, int]] = []
    output = Output()
    monkeypatch.setattr(packet.node, "Output", lambda: output)
    monkeypatch.setattr(output, "enqueue", emitted.append)
    monkeypatch.setattr(output, "finish", lambda value: emitted.append({**value, "final": True}))
    monkeypatch.setattr(packet.node, "verified_identity", lambda _: ("a" * 64, "c" * 64))
    monkeypatch.setattr(packet, "namespace_path", lambda *_: "cni-123")
    monkeypatch.setattr(packet, "revalidate", lambda *_: None)
    monkeypatch.setattr(packet, "os", SimpleNamespace(**vars(os)))
    monkeypatch.setattr(packet.os, "set_blocking", lambda *_: None)
    monkeypatch.setattr(packet.os, "open", lambda path, _: 12 if "proc/1" in path else 13)
    monkeypatch.setattr(packet.os, "close", closed.append)
    monkeypatch.setattr(
        packet,
        "namespace_identity",
        lambda fd: (1, 100 if fd != 12 or reason == "host-namespace" else 200),
    )
    monkeypatch.setattr(
        packet.ctypes, "CDLL", lambda *_a, **_kw: SimpleNamespace(prctl=lambda *_: 0)
    )
    clock = 0.0

    def monotonic() -> float:
        nonlocal clock
        clock += 0.1
        return clock

    monkeypatch.setattr(packet, "time", SimpleNamespace(**vars(packet.time)))
    monkeypatch.setattr(packet.time, "monotonic", monotonic)
    monkeypatch.setattr(packet, "LIFETIME_SECONDS", 0.5)

    @contextmanager
    def opened(_name: str) -> Iterator[int]:
        try:
            yield 11
        finally:
            closed.append(11)

    @contextmanager
    def entered(_fd: int) -> Iterator[None]:
        switches.append("enter")
        try:
            yield
        finally:
            switches.append("restore")

    monkeypatch.setattr(packet, "open_namespace", opened)
    monkeypatch.setattr(packet, "entered_namespace", entered)
    monkeypatch.setattr(packet, "interfaces", lambda: ((2, "eth0"),))

    class Source:
        def __init__(self) -> None:
            self.closed = False
            self.bound: tuple[str, int] | None = None

        def __enter__(self) -> "Source":
            return self

        def __exit__(self, *_args: Any) -> None:
            self.close()

        def close(self) -> None:
            self.closed = True

        def setsockopt(self, *_args: Any) -> None:
            pass

        def setblocking(self, value: bool) -> None:
            assert value is False

        def bind(self, address: tuple[str, int]) -> None:
            self.bound = address

        def getsockopt(self, *args: Any) -> bytes:
            assert args == (packet.SOL_PACKET, packet.PACKET_STATISTICS, 8)
            return struct.pack("=II", 0, 0)

    source = Source()

    def make_socket(family: int, kind: int, protocol: int) -> Source:
        assert switches[-1] == "enter"
        created.append((family, kind, protocol))
        return source

    monkeypatch.setattr(packet, "socket", SimpleNamespace(**vars(socket)))
    monkeypatch.setattr(packet.socket, "socket", make_socket)

    def ready(*_args: Any) -> tuple[list[Any], list[Any], list[Any]]:
        if reason == "cancelled":
            raise packet._Stopped()
        return [], [], []

    monkeypatch.setattr(packet, "select", SimpleNamespace(select=ready))
    if reason == "host-namespace":
        with pytest.raises(RuntimeError, match="host network"):
            packet.collect(options())
        assert not created and not emitted
    else:
        packet.collect(options())
        assert created == [(socket.AF_PACKET, socket.SOCK_RAW, 0)]
        assert source.bound == ("eth0", 3) and source.closed
        assert switches == ["enter", "restore"]
        assert emitted[0]["kind"] == "capture"
        assert emitted[-1]["final"] and emitted[-1]["stop_reason"] == reason
        assert emitted[-1]["kernel_socket_drops"] == 0
    assert 11 in closed and 12 in closed
