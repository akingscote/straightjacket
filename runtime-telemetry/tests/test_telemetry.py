import base64
import copy
import json
import os
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from straightjacket_telemetry.client import decode_message, envelope, select_target
from straightjacket_telemetry.guest_protocol import Syscall, decode_frame, format_syscall
from straightjacket_telemetry.node import (
    Output,
    drain_guest_frames,
    main,
    receive_guest_frames,
)


def test_guest_protocol_preserves_identity_and_rejects_bad_frames() -> None:
    value = Syscall()
    value.ParseFromString(b"\x20\x00\x12\x00")
    encoded = base64.b64encode(struct.pack("<HHI", 8, 6, 7) + value.SerializeToString()).decode()
    decoded = decode_frame(encoded)
    assert decoded["sysno"] == "0" and decoded["phase"] == "exit"
    assert decoded["upstream_dropped_total"] == 7
    assert decoded["arguments"] == ["0"] * 6
    for bad in (
        "not-base64",
        base64.b64encode(b"tiny").decode(),
        base64.b64encode(struct.pack("<HHI", 100, 6, 0)).decode(),
        "A" * 100000,
    ):
        with pytest.raises(ValueError):
            decode_frame(bad)
    record = decode_message(
        json.dumps(
            {"schema_version": 1, "kind": "frame", "generation": 2, "data": encoded}
        ).encode()
    )
    assert record["kind"] == "guest-syscall" and record["capture_generation"] == 2
    assert record["upstream_dropped_total"] == 7


@pytest.mark.parametrize(
    ("number", "arguments", "expected"),
    [
        (1, [1, 4096, 3], "write(fd=1, buffer_address=0x1000, count=3)"),
        (20, [1, 4096, 1], "writev(fd=1, iovec_address=0x1000, iov_count=1)"),
        (5, [3, 4096], "fstat(fd=3, stat_address=0x1000)"),
        (
            257,
            [2**32 - 100, 4096, 65, 420],
            "openat(dirfd=-100, path_address=0x1000, flags=65, mode=420)",
        ),
    ],
)
def test_raw_file_syscalls_have_names_arguments_and_explicit_zero_results(
    number: int, arguments: list[int], expected: str
) -> None:
    value = Syscall(sysno=number)
    for index, argument in enumerate(arguments, 1):
        setattr(value, f"arg{index}", argument)
    value.exit.SetInParent()
    encoded = base64.b64encode(struct.pack("<HHI", 8, 6, 0) + value.SerializeToString()).decode()
    decoded = decode_frame(encoded)
    assert decoded["exit"] == {"result": "0", "errorno": "0"}
    assert format_syscall(decoded) == expected + " = 0 [exit]"
    assert "pathname" not in decoded


def test_raw_syscall_failure_and_unknown_number_are_not_presented_as_success() -> None:
    value = Syscall(sysno=9999)
    value.exit.result = -1
    value.exit.errorno = 38
    encoded = base64.b64encode(struct.pack("<HHI", 8, 6, 0) + value.SerializeToString()).decode()
    decoded = decode_frame(encoded)
    assert decoded["syscall_name"] is None
    assert format_syscall(decoded) == (
        "unknown_syscall_9999(raw_args=[0, 0, 0, 0, 0, 0]) = -1 (errno=38) [exit]"
    )


@pytest.mark.parametrize("source", ["activity", "runtime"])
def test_stop_before_start_cancels_both_sources(
    source: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "leases"
    monkeypatch.setattr("straightjacket_telemetry.node.DIRECTORY", directory)
    options = {
        "schema_version": 1,
        "source": source,
        "lease": "a" * 24,
        "pod_uid": "test-pod",
        "mode": "stop",
    }
    main(options)
    assert (directory / ("a" * 24 + ".cancelled")).is_file()
    with pytest.raises(RuntimeError, match="cancelled before"):
        main({**options, "mode": "start"})


def test_target_binding_refuses_replaced_pods_and_unowned_or_wrong_node_installers() -> None:
    pod = {
        "metadata": {"namespace": "default", "name": "toolbox", "uid": "pod-uid"},
        "spec": {"runtimeClassName": "gvisor", "nodeName": "workload-one"},
        "status": {
            "phase": "Running",
            "containerStatuses": [
                {"state": {"running": {}}, "containerID": "containerd://" + "a" * 64}
            ],
        },
    }
    installer = {
        "metadata": {
            "namespace": "straightjacket-runtime",
            "name": "installer-one",
            "ownerReferences": [{"uid": "daemon-uid", "kind": "DaemonSet"}],
        },
        "spec": {"nodeName": "workload-one"},
        "status": {"phase": "Running"},
    }
    args = (
        "default",
        "toolbox",
        "pod-uid",
        ["kube-system"],
        pod,
        {"metadata": {"uid": "daemon-uid"}},
    )
    selected = select_target(*args, [installer])
    assert selected["options"]["container_id"] == "a" * 64
    pod["metadata"]["uid"] = "replacement"
    with pytest.raises(ValueError, match="current instance"):
        select_target(*args, [installer])
    pod["metadata"]["uid"] = "pod-uid"
    for changed in (
        {"spec": {"nodeName": "other-node"}},
        {"metadata": {**installer["metadata"], "ownerReferences": []}},
    ):
        with pytest.raises(ValueError, match="unique owned"):
            select_target(*args, [{**copy.deepcopy(installer), **changed}])
    with pytest.raises(ValueError, match="workload namespace"):
        select_target(*args[:3], ["default"], *args[4:], [installer])


def test_runtime_records_are_distinct_and_keep_native_severity_and_time() -> None:
    value = decode_message(
        b'{"schema_version":1,"kind":"runtime-log","msg":"sentry ready","level":"warning",'
        b'"time":"2026-01-01T00:00:00Z"}'
    )
    result = envelope(
        value,
        source="gvisor-runtime",
        context="synthetic-context",
        cluster_uid="cluster-uid",
        namespace="default",
        pod="toolbox",
        pod_uid="pod-uid",
        stream_id="session",
        sequence=7,
    )
    assert result["native_timestamp_format"] == "rfc3339"
    assert result["details"]["level"] == "warning"
    assert result["sequence"] == 7 and result["pod_uid"] == "pod-uid"
    for bad in (
        b'{"kind":"runtime-log","msg":"fake","level":"critical","time":"now"}',
        b'{"kind":"runtime-log","msg":{},"level":"info","time":"now"}',
        b'{"kind":"application-stdout","msg":"not runtime diagnostics"}',
    ):
        with pytest.raises(ValueError):
            decode_message(json.dumps({"schema_version": 1, **json.loads(bad)}).encode())


def test_backpressure_evicts_records_instead_of_waiting_for_consumer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = Output()

    def blocked(*_arguments: object) -> int:
        raise BlockingIOError

    monkeypatch.setattr(os, "write", blocked)
    for number in range(300):
        output.enqueue({"kind": "runtime-log", "msg": "x" * 10000, "number": number})
        output.flush()
    assert output.dropped > 0
    assert output.bytes <= 1_048_576 and len(output.queued) <= 128
    assert b'"number":299' in output.queued[-1]


def test_guest_receiver_drains_bursts_in_bounded_batches_without_waiting() -> None:
    reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with reader, writer:
        reader.setblocking(False)
        output = Output()
        for count in range(96):
            writer.sendall(struct.pack("<HHI", 8, 6, count))
        assert receive_guest_frames(reader, 7, output) == (64, 0, 0, False)
        assert receive_guest_frames(reader, 7, output) == (32, 0, 0, False)
        assert receive_guest_frames(reader, 7, output) == (0, 0, 0, False)
        records = [json.loads(value) for value in output.queued]
        assert len(records) == 96 and all(record["generation"] == 7 for record in records)
        assert [
            decode_frame(record["data"])["upstream_dropped_total"] for record in records
        ] == list(range(96))
        writer.shutdown(socket.SHUT_WR)
        assert receive_guest_frames(reader, 7, output) == (0, 0, 0, True)


def test_guest_receiver_reports_invalid_and_oversized_packets_without_stalling() -> None:
    reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with reader, writer:
        reader.setblocking(False)
        writer.sendall(b"bad")
        writer.sendall(struct.pack("<HHI", 8, 99, 0))
        writer.sendall(struct.pack("<HHI", 8, 6, 0) + b"x" * 49_152)
        writer.sendall(struct.pack("<HHI", 8, 6, 0))
        output = Output()
        assert receive_guest_frames(reader, 1, output) == (1, 2, 1, False)
        assert len(output.queued) == 1


@pytest.mark.parametrize(("size", "count"), [(8, 96), (49_152, 2)])
def test_shutdown_drains_existing_output_and_socket_tail_without_eviction(
    monkeypatch: pytest.MonkeyPatch, size: int, count: int
) -> None:
    writes: list[bytes] = []
    monkeypatch.setattr(os, "write", lambda fd, data: writes.append(data) or len(data))
    output = Output()
    for number in range(128):
        output.enqueue({"kind": "runtime-log", "msg": str(number)})
    reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with reader, writer:
        reader.setblocking(False)
        for number in range(count):
            writer.sendall(struct.pack("<HHI", 8, 6, number) + b"x" * (size - 8))
        writer.shutdown(socket.SHUT_WR)
        assert drain_guest_frames([reader], {reader: 3}, output, time.monotonic() + 2) == (
            count,
            0,
            0,
        )
    records = [json.loads(data) for data in writes]
    assert len(records) == 128 + count
    assert [record["msg"] for record in records[:128]] == [str(number) for number in range(128)]
    assert all(record["kind"] == "frame" and record["generation"] == 3 for record in records[128:])
    assert output.dropped == 0 and not output.pending and not output.queued


def test_shutdown_fails_when_native_eof_or_output_drain_cannot_be_confirmed() -> None:
    reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with reader, writer:
        reader.setblocking(False)
        output = Output()
        with pytest.raises(RuntimeError, match="native socket EOF"):
            drain_guest_frames([reader], {reader: 1}, output, time.monotonic() + 0.02)
        output.enqueue({"kind": "runtime-log", "msg": "must not be discarded"})
        with pytest.raises(RuntimeError, match="flush bounded output"):
            drain_guest_frames([reader], {reader: 1}, output, time.monotonic() - 1)
        assert output.dropped == 0 and len(output.queued) == 1


def test_guest_stop_deletes_native_session_before_draining_accepted_socket_tail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from test_sessions import POLICY

    from straightjacket_telemetry import node
    from straightjacket_telemetry.policy import CapturePolicy

    writes: list[bytes] = []
    peer: socket.socket | None = None
    deleted = []
    with tempfile.TemporaryDirectory(prefix="sj-stop-") as temporary:
        directory = Path(temporary)
        lease = "a" * 24
        monkeypatch.setattr(node, "DIRECTORY", directory)
        monkeypatch.setattr(node, "verified_identity", lambda options: ("a" * 64, "b" * 64))
        policy = CapturePolicy(POLICY)
        monkeypatch.setattr("straightjacket_telemetry.policy.load_policy", lambda: policy)
        monkeypatch.setattr(node.signal, "signal", lambda signum, handler: None)
        monkeypatch.setattr(os, "set_blocking", lambda fd, blocking: None)
        monkeypatch.setattr(os, "write", lambda fd, data: writes.append(data) or len(data))

        def host(arguments: list[str], timeout: float = 15) -> bytes:
            nonlocal peer
            if "list" in arguments:
                return b"SESSIONS (0)\n"
            if "metadata" in arguments:
                return (
                    b"Name: syscall/sysno/1/exit, optional fields: [], context fields: "
                    b"[time|group_id|thread_group_start_time|container_id]"
                )
            if "create" in arguments:
                peer = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                peer.settimeout(2)
                peer.connect(str(directory / lease / "events.sock"))
                peer.sendall(b"\x08\x01")
                assert peer.recv(1024) == b"\x08\x01"
                (directory / (lease + ".cancelled")).touch()
                return b""
            if "delete" in arguments:
                assert peer is not None
                deleted.append(arguments)
                peer.setblocking(False)
                for number in range(96):
                    peer.sendall(struct.pack("<HHI", 8, 6, number))
                peer.close()
                return b""
            raise AssertionError(arguments)

        monkeypatch.setattr(node, "host_command", host)
        try:
            node.main(
                {
                    "schema_version": 1,
                    "source": "activity",
                    "mode": "start",
                    "profile": policy.profile,
                    "policy_revision": policy.revision,
                    "lease": lease,
                    "namespace": "default",
                    "pod": "toolbox",
                    "pod_uid": "pod-uid",
                }
            )
        finally:
            if peer is not None:
                peer.close()
        records = [json.loads(value) for value in writes]
        frames = [value for value in records if value["kind"] == "frame"]
        assert len(deleted) == 1 and len(frames) == 96
        assert [decode_frame(value["data"])["upstream_dropped_total"] for value in frames] == list(
            range(96)
        )
        assert records[-1]["final"] is True and records[-1]["received"] == 96
        assert records[-1]["collector_dropped"] == 0
        assert not (directory / lease).exists()


def test_native_level_is_fixed_identity_checked_and_never_restarts_a_pod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from straightjacket_telemetry import node

    calls = []
    monkeypatch.setattr(node, "verified_identity", lambda options: ("a" * 64, "b" * 64))
    monkeypatch.setattr(node, "diagnostic_path", lambda sandbox: tmp_path / sandbox)
    monkeypatch.setattr(node, "host_command", lambda args: calls.append(args))
    options = {
        "schema_version": 1,
        "source": "runtime",
        "lease": "a" * 24,
        "mode": "level",
        "level": "debug",
    }
    node.main(options)
    assert calls == [[node.RUNSC, "--root=" + node.ROOT, "debug", "--log-level=debug", "b" * 64]]
    assert json.loads(capsys.readouterr().out)["status"] == "applied"
    for bad in ("critical", "--strace=all", "info; reboot"):
        with pytest.raises(ValueError, match="log level"):
            node.main({**options, "level": bad})
    assert len(calls) == 1


def test_attachment_acknowledgement_survives_an_initial_diagnostic_burst(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = Output()
    writes = []
    monkeypatch.setattr(os, "write", lambda fd, data: writes.append(data) or len(data))
    output.enqueue({"kind": "runtime", "sandbox": "b" * 64})
    for number in range(300):
        output.enqueue({"kind": "runtime-log", "msg": "x" * 10000, "number": number})
    output.flush()
    assert json.loads(writes[0])["kind"] == "runtime"
    assert output.dropped > 0
    assert len(output.queued) <= 128 and output.bytes <= 1_048_576


def test_ready_output_drains_a_burst_without_an_artificial_one_record_rate_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = Output()
    writes = []
    monkeypatch.setattr(os, "write", lambda fd, data: writes.append(data) or len(data))
    for number in range(128):
        output.enqueue({"kind": "runtime-log", "msg": str(number)})
    output.flush_ready()
    assert len(writes) == 128
    assert not output.pending and not output.queued and output.dropped == 0


def test_unconfigured_or_symlink_diagnostic_sinks_fail_without_restarting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from straightjacket_telemetry import node

    directory = tmp_path / "logs"
    directory.mkdir(mode=0o700)
    monkeypatch.setattr(node, "LOG_DIRECTORY", directory)
    with pytest.raises(RuntimeError, match="no automatic restart"):
        node.diagnostic_path("b" * 64)
    alias = tmp_path / "alias"
    alias.symlink_to(directory, target_is_directory=True)
    monkeypatch.setattr(node, "LOG_DIRECTORY", alias)
    with pytest.raises(RuntimeError, match="not configured"):
        node.diagnostic_path("b" * 64)


def test_runtime_helper_streams_partial_records_reports_rotation_and_cleans_up(
    tmp_path: Path,
) -> None:
    directory, logs = tmp_path / "leases", tmp_path / "logs"
    logs.mkdir(mode=0o700)
    sandbox, lease = "b" * 64, "a" * 24
    path = logs / f"sentry.{sandbox}.json"
    path.write_text(
        '{"msg":"first","level":"info","time":"2026-01-01T00:00:00Z"}\n'
        "panic: synthetic native panic output\n"
    )
    options = {
        "schema_version": 1,
        "source": "runtime",
        "mode": "start",
        "lease": lease,
        "namespace": "default",
        "pod": "toolbox",
        "pod_uid": "pod-uid",
    }
    code = (
        "import json,sys; from pathlib import Path; from straightjacket_telemetry import node;"
        f"node.DIRECTORY=Path({str(directory)!r}); node.LOG_DIRECTORY=Path({str(logs)!r});"
        "node.verified_identity=lambda options: ('a'*64,'b'*64);"
        "node.identity=node.verified_identity;"
        "node.main(json.loads(sys.argv[1]))"
    )
    process = subprocess.Popen(
        [sys.executable, "-u", "-c", code, json.dumps(options)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    assert process.stdout is not None

    def until(kind: str) -> dict:
        for _ in range(20):
            assert select.select([process.stdout], [], [], 5)[0], "Node helper stalled."
            value = json.loads(process.stdout.readline())
            if value["kind"] == kind:
                return value
        raise AssertionError("Expected telemetry kind: " + kind)

    try:
        assert until("runtime")["sandbox"] == sandbox
        assert until("runtime-log")["msg"] == "first"
        panic = until("runtime-log")
        assert panic["format"] == "unstructured" and panic["level"] is None
        assert decode_message(json.dumps(panic).encode())["msg"].startswith("panic:")
        path.write_text('{"msg":"after rotation","level":"debug",')
        path.with_suffix(".rotation").write_text('{"generation":1,"discarded_bytes":200}')
        assert until("gap")["discarded_bytes_total"] == 200
        with path.open("a") as handle:
            handle.write('"time":"2026-01-01T00:00:01Z"}\n')
        assert until("runtime-log")["msg"] == "after rotation"
    finally:
        process.terminate()
        process.wait(timeout=10)
        if process.stderr:
            errors = process.stderr.read().decode()
            assert process.returncode == 0, errors
    assert not (directory / lease).exists()
