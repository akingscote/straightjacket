import asyncio
import base64
import copy
import hashlib
import json
import signal
import socket
import struct
import sys
import threading
import time

import pytest

from straightjacket_telemetry import node_packet, node_pcap
from straightjacket_telemetry.network_pcap import Export, header, packet


def options():
    return {
        "schema_version": 1,
        "node": "node-one",
        "node_uid": "node-uid",
        "session_id": "a" * 32,
        "duration": 30,
        "max_bytes": 1_048_576,
    }


def records(value=None):
    value = value or options()
    identity = {key: value[key] for key in ("schema_version", *node_packet.IDENTITY_FIELDS)}
    identity.update(source="node-packets", capture_scope="node")
    data = struct.pack("!HHH8sH", 4, 1, 6, b"\0" * 8, 0x0800) + b"synthetic-packet"
    return [
        {
            **identity,
            "kind": "capture",
            "link_type": 113,
            "capture_point": "host-network-namespace-all-interfaces-af_packet-cooked",
            "duration": value["duration"],
            "max_packet_record_bytes": value["max_bytes"],
            "limitations": ["Retained observations, not lossless"],
        },
        {
            **identity,
            "kind": "packet",
            "link_type": 113,
            "sequence": 1,
            "data": base64.b64encode(data).decode(),
            "captured_length": len(data),
            "original_length": len(data),
            "timestamp_ns": "1000000007",
        },
        {
            **identity,
            "kind": "health",
            "final": True,
            "stop_reason": "requested",
            "error": None,
            "received": 1,
            "kernel_packets": 3,
            "kernel_socket_drops": 2,
            "collector_dropped": 0,
            "truncated_packets": 0,
            "malformed_packets": 0,
            "budget_excluded_packets": 0,
            "control_errors": 0,
        },
    ]


class Kube:
    cluster_uid = "cluster-one"
    base = ["kubectl", "--context", "fixture"]

    def __init__(self):
        annotation = {node_packet.PROTOCOL_ANNOTATION: "1"}
        self.node = {
            "metadata": {
                "name": "node-one",
                "uid": "node-uid",
                "labels": {
                    "agentpool": "workloads",
                    "kubernetes.io/os": "linux",
                    "kubernetes.io/arch": "amd64",
                    node_packet.READY_LABEL: "true",
                },
            },
            "status": {"conditions": [{"type": "Ready", "status": "True"}]},
        }
        self.daemon = {
            "kind": "DaemonSet",
            "metadata": {"uid": "daemon-uid", "generation": 1},
            "spec": {"template": {"metadata": {"annotations": annotation}}},
            "status": {
                "observedGeneration": 1,
                "desiredNumberScheduled": 1,
                "numberReady": 1,
                "numberAvailable": 1,
                "updatedNumberScheduled": 1,
            },
        }
        self.installer = {
            "metadata": {
                "name": "installer-one",
                "namespace": "straightjacket-runtime",
                "uid": "installer-uid",
                "annotations": annotation,
                "ownerReferences": [{"kind": "DaemonSet", "uid": "daemon-uid"}],
            },
            "spec": {"nodeName": "node-one", "hostNetwork": True, "hostPID": True},
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
        }

    async def check_identity(self):
        pass

    async def raw(self, path):
        if path == "/api/v1/nodes/node-one":
            return self.node
        if path.endswith("/daemonsets/gvisor-installer"):
            return self.daemon
        if "/pods?" in path:
            return {"items": [self.installer]}
        if path.endswith("/pods/installer-one"):
            return self.installer
        raise AssertionError(path)


def test_native_node_capture_options_do_not_accept_generic_host_inputs(monkeypatch):
    monkeypatch.setenv("NODE_NAME", "node-one")
    node_packet.validate_options(options(), "start")
    for changed in (
        {"node": "node-other"},
        {"session_id": "../other"},
        {"path": "/proc/1"},
        {"filter": "tcp"},
        {"interface": "eth0"},
        {"duration": True},
        {"duration": 901},
        {"max_bytes": 0},
        {"command": ["tcpdump"]},
    ):
        with pytest.raises(ValueError):
            node_packet.validate_options({**options(), **changed}, "start")


def test_node_identity_checks_the_actual_node_uid_and_scope(monkeypatch):
    kube = Kube()
    monkeypatch.setattr(node_packet, "node_metadata", lambda _: kube.node)
    node_packet.verify_node(options())
    for key, value in (("uid", "replacement"), ("deletionTimestamp", "now")):
        changed = copy.deepcopy(kube.node)
        changed["metadata"][key] = value
        monkeypatch.setattr(node_packet, "node_metadata", lambda _, changed=changed: changed)
        with pytest.raises(RuntimeError, match="identity"):
            node_packet.verify_node(options())


def test_native_stop(tmp_path, monkeypatch):
    monkeypatch.setenv("NODE_NAME", "node-one")
    monkeypatch.setattr(node_packet, "DIRECTORY", tmp_path)
    monkeypatch.setattr(node_packet, "private_directory", lambda path, **kwargs: None)
    identity = {
        key: value for key, value in options().items() if key not in {"duration", "max_bytes"}
    }
    owned = tmp_path / identity["session_id"]
    owned.mkdir(mode=0o700)
    (owned / "identity.json").write_text(json.dumps(identity))
    other = tmp_path / ("b" * 32)
    other.mkdir(mode=0o700)
    seen = []
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(owned / "control.sock"))
        server.listen(1)
        server.settimeout(3)

        def receive():
            connection, _ = server.accept()
            with connection:
                seen.append(node_packet.read_control(connection))
                time.sleep(1.1)
                connection.sendall(
                    json.dumps({"stopping": identity["session_id"]}).encode() + b"\n"
                )

        thread = threading.Thread(target=receive)
        thread.start()
        try:
            assert node_packet.stop(identity) == {"stopping": identity["session_id"]}
        finally:
            thread.join(timeout=3)
        assert seen == [identity] and other.exists()
        with pytest.raises(RuntimeError, match="identity"):
            node_packet.stop({**identity, "node_uid": "replacement"})


def test_native_control_directory_rejects_unsafe_modes_and_symlinks(tmp_path):
    unsafe = tmp_path / "unsafe"
    unsafe.mkdir()
    unsafe.chmod(0o777)
    with pytest.raises(RuntimeError, match="private"):
        node_packet.private_directory(unsafe)
    linked = tmp_path / "linked"
    linked.symlink_to(unsafe, target_is_directory=True)
    with pytest.raises(RuntimeError, match="private"):
        node_packet.private_directory(linked)


def test_cooked_capture_retains_loopback_and_interface_metadata():
    class Source:
        def recvmsg_into(self, buffers, ancillary, flags):
            buffers[0][:3] = b"abc"
            return (
                3,
                [(socket.SOL_SOCKET, 35, struct.pack("=qq", 1, 7))],
                0,
                ("lo", 0x0800, 4, 772, b"\0" * 6),
            )

    value = node_packet.cooked_record(Source(), bytearray(100))
    data = base64.b64decode(value["data"])
    assert value["link_type"] == 113 and value["interface"] == "lo"
    assert struct.unpack("!HHH8sH", data[:16])[:3] == (4, 772, 6)
    assert data[16:] == b"abc" and value["timestamp_ns"] == "1000000007"


@pytest.mark.parametrize(
    "fault",
    ["node-uid", "system-node", "old-helper", "foreign-installer", "host-network", "unready"],
)
def test_node_target_refuses_wrong_or_unready_bindings(fault):
    kube = Kube()
    if fault == "node-uid":
        kube.node["metadata"]["uid"] = "replacement"
    elif fault == "system-node":
        kube.node["metadata"]["labels"]["agentpool"] = "system"
    elif fault == "old-helper":
        kube.installer["metadata"]["annotations"] = {}
    elif fault == "foreign-installer":
        kube.installer["metadata"]["ownerReferences"] = []
    elif fault == "host-network":
        kube.installer["spec"]["hostNetwork"] = False
    else:
        kube.node["status"]["conditions"] = []
    with pytest.raises(ValueError):
        asyncio.run(node_pcap.target(kube, "node-one", "node-uid"))


@pytest.mark.parametrize("stop_mode", ["command", "foreground-signal", "lost-stop-reply"])
def test_exact_node_session_stop_finishes_and_exports_provenance(tmp_path, monkeypatch, stop_mode):
    monkeypatch.setattr(node_pcap, "directory", lambda _: tmp_path / "sessions")

    async def run():
        attached, native_stop = asyncio.Event(), asyncio.Event()
        calls = []

        async def lines(argv):
            assert argv[-3] == "/installer/telemetry_node_packet.py" and argv[-2] == "start"
            values = json.loads(argv[-1])
            emitted = records(values)
            yield json.dumps(emitted[0]).encode() + b"\n"
            attached.set()
            await native_stop.wait()
            for value in emitted[1:]:
                yield json.dumps(value).encode() + b"\n"

        async def stop(_kube, state):
            calls.append(state["session_id"])
            native_stop.set()
            if stop_mode == "lost-stop-reply":
                raise RuntimeError("The stop response was lost")

        monkeypatch.setattr(node_pcap.kubernetes, "lines", lines)
        monkeypatch.setattr(node_pcap, "request_stop", stop)
        kube = Kube()
        stopping = asyncio.Event()
        task = asyncio.create_task(node_pcap.start(kube, "node-one", "node-uid", 30, 1, stopping))
        await asyncio.wait_for(attached.wait(), 3)
        session_id = next((tmp_path / "sessions").iterdir()).name
        if stop_mode == "command":
            stopped = await node_pcap.stop_capture(kube, session_id)
        else:
            stopping.set()
            stopped = await task
        result = await task
        assert result["state"] == stopped["state"] == "completed"
        assert (await node_pcap.stop_capture(kube, session_id))["state"] == "completed"
        assert result["cleanup_confirmed"] is True and calls == [session_id]
        if stop_mode == "lost-stop-reply":
            assert result["stop_request_error"] == "The stop response was lost"
        assert result["final_health"]["kernel_socket_drops"] == 2
        destination, metadata = tmp_path / "capture.pcap", tmp_path / "capture.metadata.jsonl"
        receipt = node_pcap.export(kube.cluster_uid, session_id, destination, metadata)
        assert receipt["capture_scope"] == "node" and receipt["packets"] == 1
        assert destination.read_bytes().startswith(header(113))
        sidecar = [json.loads(line) for line in metadata.read_text().splitlines()]
        assert sidecar[0]["node_uid"] == "node-uid"
        assert sidecar[-2]["event"]["kernel_socket_drops"] == 2
        assert sidecar[-1]["pcap_sha256"] == hashlib.sha256(destination.read_bytes()).hexdigest()
        assert "data" not in sidecar[2]["event"] and sidecar[2]["pcap_packet"] == 1
        assert destination.stat().st_mode & 0o777 == 0o600

    asyncio.run(run())


def test_incomplete_node_stream_is_not_exportable(tmp_path, monkeypatch):
    monkeypatch.setattr(node_pcap, "directory", lambda _: tmp_path / "sessions")

    async def lines(argv):
        for value in records(json.loads(argv[-1]))[:-1]:
            yield json.dumps(value).encode() + b"\n"

    stopped = []

    async def stop(_kube, state):
        stopped.append(state["session_id"])

    monkeypatch.setattr(node_pcap.kubernetes, "lines", lines)
    monkeypatch.setattr(node_pcap, "request_stop", stop)
    with pytest.raises(RuntimeError, match="final health"):
        asyncio.run(node_pcap.start(Kube(), "node-one", None, 30, 1, asyncio.Event()))
    session_id = next((tmp_path / "sessions").iterdir()).name
    assert stopped == [session_id]
    with pytest.raises(ValueError, match="completed"):
        node_pcap.export("cluster-one", session_id, tmp_path / "bad.pcap", tmp_path / "bad.jsonl")
    assert (tmp_path / "sessions" / session_id / "records.jsonl.partial").exists()


def test_cancelled_preflight_never_launches_capture(tmp_path, monkeypatch):
    monkeypatch.setattr(node_pcap, "directory", lambda _: tmp_path / "sessions")

    async def run():
        entered, stopping = asyncio.Event(), asyncio.Event()

        async def target(*args, **kwargs):
            entered.set()
            await asyncio.Event().wait()

        monkeypatch.setattr(node_pcap, "target", target)
        task = asyncio.create_task(node_pcap.start(Kube(), "node-one", None, 30, 1, stopping))
        await entered.wait()
        stopping.set()
        assert (await asyncio.wait_for(task, 2))["state"] == "cancelled-before-start"
        assert not (tmp_path / "sessions").exists()

    asyncio.run(run())


def test_export_preserves_loss_refuses_mixed_links_and_leaves_partial_files(tmp_path):
    event = records()[1]
    with pytest.raises(ValueError, match="mix"):
        with Export(tmp_path / "bad.pcap", tmp_path / "bad.jsonl", {}) as output:
            output.append({"event": event})
    assert not (tmp_path / "bad.pcap").exists()
    assert (tmp_path / "bad.pcap.partial").exists()
    assert packet(event, link_type=113)[16:] == base64.b64decode(event["data"])
    with pytest.raises(ValueError, match="match"):
        packet(event)
    with pytest.raises(ValueError, match="overwrite"):
        with Export(tmp_path / "bad.pcap", None, {}) as output:
            pytest.fail("partial file overwritten")


@pytest.mark.parametrize("termination", [signal.SIGINT, signal.SIGTERM])
def test_foreground_signals_request_stop_and_confirm_final_health(tmp_path, termination):
    code = r"""
import asyncio, importlib.util, json, sys
from pathlib import Path
from straightjacket_telemetry import node_pcap
spec = importlib.util.spec_from_file_location("fixtures", sys.argv[1])
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
kube = fixtures.Kube()
async def connect():
    pass
kube.connect = connect
node_pcap.kubernetes.Kubernetes = lambda *args: kube
root = Path(sys.argv[2])
node_pcap.directory = lambda _: root / "sessions"
async def resolve(self, name):
    return "unused-fixture-kubectl"
node_pcap.Toolchain.resolve = resolve
stopped = asyncio.Event()
async def lines(argv):
    values = fixtures.records(json.loads(argv[-1]))
    yield json.dumps(values[0]).encode() + b"\n"
    await stopped.wait()
    for value in values[1:]:
        yield json.dumps(value).encode() + b"\n"
async def stop(kube, state):
    stopped.set()
node_pcap.kubernetes.lines = lines
node_pcap.request_stop = stop
sys.argv = ["node-pcap", "start", "--cluster-uid", "cluster-one",
            "--context", "fixture", "--kubeconfig", "/fixture-only",
            "--server", "https://fixture.invalid", "--node", "node-one",
            "--duration", "300", "--max-mib", "1",
            "--acknowledge-node-wide", "--acknowledge-sensitive"]
node_pcap.main()
"""

    async def run():
        child = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            code,
            __file__,
            str(tmp_path),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            assert child.stdout is not None
            first = json.loads(await asyncio.wait_for(child.stdout.readline(), 10))
            second = json.loads(await asyncio.wait_for(child.stdout.readline(), 10))
            assert first["state"] == "starting" and second["state"] == "capturing"
            child.send_signal(termination)
            output, error = await asyncio.wait_for(child.communicate(), 10)
            assert child.returncode == 0, error.decode()
            completed = json.loads(output)
            assert completed["state"] == "completed" and completed["cleanup_confirmed"]
            assert completed["session_id"] == first["session_id"]
        finally:
            if child.returncode is None:
                child.kill()
                await child.wait()

    asyncio.run(run())
