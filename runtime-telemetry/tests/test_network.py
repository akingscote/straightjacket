import asyncio
import base64
import json
import signal
import struct
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from straightjacket_telemetry.network_broker import Broker
from straightjacket_telemetry.network_client import Client, NetworkError
from straightjacket_telemetry.network_pcap import header, packet
from straightjacket_telemetry.network_sources import (
    Controllers,
    Inventory,
    Toolchain,
    observation,
    relay,
)
from straightjacket_telemetry.network_store import Store
from straightjacket_telemetry.packet import SNAPLEN


def test_standalone_collectors_never_read_companion_tool_configuration(monkeypatch):
    from straightjacket_telemetry.http_source import _Tools

    original = Path.read_text

    def owned_read(path, *args, **kwargs):
        assert "companion" not in path.parts
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", owned_read)
    tools = Toolchain()
    _Tools(tools.resolve)


def test_durable_source_sequences_and_explicit_evicted_range(tmp_path):
    directory = tmp_path / "replay"
    store = Store(directory, "cluster", record_limit=2, reserve=0)
    identity = store.broker_id
    for i in range(4):
        store.append("dns", {"kind": "dns", "query": f"{i}.example"}, "epoch")
    store.append("network", {"kind": "flow"}, "epoch")
    store.close()
    store = Store(directory, "cluster", record_limit=2, reserve=0)
    assert store.broker_id == identity
    batch = store.read("dns", 0)
    assert batch["gap"] == {"first": 1, "last": 2}
    assert [r["sequence"] for r in batch["records"]] == [3, 4]
    assert store.read("network", 0)["gap"] is None
    assert store.append("dns", {"kind": "dns"}, "new-epoch")["sequence"] == 5
    store.close()
    with pytest.raises(ValueError, match="another cluster"):
        Store(directory, "replacement")


def test_disk_failure_does_not_advance_committed_cursor(tmp_path, monkeypatch):
    store = Store(tmp_path / "replay", "cluster", reserve=1024)
    from collections import namedtuple

    usage = namedtuple("Usage", "total used free")
    monkeypatch.setattr(
        "straightjacket_telemetry.network_store.shutil.disk_usage",
        lambda _: usage(4096, 4096, 0),
    )
    with pytest.raises(OSError, match="reserve"):
        store.append("packets", {"kind": "packet"}, "epoch")
    assert store.status("packets")["sequence"] == 0
    store.close()


def test_private_replay_paths_reject_shared_directories_and_symlinks(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o755)
    with pytest.raises(ValueError, match="0700"):
        Store(shared, "cluster")
    link = tmp_path / "link"
    link.symlink_to(shared)
    with pytest.raises(ValueError, match="symbolic"):
        Store(link, "cluster")


def test_independent_consumers_share_committed_events_and_release_does_not_stop(tmp_path):
    async def run():
        store = Store(tmp_path / "broker", "cluster", reserve=0)
        broker = Broker(store)
        await broker.start()
        path = store.directory / "broker.sock"
        a, b = Client(path, "cluster"), Client(path, "cluster")
        try:
            first = await a.request("subscribe", source="dns", after=0)
            second = await b.request("subscribe", source="dns", after=0)
            await broker.publish("dns", {"kind": "dns", "query": "blocked.example"})
            batch_a = await a.request("read", member=first["member"], after=0)
            batch_b = await b.request("read", member=second["member"], after=0)
            assert batch_a["records"] == batch_b["records"]
            result = await a.request("release", member=first["member"])
            assert result["collection_continues"]
            await broker.publish("dns", {"kind": "dns", "query": "after-companion-closed.example"})
            batch_b = await b.request("read", member=second["member"], after=batch_b["cursor"])
            assert batch_b["records"][0]["event"]["query"] == "after-companion-closed.example"
            assert (await b.status())["consumers"] == 1
            with pytest.raises(NetworkError, match="identity"):
                await Client(path, "wrong-cluster").status()
        finally:
            await broker.close()
            store.close()

    asyncio.run(run())


def test_disabled_source_refuses_subscription_instead_of_waiting_forever(tmp_path):
    async def exercise():
        store = Store(tmp_path / "broker", "cluster", reserve=0)
        broker = Broker(store)
        await broker.start()
        try:
            await broker.publish("http", {"kind": "coverage", "state": "disabled"})
            peer = Client(store.directory / "broker.sock", "cluster")
            with pytest.raises(NetworkError, match="disabled"):
                await peer.request("subscribe", source="http")
            assert not broker.members
        finally:
            await broker.close()
            store.close()

    asyncio.run(exercise())


def test_separate_process_can_read_without_companion(tmp_path):
    async def run():
        store = Store(tmp_path / "broker", "cluster", reserve=0)
        broker = Broker(store)
        await broker.start()
        try:
            code = (
                "import asyncio,json,sys; from pathlib import Path; "
                "from straightjacket_telemetry.network_client import Client; "
                "print(json.dumps(asyncio.run(Client(Path(sys.argv[1]),'cluster').status())))"
            )
            child = await asyncio.create_subprocess_exec(
                sys.executable,
                "-c",
                code,
                str(store.directory / "broker.sock"),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            output, error = await asyncio.wait_for(child.communicate(), 10)
            assert child.returncode == 0, error.decode()
            assert json.loads(output)["continuous"] is True
        finally:
            await broker.close()
            store.close()

    asyncio.run(run())


@pytest.mark.parametrize("termination", [signal.SIGINT, signal.SIGTERM])
def test_broker_sdk_and_cli_end_to_end_replay_restart_and_pcap_export(tmp_path, termination):
    async def run():
        directory = tmp_path / "broker"
        store = Store(directory, "cluster", reserve=0)
        broker = Broker(store)
        await broker.start()
        identity = store.broker_id
        path = directory / "broker.sock"
        payload = bytes(range(256)) * (SNAPLEN // 256)
        packet_event = {
            "kind": "packet",
            "link_type": 1,
            "timestamp_ns": "1000000007",
            "data": base64.b64encode(payload).decode(),
            "captured_length": len(payload),
            "original_length": len(payload),
        }
        child = None
        readers = []
        try:
            await broker.publish("network", observation("network", flow(), inventory()))
            await broker.publish("dns", observation("dns", flow(), inventory()))
            await broker.publish(
                "http",
                {
                    "kind": "record-chunk",
                    "capture_id": "http-fixture",
                    "trace": 1,
                    "message": 1,
                    "part": 0,
                    "parts": 1,
                    "data": base64.b64encode(b'{"request_body":{"body":"aGk="}}').decode(),
                },
            )
            await broker.publish("packets", packet_event)
            assert not broker.members
            for _ in range(2):
                reader = Client(path, "cluster", identity).events(
                    "dns", after=1, namespace="kube-lookalike", pod_uid="pod-uid"
                )
                readers.append(reader)
            records = await asyncio.wait_for(
                asyncio.gather(*(anext(reader) for reader in readers)), 5
            )
            assert records[0] == records[1]
            assert records[0]["event"]["details"]["dns"]["query"] == "denied.example."
            child = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "straightjacket_telemetry.network_cli",
                "follow",
                "--socket",
                str(path),
                "--cluster-uid",
                "cluster",
                "--broker-id",
                identity,
                "--source",
                "dns",
                "--after",
                "1",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            line = await asyncio.wait_for(child.stdout.readline(), 10)
            assert json.loads(line) == records[0]
            child.send_signal(termination)
            _, errors = await asyncio.wait_for(child.communicate(), 10)
            assert child.returncode == (143 if termination == signal.SIGTERM else 0), (
                errors.decode()
            )
            child = None
            await asyncio.gather(*(reader.aclose() for reader in readers))
            readers.clear()
            assert not broker.members
            await broker.publish("dns", observation("dns", flow(), inventory()))
            await broker.close()
            store.close()
            store = Store(directory, "cluster", reserve=0)
            broker = Broker(store)
            await broker.start()
            assert store.broker_id == identity
            reader = Client(path, "cluster", identity).events("dns", after=2)
            readers.append(reader)
            replayed = await asyncio.wait_for(anext(reader), 5)
            assert replayed["sequence"] == 3 and replayed["event"]["kind"] == "dns"
            destination = tmp_path / "retained.pcap"
            metadata = tmp_path / "retained.metadata.jsonl"
            child = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "straightjacket_telemetry.network_cli",
                "export-pcap",
                "--socket",
                str(path),
                "--cluster-uid",
                "cluster",
                "--broker-id",
                identity,
                "--after",
                "1",
                "--through",
                "2",
                "--output",
                str(destination),
                "--metadata-output",
                str(metadata),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            output, errors = await asyncio.wait_for(child.communicate(), 10)
            assert child.returncode == 0, errors.decode()
            child = None
            assert json.loads(output)["broker_id"] == identity
            assert destination.read_bytes() == header() + packet(packet_event)
            assert destination.stat().st_mode & 0o777 == 0o600
            provenance = [json.loads(line) for line in metadata.read_text().splitlines()]
            assert provenance[0]["broker_id"] == identity
            assert provenance[0]["capture_scope"] == "sandbox-network-namespaces"
            assert provenance[1]["pcap_packet"] == 1
            assert "data" not in provenance[1]["event"]
            assert provenance[-1]["kind"] == "pcap-export-end"
            assert metadata.stat().st_mode & 0o777 == 0o600
            assert not destination.with_suffix(".pcap.partial").exists()
            status = await Client(path, "cluster", identity).status()
            assert all(
                status["sources"][name]["retained"] >= 3
                for name in ("network", "dns", "http", "packets")
            )
        finally:
            if child is not None and child.returncode is None:
                child.terminate()
                await asyncio.wait_for(child.communicate(), 10)
            await asyncio.gather(*(reader.aclose() for reader in readers))
            await broker.close()
            store.close()

    asyncio.run(run())


def test_network_serve_checks_expected_cluster_before_creating_a_broker(tmp_path, monkeypatch):
    from straightjacket_telemetry import network_cli

    class Kube:
        def __init__(self, binary, context, kubeconfig, server):
            assert (binary, context, kubeconfig, server) == (
                "kubectl",
                "explicit",
                "/private/kubeconfig",
                "https://expected.example",
            )
            self.cluster_uid = "replacement"

        async def connect(self):
            pass

    class Tools:
        async def resolve(self, name):
            assert name == "kubectl"
            return "kubectl"

    monkeypatch.setattr(network_cli, "Kubernetes", Kube)
    monkeypatch.setattr(network_cli, "Toolchain", Tools)
    directory = tmp_path / "must-not-exist"
    args = SimpleNamespace(
        context="explicit",
        kubeconfig="/private/kubeconfig",
        server="https://expected.example",
        cluster_uid="expected",
        sources=["network"],
        acknowledge_sensitive_collection=True,
        acknowledge_loopback=True,
        directory=directory,
        retention_mib=1,
    )
    with pytest.raises(ValueError, match="pinned identity"):
        asyncio.run(network_cli.serve(args))
    assert not directory.exists()


def test_slow_consumer_has_own_gap_not_global_data_loss(tmp_path):
    async def run():
        store = Store(tmp_path / "broker", "cluster", record_limit=2, reserve=0)
        broker = Broker(store)
        await broker.start()
        client = Client(store.directory / "broker.sock", "cluster")
        try:
            fast = await client.request("subscribe", source="network", after=1)
            slow = await client.request("subscribe", source="network", after=1)
            cursor = 1
            seen = []
            for number in range(5):
                await broker.publish("network", {"kind": "flow", "number": number})
                batch = await client.request("read", member=fast["member"], after=cursor)
                assert batch["gap"] is None
                seen.extend(r["event"]["number"] for r in batch["records"])
                cursor = batch["cursor"]
            assert seen == list(range(5))
            delayed = await client.request("read", member=slow["member"], after=1)
            assert delayed["gap"] == {"first": 2, "last": 4}
            assert [r["event"]["number"] for r in delayed["records"]] == [3, 4]
        finally:
            await broker.close()
            store.close()

    asyncio.run(run())


def inventory():
    value = Inventory(None)
    value.system = frozenset({"kube-system"})
    value.pods = {
        "pod-uid": {
            "metadata": {
                "namespace": "kube-lookalike",
                "name": "agent",
                "uid": "pod-uid",
                "creationTimestamp": "2026-11-22T00:00:00Z",
            },
            "status": {"podIPs": [{"ip": "10.0.0.2"}]},
        }
    }
    return value


def flow():
    return {
        "flow": {
            "time": "2026-11-22T01:00:00Z",
            "source": {"namespace": "kube-lookalike", "pod_name": "agent"},
            "destination": {"namespace": "kube-system", "pod_name": "dns"},
            "IP": {"source": "10.0.0.2", "destination": "10.0.0.3"},
            "verdict": "DROPPED",
            "drop_reason_desc": "Policy denied",
            "l4": {"TCP": {"destination_port": 8443}},
            "l7": {
                "type": "REQUEST",
                "dns": {"query": "denied.example.", "qtypes": ["AAAA"], "rcode": 5},
                "http": {"url": "https://private/token", "headers": {"secret": "value"}},
            },
        }
    }


def test_dns_preserves_denied_query_while_network_does_not_leak_http():
    dns = observation("dns", flow(), inventory())
    assert dns["details"]["dns"]["query"] == "denied.example."
    assert dns["details"]["verdict"] == "DROPPED"
    assert dns["targets"][0]["pod_uid"] == "pod-uid"
    network = observation("network", flow(), inventory())
    assert network["details"]["l4"]["TCP"]["destination_port"] == 8443
    assert "secret" not in json.dumps(network)
    assert "l7" not in network["details"]


def test_older_flow_does_not_inherit_replacement_pod_identity():
    message = flow()
    message["flow"]["time"] = "2026-11-21T01:00:00Z"
    assert observation("network", message, inventory())["targets"][0]["pod_uid"] is None
    message["flow"]["source"]["namespace"] = "kube-system"
    assert observation("network", message, inventory()) is None


def test_controllers_start_without_readers_and_survive_all_reader_releases(tmp_path, monkeypatch):
    async def run():
        store = Store(tmp_path / "broker", "cluster", reserve=0)
        broker = Broker(store)
        await broker.start()
        controllers = Controllers(None, broker, None, ("network", "dns"))
        controllers.inventory.pods = {
            str(i): {
                "spec": {"runtimeClassName": "gvisor", "nodeName": "node"},
                "status": {"phase": "Running"},
                "metadata": {"uid": str(i)},
            }
            for i in range(65)
        }
        started = set()
        ended = set()
        ready = asyncio.Event()

        async def refresh():
            return None

        async def source(name, target):
            started.add(name)
            if started == {"network", "dns"}:
                ready.set()
            try:
                await asyncio.Event().wait()
            finally:
                ended.add(name)

        monkeypatch.setattr(controllers.inventory, "refresh", refresh)
        monkeypatch.setattr(controllers, "supervise", source)
        job = asyncio.create_task(controllers.run())
        try:
            await asyncio.wait_for(ready.wait(), 2)
            assert not broker.members
            peer = Client(store.directory / "broker.sock", "cluster")
            for name in ("network", "dns"):
                membership = await peer.request("subscribe", source=name)
                await peer.request("release", member=membership["member"])
            assert not broker.members
            assert not ended
            assert all(not task.done() for task in controllers.children.values())
        finally:
            job.cancel()
            await asyncio.gather(job, return_exceptions=True)
            assert ended == {"network", "dns"}
            await broker.close()
            store.close()

    asyncio.run(run())


def test_source_loss_and_coverage_are_not_discarded_by_workload_filter():
    assert observation("dns", {"lost_events": {"num_events_lost": 12}}, inventory()) == {
        "kind": "upstream-loss",
        "details": {"num_events_lost": 12},
    }
    assert (
        observation("network", {"node_status": {"unavailable_nodes": ["node"]}}, inventory())[
            "kind"
        ]
        == "coverage"
    )


@pytest.mark.parametrize("cleanup_error", [False, True])
def test_cancelled_source_is_not_restarted_after_cleanup(tmp_path, monkeypatch, cleanup_error):
    async def run():
        store = Store(tmp_path / "broker", "cluster", reserve=0)
        broker = Broker(store)
        controllers = Controllers(None, broker, None, ("network",))
        entered = asyncio.Event()
        calls = 0

        async def source(*args):
            nonlocal calls
            calls += 1
            entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                if cleanup_error:
                    raise RuntimeError("cleanup failed") from None

        monkeypatch.setattr("straightjacket_telemetry.network_sources.follow_hubble", source)
        task = asyncio.create_task(controllers.supervise("network"))
        try:
            await asyncio.wait_for(entered.wait(), 1)
            task.cancel()
            done, _ = await asyncio.wait((task,), timeout=0.5)
            assert task in done, "Cancelled source restarted instead of finishing cleanup"
            if cleanup_error:
                with pytest.raises(RuntimeError, match="cleanup failed"):
                    task.result()
            else:
                assert task.cancelled()
            assert calls == 1
        finally:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            store.close()

    asyncio.run(run())


def test_packet_export_keeps_original_lengths_and_nanosecond_timestamp():
    event = {
        "kind": "packet",
        "link_type": 1,
        "timestamp_ns": "1000000007",
        "data": base64.b64encode(b"\x00" * 14).decode(),
        "captured_length": 14,
        "original_length": 20,
    }
    assert struct.unpack("<IHHIIII", header()) == (0xA1B23C4D, 2, 4, 0, 0, 262144, 1)
    encoded = packet(event)
    assert struct.unpack("<IIII", encoded[:16]) == (1, 7, 14, 20)
    assert encoded[16:] == b"\x00" * 14
    with pytest.raises(ValueError, match="lengths"):
        packet({**event, "captured_length": 13})


def test_relay_pins_context_server_and_cleans_up_its_own_tunnel(monkeypatch):
    async def run():
        released = False
        called = []

        class Kube:
            base = ["kubectl", "--context", "selected", "--server", "https://selected.invalid"]

            async def check_identity(self):
                called.append("identity")

        class Process:
            @asynccontextmanager
            async def spawn(self, argv):
                nonlocal released
                assert argv[:5] == Kube.base
                assert "--address=127.0.0.1" in argv and argv[-1] == "0:80"
                output = asyncio.StreamReader()
                output.feed_data(b"Forwarding from 127.0.0.1:41234 -> 4245\n")
                output.feed_eof()
                stderr = asyncio.create_task(asyncio.sleep(0))
                try:
                    yield SimpleNamespace(
                        process=SimpleNamespace(stdout=output),
                        stderr_done=stderr,
                        errors=bytearray(),
                    )
                finally:
                    await stderr
                    released = True

        monkeypatch.setattr(
            "straightjacket_telemetry.network_sources.Processes", lambda **_: Process()
        )
        with pytest.raises(RuntimeError, match="reader failed"):
            async with relay(Kube()) as address:
                assert address == "127.0.0.1:41234"
                assert called == ["identity"]
                raise RuntimeError("reader failed")
        assert released

    asyncio.run(run())
