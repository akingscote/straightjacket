import asyncio
import base64
import json

import pytest
from straightjacket_telemetry.network_broker import Broker
from straightjacket_telemetry.network_client import Client
from straightjacket_telemetry.network_pcap import header, packet
from straightjacket_telemetry.network_store import Store
from straightjacket_telemetry.packet import SNAPLEN
from test_live import connect
from test_live import live_client as live_client

from straightjacket_companion.live import Connection, Stream, StreamInput
from straightjacket_companion.network_streams import HttpPreview, export_packets, run
from straightjacket_companion.processes import OperationError


def connection():
    return Connection("id", "owner", "dev", "synthetic", "https://synthetic.invalid", "cluster")


def record(source, event, sequence=1):
    return {
        "schema_version": 1,
        "broker_id": "broker",
        "agent_epoch": "epoch",
        "source": source,
        "sequence": sequence,
        "event": event,
    }


def test_payload_sources_require_acknowledgement_without_starting_collection(live_client):
    client, live = live_client
    target = connect(client)
    calls = len(live.processes.calls)
    for source in ("packets", "http"):
        response = client.post(
            f"/api/live/connections/{target['id']}/streams", json={"source": source}
        )
        assert response.status_code == 409
        assert "Acknowledge" in response.json()["detail"]
    assert all(
        "create" not in argv and "patch" not in argv for argv, _ in live.processes.calls[calls:]
    )


def test_broker_sources_validate_exact_pod_filters():
    with pytest.raises(ValueError, match="exact Pod"):
        StreamInput(source="dns", namespace="default", pod="agent")
    with pytest.raises(ValueError, match="Sensitive"):
        StreamInput(source="network", acknowledge_network_payloads=True)
    StreamInput(source="packets", namespace="default", pod="agent", pod_uid="uid")


def test_packet_viewer_preserves_source_position_but_bounds_payload(monkeypatch):
    class Peer:
        async def status(self):
            return {"continuous": True}

        async def events(self, source, **filters):
            yield record(
                source,
                {
                    "kind": "packet",
                    "captured_length": 600,
                    "original_length": 600,
                    "link_type": 1,
                    "timestamp_ns": "1000000000",
                    "data": base64.b64encode(b"x" * 600).decode(),
                    "direction": "egress",
                },
                42,
            )

    monkeypatch.setattr("straightjacket_companion.network_streams.client", lambda _: Peer())
    stream = Stream("stream", connection(), StreamInput(source="packets"), "")
    asyncio.run(run(None, stream))
    event = json.loads(stream.history.items[-1][1])
    assert event["collector_sequence"] == 42
    assert event["broker_id"] == "broker"
    assert "data" not in event["details"]
    assert len(event["details"]["hex_preview"].split()) == 256
    assert stream.state == "streaming"


def test_http_preview_reassembles_sensitive_body_without_a_disk_file():
    original = b"private body" * 400
    value = json.dumps(
        {"request_body": {"body": base64.b64encode(original).decode(), "end_of_stream": True}}
    ).encode()
    viewer = HttpPreview()
    result = viewer.accept(
        {
            "kind": "record-chunk",
            "capture_id": "capture",
            "trace": 1,
            "message": 1,
            "part": 0,
            "parts": 1,
            "data": base64.b64encode(value).decode(),
        }
    )
    assert result["body_bytes"] == len(original)
    assert result["preview_only"]
    assert len(result["preview"]) == 2048
    assert viewer.size == 0


def test_real_broker_to_companion_preview_and_export_preserves_full_source(tmp_path, monkeypatch):
    async def exercise():
        store = Store(tmp_path / "broker", "cluster", reserve=0)
        broker = Broker(store)
        await broker.start()
        monkeypatch.setattr(
            "straightjacket_companion.network_streams.client",
            lambda _: Client(store.directory / "broker.sock", "cluster"),
        )
        stream = Stream("stream", connection(), StreamInput(source="packets"), "")
        viewer = asyncio.create_task(run(None, stream))
        value = {
            "kind": "packet",
            "link_type": 1,
            "timestamp_ns": "1000000001",
            "captured_length": SNAPLEN,
            "original_length": SNAPLEN,
            "data": base64.b64encode(b"x" * SNAPLEN).decode(),
            "direction": "egress",
        }
        try:
            async with asyncio.timeout(5):
                while not broker.members:
                    await asyncio.sleep(0.01)
                await broker.publish("packets", value)
                while stream.state != "streaming":
                    if viewer.done():
                        viewer.result()
                    await asyncio.sleep(0.01)
            received = json.loads(stream.history.items[-1][1])
            assert received["broker_id"] == store.broker_id
            assert len(received["details"]["hex_preview"].split()) == 256
            data, metadata = await export_packets(connection())
            assert data == header() + packet(value)
            assert metadata["X-Capture-Scope"] == "retained-window-not-lossless"
            assert len(broker.members) == 1
            viewer.cancel()
            await asyncio.gather(viewer, return_exceptions=True)
            assert not broker.members
            await broker.publish("packets", value)
            assert store.status("packets")["sequence"] == 3
        finally:
            viewer.cancel()
            await asyncio.gather(viewer, return_exceptions=True)
            await broker.close()
            store.close()

    asyncio.run(exercise())


@pytest.mark.parametrize("gap", [False, True])
def test_retained_packet_export_releases_only_subscription(monkeypatch, gap):
    class Peer:
        def __init__(self):
            self.released = False

        async def status(self):
            return {"sources": {"packets": {"sequence": 3, "retained": 1}}}

        async def request(self, operation, **fields):
            if operation == "subscribe":
                assert fields["after"] == 2
                return {"member": "subscription"}
            if operation == "release":
                self.released = True
                return {}
            assert operation == "read"
            return {
                "gap": {"first": 3, "last": 3} if gap else None,
                "cursor": 3,
                "records": [
                    record(
                        "packets",
                        {
                            "kind": "packet",
                            "link_type": 1,
                            "captured_length": 14,
                            "original_length": 14,
                            "timestamp_ns": "1000000001",
                            "data": base64.b64encode(bytes(14)).decode(),
                        },
                        3,
                    )
                ],
            }

    peer = Peer()
    monkeypatch.setattr("straightjacket_companion.network_streams.client", lambda _: peer)
    if gap:
        with pytest.raises(OperationError, match="expired"):
            asyncio.run(export_packets(connection()))
    else:
        data, headers = asyncio.run(export_packets(connection()))
        assert len(data) == 24 + 16 + 14
        assert headers["X-Capture-Scope"] == "retained-window-not-lossless"
    assert peer.released
