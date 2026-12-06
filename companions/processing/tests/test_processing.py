import asyncio
import json
import ssl
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx
import pytest
from conftest import connect
from straightjacket_telemetry.processes import OperationError

from straightjacket_engine_console.engine import Connection
from straightjacket_engine_console.processing import Processing

TOKEN = "fixture-reader-credential-not-for-browser"
STATUS = {
    "control_enabled": False,
    "automatic_release": False,
    "judge": "deterministic-review-only-v1",
    "pipeline": {"pending": 2, "errors": 7, "pending_actions": 0},
}
TELEMETRY = {
    "control_enabled": False,
    "sources": [
        {
            "source": "activity",
            "broker_id": "fixture-journal",
            "mode": "live",
            "accepted": 12,
            "projected": 10,
            "coverage_records": 1,
            "latest_acceptance": "2026-01-01T00:00:00Z",
            "latest_projection": None,
            "unexpected_sensitive_field": "must-not-reach-browser",
        }
    ],
}


class FixtureLive:
    def __init__(self):
        self.processes = self
        self.commands = []
        self.open = False
        self.closed = False
        self.uid = "engine-test"
        self.identities = 0

    async def check_identity(self, connection):
        self.identities += 1

    async def raw(self, connection, path):
        if path.endswith("/engine-config"):
            return {
                "data": {
                    "config.json": json.dumps(
                        {
                            "engine_cluster_uid": self.uid,
                            "cluster_uid": "workload-test",
                        }
                    )
                }
            }
        assert path.endswith("/engine-ca")
        return {"data": {"ca.crt": "fixture-public-ca"}}

    async def base(self, connection, timeout):
        return ["pinned-kubectl", "--context", connection.context, "--server", connection.server]

    def environment_for(self, context):
        return {"KUBECONFIG": "isolated-fixture-kubeconfig"}

    def get(self, identifier, owner):
        assert identifier == "connection" and owner == "tab"

    async def capture(self, arguments, **options):
        self.commands.append(arguments)
        assert "--audience=straightjacket-engine" in arguments
        assert "--duration=10m" in arguments
        assert "engine-reader" in arguments
        return TOKEN.encode()

    @asynccontextmanager
    async def spawn(self, arguments, **options):
        self.commands.append(arguments)
        assert arguments[-5:] == [
            "port-forward",
            "--address",
            "127.0.0.1",
            "service/engine-operator",
            ":8443",
        ]
        assert options["env"]["KUBECTL_PORT_FORWARD_WEBSOCKETS"] == "false"
        self.open = True
        reader = asyncio.StreamReader()
        reader.feed_data(b"Forwarding from 127.0.0.1:51234 -> 8443\n")
        reader.feed_eof()
        try:
            yield SimpleNamespace(process=SimpleNamespace(stdout=reader))
        finally:
            self.open = False
            self.closed = True


def fixture_client(monkeypatch, handler):
    original = httpx.AsyncClient
    trust = ssl.create_default_context()

    def certificate(*, cadata):
        assert cadata == "fixture-public-ca"
        return trust

    def client(**kwargs):
        assert kwargs["verify"].check_hostname
        assert kwargs["verify"].verify_mode == ssl.CERT_REQUIRED
        assert kwargs["trust_env"] is False
        assert kwargs["follow_redirects"] is False
        return original(**kwargs, transport=httpx.MockTransport(handler))

    monkeypatch.setattr(
        "straightjacket_engine_console.processing.ssl.create_default_context", certificate
    )
    monkeypatch.setattr("straightjacket_engine_console.processing.httpx.AsyncClient", client)


def connection():
    return Connection("connection", "tab", "test-context", "https://test.invalid", "engine-test")


def test_snapshot_is_identity_checked_authenticated_bounded_and_sanitized(monkeypatch):
    live = FixtureLive()
    paths = []

    def respond(request):
        assert live.open
        assert request.url.host == "127.0.0.1" and request.url.port == 51234
        assert request.headers["authorization"] == "Bearer " + TOKEN
        assert request.method == "GET"
        paths.append(request.url.path)
        return httpx.Response(200, json=STATUS if request.url.path == "/v1/status" else TELEMETRY)

    fixture_client(monkeypatch, respond)
    result = asyncio.run(Processing(live).read(connection()))
    assert paths == ["/v1/status", "/v1/telemetry"]
    assert result["sources"][0]["accepted"] == 12
    assert TOKEN not in json.dumps(result) and "must-not-reach-browser" not in json.dumps(result)
    assert live.identities == 2 and live.closed and not live.open


def test_wrong_cluster_refused_before_token_or_tunnel():
    live = FixtureLive()
    live.uid = "some-other-cluster"
    with pytest.raises(OperationError, match="processing cluster"):
        asyncio.run(Processing(live).read(connection()))
    assert not live.commands


@pytest.mark.parametrize("failure", ["unauthorized", "oversized", "invalid", "counts", "tls"])
def test_read_failures_are_explicit_and_close_the_tunnel(monkeypatch, failure):
    live = FixtureLive()

    def respond(request):
        if failure == "tls":
            raise httpx.ConnectError("certificate verification failed", request=request)
        if failure == "unauthorized":
            return httpx.Response(403)
        if failure == "oversized":
            return httpx.Response(200, content=b"x" * 1_048_577)
        if failure == "invalid":
            return httpx.Response(200, json={"pipeline": "not-a-status"})
        if request.url.path == "/v1/status":
            return httpx.Response(200, json=STATUS)
        return httpx.Response(
            200,
            json={
                **TELEMETRY,
                "sources": [{**TELEMETRY["sources"][0], "projected": 13}],
            },
        )

    fixture_client(monkeypatch, respond)
    with pytest.raises(OperationError):
        asyncio.run(Processing(live).read(connection()))
    assert live.closed and not live.open


def test_cancellation_releases_the_fixed_tunnel(monkeypatch):
    live = FixtureLive()

    async def run():
        entered = asyncio.Event()

        async def respond(request):
            entered.set()
            await asyncio.Event().wait()

        fixture_client(monkeypatch, respond)
        task = asyncio.create_task(Processing(live).read(connection()))
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())
    assert live.closed and not live.open


def test_route_requires_confirmation_same_origin_and_tab_connection(live_client, monkeypatch):
    client, _live = live_client
    current = connect(client)
    path = "/api/connections/" + current["id"] + "/processing"
    calls = []

    async def read(_self, selected):
        calls.append(selected.id)
        return {"read": True}

    monkeypatch.setattr(Processing, "read", read)
    assert client.post(path, json={"acknowledge_loopback": False}).status_code == 422
    assert (
        client.post(
            path, json={"acknowledge_loopback": True, "url": "https://other.invalid"}
        ).status_code
        == 422
    )
    assert (
        client.post(
            path, json={"acknowledge_loopback": True}, headers={"Origin": "https://other.invalid"}
        ).status_code
        == 403
    )
    assert (
        client.post(
            path, json={"acknowledge_loopback": True}, headers={"X-Processing-Tab": "another-tab"}
        ).status_code
        == 404
    )
    assert not calls
    assert client.post(path, json={"acknowledge_loopback": True}).json() == {"read": True}
    assert calls == [current["id"]]
