import asyncio
import ssl
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx
import pytest
from conftest import connect
from straightjacket_telemetry.processes import OperationError
from test_processing import FixtureLive, connection

from straightjacket_engine_console.engine import Engine
from straightjacket_engine_console.processing_interfaces import ProcessingInterfaces


class InterfaceLive(FixtureLive):
    def __init__(self):
        super().__init__()
        self.connections = {}
        self.readers = []

    def get(self, identifier, owner):
        selected = self.connections.get(identifier)
        if selected is None or selected.owner != owner:
            raise OperationError("Connection closed.", 404)
        return selected

    @asynccontextmanager
    async def spawn(self, arguments, **options):
        self.commands.append(arguments)
        assert arguments[-5:-1] == [
            "port-forward",
            "--address",
            "127.0.0.1",
            "service/grafana" if arguments[-1] == ":3000" else "service/flink-rest",
        ]
        assert options["env"]["KUBECTL_PORT_FORWARD_WEBSOCKETS"] == "false"
        reader = asyncio.StreamReader()
        reader.feed_data(f"Forwarding from 127.0.0.1:51234 -> {arguments[-1][1:]}\n".encode())
        self.readers.append(reader)
        self.open = True
        try:
            yield SimpleNamespace(process=SimpleNamespace(stdout=reader))
        finally:
            self.open, self.closed = False, True


def clients(monkeypatch, handler):
    original = httpx.AsyncClient
    trust = ssl.create_default_context()
    monkeypatch.setattr(ssl, "create_default_context", lambda **kwargs: trust)

    def client(**kwargs):
        assert kwargs["verify"] is trust and trust.check_hostname
        assert kwargs["trust_env"] is False
        assert kwargs["follow_redirects"] is False
        assert "headers" not in kwargs
        return original(**kwargs, transport=httpx.MockTransport(handler))

    monkeypatch.setattr(httpx, "AsyncClient", client)


@pytest.mark.parametrize("service", ["grafana", "flink"])
def test_fixed_interface_checks_identity_readiness_and_closes_with_connection(monkeypatch, service):
    live = InterfaceLive()

    def respond(request):
        assert request.url.path == ("/api/health" if service == "grafana" else "/overview")
        assert request.url.scheme == ("https" if service == "grafana" else "http")
        return httpx.Response(200, json={"database": "ok", "taskmanagers": 1})

    clients(monkeypatch, respond)

    async def run():
        selected = connection()
        live.connections[selected.id] = selected
        result = await ProcessingInterfaces(live).connect(selected, service)
        assert result["state"] == "connected" and live.open
        assert result["public_ca"] == ("fixture-public-ca" if service == "grafana" else None)
        assert live.identities == 2
        assert not any("token" in call for call in live.commands)
        await Engine.disconnect(live, selected)
        assert live.closed and not live.open and not selected.processing_interfaces

    asyncio.run(run())


@pytest.mark.parametrize("failure", ["wrong-cluster", "unhealthy", "tls"])
def test_failed_interface_never_publishes_a_link_and_cleans_up(monkeypatch, failure):
    live = InterfaceLive()
    if failure == "wrong-cluster":
        live.uid = "different-engine"

    def respond(request):
        if failure == "tls":
            raise httpx.ConnectError("untrusted certificate", request=request)
        return httpx.Response(200, json={"database": "failed"})

    clients(monkeypatch, respond)

    async def run():
        selected = connection()
        live.connections[selected.id] = selected
        with pytest.raises(OperationError):
            await ProcessingInterfaces(live).connect(selected, "grafana")
        assert selected.processing_interfaces["grafana"].snapshot()["url"] is None
        assert not live.open
        if failure == "wrong-cluster":
            assert not live.commands

    asyncio.run(run())


def test_expiry_and_stale_disconnect_do_not_close_a_replacement(monkeypatch):
    live = InterfaceLive()
    clients(monkeypatch, lambda _: httpx.Response(200, json={"taskmanagers": 1}))
    monkeypatch.setattr("straightjacket_engine_console.processing_interfaces.LIFETIME", 0.05)

    async def run():
        selected = connection()
        live.connections[selected.id] = selected
        interfaces = ProcessingInterfaces(live)
        first = await interfaces.connect(selected, "flink")
        second = await interfaces.connect(selected, "flink")
        assert first["id"] != second["id"]
        await interfaces.disconnect(selected, "flink", first["id"])
        current = selected.processing_interfaces["flink"]
        assert current.state == "connected"
        await current.task
        assert current.state == "closed" and "expired" in current.message
        assert current.snapshot()["url"] is None and not live.open

    asyncio.run(run())


def test_cancelled_startup_closes_its_process(monkeypatch):
    live = InterfaceLive()

    async def run():
        entered = asyncio.Event()

        async def respond(request):
            entered.set()
            await asyncio.Event().wait()

        clients(monkeypatch, respond)
        selected = connection()
        live.connections[selected.id] = selected
        task = asyncio.create_task(ProcessingInterfaces(live).connect(selected, "grafana"))
        await entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert live.closed and not live.open

    asyncio.run(run())


def test_tunnel_exit_is_visible_and_clears_the_url(monkeypatch):
    live = InterfaceLive()
    clients(monkeypatch, lambda _: httpx.Response(200, json={"taskmanagers": 1}))

    async def run():
        selected = connection()
        live.connections[selected.id] = selected
        await ProcessingInterfaces(live).connect(selected, "flink")
        live.readers[-1].feed_eof()
        current = selected.processing_interfaces["flink"]
        await current.task
        assert current.state == "error" and "closed" in current.message
        assert current.snapshot()["url"] is None and not live.open

    asyncio.run(run())


def test_changed_identity_closes_an_open_tunnel_without_retry(monkeypatch):
    live = InterfaceLive()
    clients(monkeypatch, lambda _: httpx.Response(200, json={"taskmanagers": 1}))
    monkeypatch.setattr("straightjacket_engine_console.processing_interfaces.IDENTITY_INTERVAL", 0)

    async def run():
        selected = connection()
        live.connections[selected.id] = selected
        await ProcessingInterfaces(live).connect(selected, "flink")
        checks = []

        async def changed(_selected):
            checks.append(True)
            raise OperationError("Cluster identity changed.", 409)

        live.check_identity = changed
        live.readers[-1].feed_data(b"Handling connection\n")
        current = selected.processing_interfaces["flink"]
        await current.task
        assert current.state == "error" and "identity changed" in current.message
        assert checks == [True] and not live.open and current.snapshot()["url"] is None

    asyncio.run(run())


def test_interface_route_requires_fixed_service_owner_origin_and_acknowledgements(
    live_client,
    monkeypatch,
):
    client, _live = live_client
    current = connect(client)
    path = "/api/connections/" + current["id"] + "/processing/interfaces/"
    calls = []

    async def start(_self, selected, service):
        calls.append((selected.id, service))
        return {"state": "connected"}

    monkeypatch.setattr(ProcessingInterfaces, "connect", start)
    body = {"acknowledge_loopback": True}
    assert client.post(path + "flink", json=body).status_code == 422
    assert (
        client.post(path + "grafana", json={**body, "url": "http://other.invalid"}).status_code
        == 422
    )
    assert client.post(path + "unknown", json=body).status_code == 422
    assert (
        client.post(
            path + "grafana", json=body, headers={"Origin": "https://other.invalid"}
        ).status_code
        == 403
    )
    assert (
        client.post(
            path + "grafana", json=body, headers={"X-Processing-Tab": "another-tab"}
        ).status_code
        == 404
    )
    assert not calls
    assert client.post(path + "grafana", json=body).is_success
    assert client.post(path + "flink", json={**body, "acknowledge_admin": True}).is_success
    assert calls == [(current["id"], "grafana"), (current["id"], "flink")]
