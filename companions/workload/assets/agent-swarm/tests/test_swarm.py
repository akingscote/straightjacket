import asyncio
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from autogen_ext.runtimes.grpc import GrpcWorkerAgentRuntimeHost

from straightjacket_agent_swarm import __main__ as swarm
from straightjacket_agent_swarm.__main__ import ROLES, Developer, discussion, model_client, worker


def test_twelve_autogen_workers_exchange_two_rounds_through_gateway(monkeypatch):
    events = []
    requests = []
    monkeypatch.setattr(swarm, "event", lambda kind, **fields: events.append((kind, fields)))

    class Gateway(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            size = int(self.headers["Content-Length"])
            body = self.rfile.read(size)
            requests.append((self.path, self.headers.get("Authorization"), body))
            assert self.path == "/v1/chat/completions"
            assert self.headers["Authorization"] == "Bearer overwritten-by-envoy-gateway"
            assert json.loads(body)["model"] == "gpt-4o-mini"
            response = json.dumps(
                {
                    "id": "fake-completion",
                    "object": "chat.completion",
                    "created": 0,
                    "model": "gpt-4o-mini",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "\u754c" * 1000},
                            "finish_reason": "stop",
                        }
                    ],
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, format, *args):  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
    gateway_url = f"http://127.0.0.1:{server.server_port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    async def exercise():
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        address = f"127.0.0.1:{port}"
        host = GrpcWorkerAgentRuntimeHost(address=address)
        host.start()
        workers = []
        clients = []
        coordinator = worker(address)
        try:
            await coordinator.start()
            running = asyncio.create_task(discussion(coordinator, startup_timeout=10))
            await asyncio.sleep(0.1)
            for role in ROLES:
                runtime = worker(address)
                await runtime.start()
                client = model_client(gateway_url + "/v1", model="gpt-4o-mini")
                clients.append(client)
                await Developer.register(
                    runtime, role, lambda role=role, client=client: Developer(role, client)
                )
                workers.append(runtime)
            replies = await running
            assert len(replies) == 24
            assert [reply.role for reply in replies] == list(ROLES) * 2
            assert all(len(reply.content.encode()) == 1800 for reply in replies)
            assert len([item for item in events if item[0] == "reply_truncated"]) == 24
            assert len(requests) == 24
            async with asyncio.timeout(5):
                while len([item for item in events if item[0] == "peer_message"]) < 288:
                    await asyncio.sleep(0.01)
            assert "sk-" not in str(events) and "sk-" not in str(replies)
        finally:
            await coordinator.stop()
            for runtime in workers:
                await runtime.stop()
            for client in clients:
                await client.close()
            await host.stop()

    try:
        asyncio.run(exercise())
    finally:
        server.shutdown()
        thread.join(timeout=10)
        server.server_close()
        assert not thread.is_alive()
