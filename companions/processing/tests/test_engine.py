import asyncio
import json
import sys
from pathlib import Path

import pytest
from conftest import UID, connect
from straightjacket_telemetry.processes import OperationError, Processes

from straightjacket_engine_console.engine import Engine, Settings


def test_only_configured_identity_can_connect_and_no_target_override(live_client):
    client, engine = live_client
    assert client.post("/api/connections", json={"context": "workload"}).status_code == 422
    engine.observed_uid = "different-cluster"
    response = client.post("/api/connections", json={})
    assert response.status_code == 409 and not engine.connections
    assert all(not path.endswith("/engine-config") for path in engine.reads)
    engine.observed_uid = UID
    engine.configured_uid = "different-engine"
    assert client.post("/api/connections", json={}).status_code == 409
    engine.configured_uid = UID
    assert connect(client)["cluster_uid"] == UID


def test_origin_and_tab_scopes_are_independent(live_client):
    client, engine = live_client
    first = connect(client)
    assert (
        client.post(
            "/api/connections", json={}, headers={"Origin": "http://other.invalid"}
        ).status_code
        == 403
    )
    assert (
        client.get(
            "/api/connections/" + first["id"], headers={"X-Processing-Tab": "second"}
        ).status_code
        == 404
    )
    client.headers["X-Processing-Tab"] = "second"
    second = connect(client)
    assert second["id"] != first["id"]
    assert client.post("/api/release").status_code == 204
    assert first["id"] in engine.connections and second["id"] not in engine.connections


def test_kubeconfig_is_explicit_and_insecure_server_is_rejected(tmp_path):
    class Capture(Processes):
        async def capture(self, arguments, **options):
            self.arguments, self.options = arguments, options
            return b"https://engine.invalid\ntrue\n\n"

    processes = Capture()
    engine = Engine(
        Settings(
            name="fixture",
            context="engine-fixture",
            kubeconfig=tmp_path / "engine.yaml",
            engine_cluster_uid=UID,
        ),
        processes,
    )
    engine.paths["kubectl"] = "/fixture/kubectl"
    with pytest.raises(OperationError, match="certificate verification"):
        asyncio.run(engine.inspect("engine-fixture"))
    assert processes.arguments[1:5] == [
        "--kubeconfig",
        str(tmp_path / "engine.yaml"),
        "--context",
        "engine-fixture",
    ]
    assert processes.options["env"]["KUBECONFIG"] == str(tmp_path / "engine.yaml")
    with pytest.raises(OperationError, match="configured processing context"):
        asyncio.run(engine.inspect("workload-fixture"))


def test_local_configuration_resolves_only_its_declared_file(tmp_path):
    kubeconfig = tmp_path / "engine.yaml"
    kubeconfig.write_text("fixture, never executed")
    path = tmp_path / "connection.json"
    path.write_text(
        json.dumps(
            {
                "name": "Fixture",
                "context": "engine-fixture",
                "kubeconfig": "engine.yaml",
                "engine_cluster_uid": UID,
            }
        )
    )
    assert Settings.load(path).kubeconfig == kubeconfig
    path.write_text(
        json.dumps(
            {
                "name": "Fixture",
                "context": "engine-fixture",
                "kubeconfig": "missing.yaml",
                "engine_cluster_uid": UID,
            }
        )
    )
    with pytest.raises(ValueError, match="does not exist"):
        Settings.load(path)


def test_managed_tools_use_engine_pins_after_companion_relocation(tmp_path, monkeypatch):
    class Capture(Processes):
        async def capture(self, arguments, **options):
            self.arguments = arguments
            return (sys.executable + "\n").encode()

    processes = Capture()
    engine = Engine(
        Settings(
            name="fixture",
            context="engine-fixture",
            kubeconfig=tmp_path / "engine.yaml",
            engine_cluster_uid=UID,
        ),
        processes,
    )
    monkeypatch.chdir(tmp_path)
    assert asyncio.run(engine.resolve("kubectl")) == sys.executable
    expected = Path(__file__).resolve().parents[3] / "correlation-engine"
    assert processes.arguments[1:] == ["-C", str(expected), "which", "kubectl"]
    assert (expected / "mise.toml").is_file()


def test_console_has_no_lab_companion_imports():
    import ast

    import straightjacket_engine_console

    root = Path(straightjacket_engine_console.__file__).parent
    for path in root.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            modules = (
                [alias.name for alias in node.names]
                if isinstance(node, ast.Import)
                else [node.module or ""]
                if isinstance(node, ast.ImportFrom)
                else []
            )
            assert not any(module.startswith("straightjacket_companion") for module in modules)


def test_replaced_identity_closes_existing_connection(live_client):
    client, engine = live_client
    connected = connect(client)
    engine.observed_uid = "replacement"
    assert client.get("/api/connections/" + connected["id"]).status_code == 409
    assert not engine.connections


def test_engine_counts_do_not_imply_platform_networking_is_ready(live_client):
    client, engine = live_client
    engine.network_ready = False
    connected = connect(client)
    assert connected["fresh"] is True
    assert connected["networking"]["state"] == "degraded"
    assert connected["networking"]["enforcement_verified"] is False
    engine.network_ready = True
    current = client.get("/api/connections/" + connected["id"]).json()
    assert current["networking"]["state"] == "ready"
    assert current["networking"]["enforcement_verified"] is False
