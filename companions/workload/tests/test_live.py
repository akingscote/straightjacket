import asyncio
import json
import os
import sys
import time
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from conftest import REPOSITORY
from fastapi.testclient import TestClient
from live_fakes import fake_live

from straightjacket_companion.app import create_app
from straightjacket_companion.live import (
    Connection,
    History,
    Live,
    Stream,
    StreamInput,
    inspection_metadata,
)
from straightjacket_companion.operations import Operations
from straightjacket_companion.processes import OperationError, Processes
from straightjacket_companion.store import Store


@pytest.fixture
def live_client(tmp_path: Path) -> Iterator[tuple[TestClient, Live]]:
    live = fake_live(tmp_path)
    with TestClient(
        create_app(tmp_path / "live.db", REPOSITORY, live=live),
        base_url="http://localhost",
        headers={"Origin": "http://localhost"},
    ) as client:
        yield client, live


def new_tab(client: TestClient) -> str:
    tab = str(uuid.uuid4())
    client.headers["X-Companion-Tab"] = tab
    return tab


def connect(client: TestClient) -> dict:
    target = client.post("/api/live/inspect", json={"profile": "dev"})
    assert target.status_code == 200, target.text
    result = client.post("/api/live/connections", json={"profile": "dev", **target.json()})
    assert result.status_code == 201, result.text
    return result.json()


def completed(client: TestClient, response) -> dict:
    assert response.status_code == 202, response.text
    identifier = response.json()["id"]
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        result = client.get("/api/live/jobs/" + identifier).json()
        if result["state"] != "running":
            return result
        time.sleep(0.01)
    pytest.fail("The synthetic operation did not finish.")


def test_local_access_uses_os_credentials_without_app_unlock(live_client) -> None:
    client, live = live_client
    assert client.get("/api/live/tools").status_code == 200
    assert client.post("/api/live/azure/discover").status_code == 202
    assert client.get("/api/policies").status_code == 200
    assert (
        client.post(
            "/api/live/azure/discover",
            headers={"Origin": "https://other.invalid"},
        ).status_code
        == 403
    )
    assert client.post("/api/live/unlock").status_code == 404
    new_tab(client)
    assert (
        client.get("/api/live/tools", headers={"Origin": "https://other.invalid"}).status_code
        == 403
    )
    connection = connect(client)
    client.post("/api/live/release")
    assert not live.connections
    assert client.delete("/api/live/connections/" + connection["id"]).status_code == 204
    assert client.get("/api/live/connections/" + connection["id"]).status_code == 404
    assert client.get("/api/policies").status_code == 200


def test_one_launch_mode_and_mise_is_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with TestClient(
        create_app(tmp_path / "catalog.db", REPOSITORY), base_url="http://localhost"
    ) as client:
        assert client.get("/api/live/status").json()["access"] == "trusted-localhost"
        assert client.get("/api/health").json()["access"] == "trusted-localhost"
    monkeypatch.setattr("straightjacket_companion.tools.shutil.which", lambda _: None)
    with pytest.raises(RuntimeError, match="mise is required"):
        create_app(tmp_path / "no-mise.db", REPOSITORY)


def test_history_is_byte_bounded_and_reports_expired_replay() -> None:
    history = History(count=20, byte_limit=1500)
    for index in range(10_000):
        history.append({"summary": str(index) + "x" * 100})
    assert history.size <= 1500 and len(history.items) < 20
    batch, skipped = history.batch(0)
    assert skipped == history.evicted
    assert json.loads(batch[-1][1])["summary"].startswith("9999")
    history.append({"summary": "x" * 100_000})
    assert history.oversized == 1 and history.sequence == 10_000

    async def replay() -> bytes:
        live = fake_live(Path("/unused-test-path"))
        connection = Connection(
            "test", "owner", "dev", "synthetic", "https://synthetic.invalid", "uid"
        )
        stream = Stream(
            "stream",
            connection,
            StreamInput(source="nodes"),
            "copy-only",
            history=history,
            state="stopped",
        )
        return b"".join([part async for part in live.events(stream, 0)])

    output = asyncio.run(replay())
    assert b"event: gap" in output and b'"skipped":' in output
    assert b"9999" in output


def test_log_severity_and_record_detail_are_independent_and_keep_unclassified_lines() -> None:
    connection = Connection("test", "owner", "dev", "synthetic", "https://synthetic.invalid", "uid")
    stream = Stream(
        "logs",
        connection,
        StreamInput(source="admission", minimum_severity="error", detail="summary"),
        "command",
    )
    stream.emit("log", '{"level":"debug","message":"too detailed"}', {"pod": "controller"})
    stream.emit("log", "level=fatal controller failed", {"pod": "controller", "extra": "omit"})
    stream.emit("log", "unstructured application message", {"pod": "controller"})
    stream.emit("log", '{"message":"level=debug is a setting, not this event severity"}', {})
    records = [json.loads(value) for _, value in stream.history.items]
    assert stream.history.filtered == 1
    assert stream.history.unclassified == 2
    assert [item["details"]["severity"] for item in records] == [
        "critical",
        "unclassified",
        "unclassified",
    ]
    assert "extra" not in records[0]["details"]
    with pytest.raises(ValueError, match="only for application/admission"):
        StreamInput(source="flows", minimum_severity="error")


def test_process_io_bounds_oversized_lines_stderr_and_capture() -> None:
    async def exercise() -> None:
        processes = Processes()
        script = (
            "import sys; sys.stderr.write('e'*200000); "
            "sys.stdout.write('x'*100000+'\\n{\"ok\":true}\\n')"
        )
        lines = [line async for line in processes.lines([sys.executable, "-c", script], timeout=5)]
        assert lines == [None, b'{"ok":true}']
        with pytest.raises(OperationError, match="byte limit"):
            await processes.capture([sys.executable, "-c", "print('x'*10000)"], limit=500)
        assert not processes.active
        with pytest.raises(OperationError, match="timed out"):
            await processes.capture(
                [sys.executable, "-c", "import time; time.sleep(20)"], timeout=0.1
            )
        assert not processes.active

    asyncio.run(exercise())


def test_cancelling_a_stream_reaps_its_owned_process() -> None:
    async def exercise() -> None:
        processes = Processes()
        iterator = processes.lines(
            [sys.executable, "-c", "import time; print('ready', flush=True); time.sleep(30)"]
        )
        try:
            assert await anext(iterator) == b"ready"
            pid = next(iter(processes.active)).pid
            waiting = asyncio.create_task(anext(iterator))
            await asyncio.sleep(0.02)
            waiting.cancel()
            await asyncio.gather(waiting, return_exceptions=True)
            assert not processes.active
            with pytest.raises(ProcessLookupError):
                os.kill(pid, 0)
        finally:
            await iterator.aclose()
            await processes.close()

    asyncio.run(exercise())


def test_repeated_cancellation_cannot_interrupt_process_cleanup() -> None:
    async def exercise() -> None:
        processes = Processes(limit=1)
        script = (
            "import signal,time,sys; "
            "signal.signal(signal.SIGTERM, lambda *_: (time.sleep(.2), sys.exit(0))); "
            "print('ready', flush=True); time.sleep(30)"
        )
        iterator = processes.lines([sys.executable, "-c", script])
        try:
            assert await anext(iterator) == b"ready"
            waiting = asyncio.create_task(anext(iterator))
            await asyncio.sleep(0.01)
            waiting.cancel()
            await asyncio.sleep(0.02)
            waiting.cancel()
            await asyncio.gather(waiting, return_exceptions=True)
            assert not processes.active
            assert (
                await processes.capture([sys.executable, "-c", "print('slot released')"])
                == b"slot released\n"
            )
        finally:
            await iterator.aclose()
            await processes.close()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "source",
    [
        "nodes",
        "logs",
        "flows",
        "inspection",
        "tetragon",
        "kyverno",
        "admission",
        "events",
        "metrics",
    ],
)
def test_fixed_sources_stream_and_stop_without_exposing_sensitive_flow_fields(
    live_client, source: str
) -> None:
    client, live = live_client
    new_tab(client)
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"]
    value = {"source": source}
    if source in ("flows", "inspection"):
        assert client.post(path + "/streams", json=value).status_code == 409
        value["acknowledge_loopback"] = True
    if source == "inspection":
        value.update(namespace="workloads", pod="demo-pod", verdict="FORWARDED")
    if source == "logs":
        value.update(namespace="workloads", pod="demo-pod", pod_uid="demo-pod-uid", container="app")
    result = client.post(path + "/streams", json=value)
    assert result.status_code == 201, result.text
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        snapshot = client.get(path).json()["stream"]
        if snapshot["counters"]["received"] > 0:
            break
        time.sleep(0.02)
    else:
        pytest.fail(str(snapshot))
    stream = live.connections[connection["id"]].stream
    records = b"".join(value for _, value in stream.history.items)
    assert b"fixture-sensitive-marker" not in records
    if source == "tetragon":
        hits = [
            e
            for _, data in stream.history.items
            if (e := json.loads(data))["kind"] == "host_canary_access"
        ]
        assert len(hits) == 1
        assert hits[0]["details"]["path"] == "/etc/containerd/registry-auth.json.bak"
        assert hits[0]["details"]["operation"] == "open"
        assert hits[0]["details"]["node"] == "workload-one"
    if source == "kyverno":
        native = {
            (document["kind"], document["metadata"]["name"])
            for values in live.processes.scope_policies.values()
            for document in values
            if document["kind"].startswith("ValidatingAdmission")
        }
        observed = {
            (record["details"]["kind"], record["details"]["name"])
            for _, data in stream.history.items
            for record in [json.loads(data)]
            if record["kind"] == "policy"
            and record["details"]["kind"].startswith("ValidatingAdmission")
        }
        assert observed == native
        assert b"Deny" in records
        assert b"GeneratingPolicy" in records
        assert b"ValidatingAdmissionPolicyBinding" in records
    if source == "flows":
        assert b"upstream-loss" in records and b"flow-one" in records
    if source == "inspection":
        events = [json.loads(data) for _, data in stream.history.items]
        http = [e for e in events if e["kind"] == "http-inspection"]
        assert len(http) == 2 and http[0]["details"]["http"]["status_code"] is None
        assert http[1]["details"]["http"]["status_code"] == 200
        assert http[1]["details"]["http"]["latency_ms"] == 12.34
        assert http[1]["details"]["node"] == "workload-one"
        assert http[1]["details"]["http"]["scheme"] == "https"
        assert "not reported" in http[1]["details"]["http"]["tls_handshake"]
        assert "--protocol http" in result.json()["command"]
        assert "--pod workloads/demo-pod" in result.json()["command"]
        assert "may expose URLs/headers" in result.json()["command"]
        assert all(e["source"] == "inspection" and e["schema_version"] == 1 for e in events)
    if source == "logs":
        assert b"synthetic container" in records
    assert "mise" in result.json()["command"]
    assert "straightjacket-dev" in result.json()["command"]
    stopped = client.delete(path + "/streams/" + result.json()["id"])
    assert stopped.status_code == 204
    assert not live.processes.following
    assert client.get(path).json()["stream"]["state"] == "stopped"


def test_http_projection_handles_plain_http_without_claiming_tls() -> None:
    projected = inspection_metadata(
        {
            "l7": {
                "type": "REQUEST",
                "http": {
                    "method": "GET",
                    "protocol": "HTTP/1.1",
                    "url": "http://user:password@example.invalid/secret?token=secret#secret",
                    "headers": [{"key": "Cookie", "value": "secret"}],
                },
            },
            "Summary": "secret",
        }
    )
    assert projected["host"] == "example.invalid" and projected["scheme"] == "http"
    assert projected["latency_ms"] is None and projected["status_code"] is None
    assert "secret" not in json.dumps(projected) and "password" not in json.dumps(projected)
    assert projected["tls_handshake"] == "not reported by this HTTP event"


@pytest.mark.parametrize(
    "layer",
    [
        None,
        {"http": []},
        {"http": {"method": {}}},
        {"http": {"protocol": "secret"}},
        {"http": {"code": False}},
        {"http": {"code": 900}},
        {"http": {}, "latency_ns": "-1"},
        {"http": {}, "latency_ns": "9" * 100},
        {"http": {"url": "https://[broken"}},
    ],
)
def test_malformed_http_metadata_is_rejected_without_raw_payload_errors(layer) -> None:
    with pytest.raises(ValueError):
        inspection_metadata({"l7": layer})


def test_stream_replacement_and_identity_changes_never_retarget_silently(live_client) -> None:
    client, live = live_client
    new_tab(client)
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"]
    first = client.post(path + "/streams", json={"source": "nodes"}).json()
    previous = live.connections[connection["id"]].stream
    second = client.post(path + "/streams", json={"source": "kyverno"}).json()
    assert previous.history.size == 0
    assert client.delete(path + "/streams/" + first["id"]).status_code == 204
    assert client.get(path).json()["stream"]["id"] == second["id"]
    live.processes.server = "https://changed.invalid"
    assert client.post(path + "/streams", json={"source": "nodes"}).status_code == 409
    live.processes.server = connection["server"]
    live.processes.cluster_uid = "replacement-cluster"
    assert client.post(path + "/streams", json={"source": "nodes"}).status_code == 409
    assert (
        client.post(path + "/streams", json={"source": "shell", "command": "anything"}).status_code
        == 422
    )


def test_live_targets_accept_pod_subdomains_but_reject_ignored_filters(live_client) -> None:
    client, _ = live_client
    new_tab(client)
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"]
    pod = "a" * 100 + ".worker"
    recipe = client.post(
        path + "/recipe",
        json={
            "source": "logs",
            "namespace": "workloads",
            "pod": pod,
            "container": "app",
            "pod_uid": "synthetic-uid",
        },
    )
    assert recipe.status_code == 200 and pod in recipe.json()["command"]
    for invalid in (
        {"source": "nodes", "namespace": "workloads"},
        {"source": "flows", "pod_uid": "would-be-ignored"},
        {"source": "tetragon", "container": "would-be-ignored"},
    ):
        assert client.post(path + "/streams", json=invalid).status_code == 422


def test_resource_browser_returns_container_state_without_environment_values(live_client) -> None:
    client, _ = live_client
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"]
    response = client.get(path + "/pods")
    assert response.status_code == 200, response.text
    pod = response.json()[0]
    assert pod["namespace"] == "workloads"
    assert pod["containers"] == ["app", "prepare"]
    assert pod["container_details"][1]["kind"] == "init"
    assert "fixture-sensitive-env" not in response.text
    detail = client.get(path + "/pods/workloads/demo-pod", params={"uid": pod["uid"]})
    assert detail.status_code == 200, detail.text
    assert detail.json()["container_details"][1]["state"]["terminated"]["exitCode"] == 0
    logs = client.get(
        path + "/pods/workloads/demo-pod/logs",
        params={
            "uid": pod["uid"],
            "container": "prepare",
            "previous": True,
        },
    )
    assert logs.status_code == 200 and "synthetic recent" in logs.json()["text"]
    assert (
        client.get(path + "/pods/workloads/demo-pod", params={"uid": "old-uid"}).status_code == 409
    )
    assert (
        client.get(
            path + "/pods/workloads/demo-pod/logs",
            params={
                "uid": pod["uid"],
                "container": "missing",
            },
        ).status_code
        == 409
    )


def test_watch_expiry_rebuilds_snapshot_and_replay_stays_bounded(live_client) -> None:
    client, live = live_client
    new_tab(client)
    live.processes.watch_expired = True
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"]
    client.post(path + "/streams", json={"source": "nodes"})
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        snapshot = client.get(path).json()["stream"]
        if snapshot["counters"]["received"] >= 5:
            break
        time.sleep(0.02)
    assert snapshot["counters"]["received"] >= 5
    stream = live.connections[connection["id"]].stream
    assert any(json.loads(value)["kind"] == "gap" for _, value in stream.history.items)
    client.delete(path + "/streams")
    response = client.get(path + "/streams/" + stream.id)
    assert response.status_code == 200 and response.headers["content-type"].startswith(
        "text/event-stream"
    )
    assert "event: state" in response.text
    assert live.readers == 0


def test_viewer_limit_includes_retired_streams_and_release_is_idempotent(tmp_path: Path) -> None:
    live = fake_live(tmp_path)
    connection = Connection("test", "owner", "dev", "synthetic", "https://synthetic.invalid", "uid")
    releases = []
    for index in range(4):
        stream = Stream(str(index), connection, StreamInput(source="nodes"), "copy-only")
        releases.extend(live.claim_reader(stream) for _ in range(4))
    replacement = Stream("new", connection, StreamInput(source="nodes"), "copy-only")
    with pytest.raises(OperationError, match="viewer connection limit"):
        live.claim_reader(replacement)
    for release in releases:
        release()
        release()
    assert live.readers == 0


def test_azure_discovery_partial_errors_and_isolated_credential_imports(
    live_client, tmp_path: Path
) -> None:
    client, live = live_client
    assert client.get("/api/live/azure/discovered").json()["clusters"] == []
    new_tab(client)
    result = completed(client, client.post("/api/live/azure/discover"))
    assert result["state"] == "succeeded"
    clusters = result["result"]["clusters"]
    snapshot = client.get("/api/live/azure/discovered").json()
    assert snapshot["clusters"] == clusters and snapshot["checked_at"]
    assert len(clusters) == 2 and clusters[0]["key"] != clusters[1]["key"]
    imports = []
    for cluster in clusters:
        result = completed(
            client,
            client.post(
                "/api/live/azure/import", json={"cluster": cluster["key"], "confirmed": True}
            ),
        )
        assert result["state"] == "succeeded", result
        imports.append(result["result"])
    assert imports[0]["profile"]["context"] != imports[1]["profile"]["context"]
    files = list((tmp_path / "live").glob("*.yaml"))
    assert len(files) == 2
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in files)
    assert (tmp_path / "live").stat().st_mode & 0o777 == 0o700
    assert not list((tmp_path / "live").glob(".import-*"))
    for argv, _ in live.processes.calls:
        assert "--admin" not in argv and "use-context" not in argv
        assert argv[1:3] != ["account", "set"]
        if "get-credentials" in argv:
            assert Path(argv[argv.index("--file") + 1]).is_relative_to(tmp_path / "live")
    live.processes.fail_subscription = True
    partial = completed(client, client.post("/api/live/azure/discover"))
    assert partial["state"] == "partial" and partial["result"]["warnings"]
    assert partial["result"]["missing_contexts"] == []
    live.processes.empty_subscriptions = {cluster["subscription_id"] for cluster in clusters}
    partial = completed(client, client.post("/api/live/azure/discover"))
    assert partial["state"] == "partial"
    assert partial["result"]["missing_contexts"] == [imports[0]["profile"]["context"]]
    live.processes.fail_subscription = False
    empty = completed(client, client.post("/api/live/azure/discover"))
    assert empty["state"] == "succeeded" and empty["result"]["clusters"] == []
    assert set(empty["result"]["missing_contexts"]) == {
        item["profile"]["context"] for item in imports
    }
    assert client.get("/api/live/azure/discovered").json()["clusters"] == []
    restarted = Operations(live, Store(tmp_path / "live.db", REPOSITORY))
    assert restarted.saved_clusters
    assert restarted.discovered()["clusters"] == []


def test_cached_azure_inventory_survives_expiry_restart_and_rechecks_selected_resource(
    live_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, live = live_client
    discovery = completed(client, client.post("/api/live/azure/discover"))["result"]
    cluster = discovery["clusters"][0]
    operations = Operations(live, Store(tmp_path / "live.db", REPOSITORY))
    cached = operations.discovered()
    assert len(cached["clusters"]) == 2 and cached["expires_in"] == 0
    assert all(item["stale"] and item["connection_blocked"] is None for item in cached["clusters"])
    live.processes.calls.clear()
    refreshed = asyncio.run(operations.connectable_cluster(cluster["key"]))
    assert refreshed["id"] == cluster["id"]
    calls = [argv for argv, _ in live.processes.calls]
    assert len(calls) == 1 and calls[0][1:3] == ["aks", "show"]
    assert calls[0][calls[0].index("--subscription") + 1] == cluster["subscription_id"]
    assert calls[0][calls[0].index("--name") + 1] == cluster["name"]
    assert operations.discovered()["clusters"][0]["stale"] is False
    operations.cluster_checked[cluster["key"]] = time.monotonic() - 901
    assert len(operations.discovered()["clusters"]) == 2
    live.processes.aks_power_state = "Stopped"
    with pytest.raises(OperationError, match="is stopped"):
        asyncio.run(operations.connectable_cluster(cluster["key"]))
    assert not live.connections
    operations.cluster_checked.clear()

    async def wrong_resource(*_args, **_kwargs):
        return {
            "id": "/unrelated/resource",
            "power_state": "Running",
            "provisioning_state": "Succeeded",
        }

    monkeypatch.setattr(operations, "azure", wrong_resource)
    with pytest.raises(OperationError, match="different cluster identity"):
        asyncio.run(operations.connectable_cluster(cluster["key"]))
    assert operations.discovered()["clusters"][0]["stale"] is True
    assert not any("get-credentials" in args for args, _ in live.processes.calls)


def test_tool_install_jobs_accept_only_reviewed_pins(live_client) -> None:
    client, live = live_client
    new_tab(client)
    assert (
        client.post(
            "/api/live/tools/install", json={"tools": ["kubectl@latest"], "confirmed": True}
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/live/tools/install", json={"tools": ["kubectl"], "confirmed": False}
        ).status_code
        == 422
    )
    result = completed(
        client,
        client.post(
            "/api/live/tools/install", json={"tools": ["kubectl", "hubble"], "confirmed": True}
        ),
    )
    assert result["state"] == "succeeded"
    command = next(argv for argv, _ in live.processes.calls if "install" in argv)
    assert command[-2:] == ["kubectl", "aqua:cilium/hubble"]
    assert "live" in command


@pytest.mark.parametrize(
    ("power", "provisioning"),
    [
        ("Running", "Starting"),
        ("Stopped", "Succeeded"),
        ("Running", "Failed"),
        (None, "Succeeded"),
        ("Running", None),
        (None, None),
    ],
)
def test_azure_readiness_blocks_import_and_connection_until_rediscovery(
    live_client, tmp_path: Path, power: str | None, provisioning: str | None
) -> None:
    client, live = live_client
    ready = completed(client, client.post("/api/live/azure/discover"))["result"]["clusters"][0]
    body = {"cluster": ready["key"], "confirmed": True}
    imported = completed(client, client.post("/api/live/azure/import", json=body))
    profile = imported["result"]["profile"]["id"]
    target = client.post("/api/live/inspect", json={"profile": profile}).json()
    credential = tmp_path / "live" / (ready["key"] + ".yaml")
    previous = credential.read_bytes()

    live.processes.aks_power_state = power
    live.processes.aks_provisioning_state = provisioning
    cluster = completed(client, client.post("/api/live/azure/discover"))["result"]["clusters"][0]
    reason = cluster["connection_blocked"]
    if power == "Stopped" and provisioning == "Succeeded":
        assert reason == f"{cluster['name']} is stopped. Start it, then click Get clusters."
    else:
        assert f"{power or 'Unknown'} / {provisioning or 'Unknown'}" in reason
    assert "Get clusters" in reason
    before = len(live.processes.calls)
    for path, data in [
        ("/api/live/azure/import", body),
        ("/api/live/inspect", {"profile": profile}),
        ("/api/live/connections", {"profile": profile, **target}),
    ]:
        response = client.post(path, json=data)
        assert response.status_code == 409, response.text
        assert response.json()["detail"] == reason
    assert len(live.processes.calls) == before
    assert credential.read_bytes() == previous
    assert not live.connections

    live.processes.aks_power_state = "Running"
    live.processes.aks_provisioning_state = "Succeeded"
    refreshed = completed(client, client.post("/api/live/azure/discover"))["result"]["clusters"][0]
    assert refreshed["connection_blocked"] is None
    assert client.post("/api/live/inspect", json={"profile": profile}).status_code == 200
    response = client.post("/api/live/connections", json={"profile": profile, **target})
    assert response.status_code == 201, response.text
    assert credential.read_bytes() == previous


def test_failed_credential_refresh_preserves_the_previous_private_file(
    live_client, tmp_path: Path
) -> None:
    client, live = live_client
    new_tab(client)
    discovery = completed(client, client.post("/api/live/azure/discover"))
    key = discovery["result"]["clusters"][0]["key"]
    body = {"cluster": key, "confirmed": True}
    assert (
        completed(client, client.post("/api/live/azure/import", json=body))["state"] == "succeeded"
    )
    path = tmp_path / "live" / (key + ".yaml")
    previous = path.read_bytes()
    live.processes.fail_import = True
    failed = completed(client, client.post("/api/live/azure/import", json=body))
    assert failed["state"] == "error"
    assert path.read_bytes() == previous
    assert not list(path.parent.glob(".import-*"))


@pytest.mark.parametrize("private", [False, True])
def test_recreated_aks_hostname_requires_explicit_credential_refresh(
    live_client, tmp_path: Path, private: bool
) -> None:
    client, live = live_client
    cluster = completed(client, client.post("/api/live/azure/discover"))["result"]["clusters"][0]
    body = {"cluster": cluster["key"], "confirmed": True}
    profile = completed(client, client.post("/api/live/azure/import", json=body))["result"][
        "profile"
    ]
    target = client.post("/api/live/inspect", json={"profile": profile["id"]}).json()
    credential = tmp_path / "live" / (cluster["key"] + ".yaml")
    previous = credential.read_bytes()
    if private:
        live.processes.aks_fqdn = None
        live.processes.aks_private_fqdn = "recreated.private.invalid"
    else:
        live.processes.aks_fqdn = "recreated.public.invalid"
    live.processes.calls.clear()
    for path, data in [
        ("/api/live/inspect", {"profile": profile["id"]}),
        ("/api/live/connections", {"profile": profile["id"], **target}),
    ]:
        response = client.post(path, json=data)
        assert response.status_code == 409, response.text
        assert "outdated AKS API hostname" in response.json()["detail"]
        assert response.json()["refresh_credentials"] == cluster["key"]
    assert not live.connections
    assert credential.read_bytes() == previous
    assert not any(
        "get-credentials" in args or any(arg.startswith("--raw") for arg in args)
        for args, _ in live.processes.calls
    )
    refreshed = completed(client, client.post("/api/live/azure/import", json=body))
    assert refreshed["state"] == "succeeded", refreshed
    target = client.post("/api/live/inspect", json={"profile": profile["id"]}).json()
    assert target["server"] == "https://" + (
        live.processes.aks_private_fqdn or live.processes.aks_fqdn
    )
    connected = client.post("/api/live/connections", json={"profile": profile["id"], **target})
    assert connected.status_code == 201, connected.text
    assert credential.stat().st_mode & 0o777 == 0o600


def test_unknown_azure_api_hostname_does_not_offer_a_speculative_refresh(live_client) -> None:
    client, live = live_client
    cluster = completed(client, client.post("/api/live/azure/discover"))["result"]["clusters"][0]
    profile = completed(
        client,
        client.post("/api/live/azure/import", json={"cluster": cluster["key"], "confirmed": True}),
    )["result"]["profile"]
    live.processes.aks_fqdn = None
    live.processes.calls.clear()
    response = client.post("/api/live/inspect", json={"profile": profile["id"]})
    assert response.status_code == 409
    assert "Azure did not return this cluster's API hostname" in response.json()["detail"]
    assert "refresh_credentials" not in response.json()
    assert not any("get-credentials" in args for args, _ in live.processes.calls)
    assert not live.connections


def test_imported_hostname_is_checked_before_replacing_credentials(
    live_client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, live = live_client
    cluster = completed(client, client.post("/api/live/azure/discover"))["result"]["clusters"][0]
    body = {"cluster": cluster["key"], "confirmed": True}
    assert completed(client, client.post("/api/live/azure/import", json=body))["state"] == (
        "succeeded"
    )
    credential = tmp_path / "live" / (cluster["key"] + ".yaml")
    previous = credential.read_bytes()
    capture = live.processes.capture

    async def changed_during_import(argv, **kwargs):
        if "get-credentials" in argv:
            live.processes.aks_fqdn = "changed-during-import.invalid"
        return await capture(argv, **kwargs)

    monkeypatch.setattr(live.processes, "capture", changed_during_import)
    failed = completed(client, client.post("/api/live/azure/import", json=body))
    assert failed["state"] == "error"
    assert "outdated AKS API hostname" in failed["message"]
    assert credential.read_bytes() == previous
    assert not list(credential.parent.glob(".import-*"))


def test_companion_credentials_work_when_the_default_kubeconfig_is_unreadable(live_client) -> None:
    client, live = live_client
    new_tab(client)
    discovery = completed(client, client.post("/api/live/azure/discover"))
    key = discovery["result"]["clusters"][0]["key"]
    imported = completed(
        client,
        client.post(
            "/api/live/azure/import",
            json={
                "cluster": key,
                "confirmed": True,
            },
        ),
    )
    profile = imported["result"]["profile"]
    live.processes.fail_context_names = True
    contexts = client.get("/api/contexts").json()
    assert contexts["status"] == "partial" and contexts["error"]
    assert profile["context"] in contexts["contexts"]
    target = client.post("/api/live/inspect", json={"profile": profile["id"]})
    assert target.status_code == 200, target.text
    connected = client.post(
        "/api/live/connections",
        json={
            "profile": profile["id"],
            **target.json(),
        },
    )
    assert connected.status_code == 201, connected.text
    recipes = client.get(f"/api/clusters/{profile['id']}/products/tetragon/commands")
    assert recipes.status_code == 200, recipes.text


def test_remapping_a_workspace_closes_its_previous_live_source(live_client) -> None:
    client, live = live_client
    new_tab(client)
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"]
    client.post(path + "/streams", json={"source": "nodes"})
    assert (
        client.put(
            "/api/clusters/dev",
            json={"name": "straightjacket-dev", "context": "other-local-context"},
        ).status_code
        == 200
    )
    assert client.get(path).status_code == 409
    assert not live.connections and not live.processes.following


def test_redaction_requires_review_and_rollout_ack_and_preserves_unrelated_configuration(
    live_client,
) -> None:
    client, live = live_client
    new_tab(client)
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"] + "/redaction"
    plan = client.post(path + "/plan", json={"enabled": True})
    assert plan.status_code == 200, plan.text
    assert plan.json()["requires_rollout"] is True
    assert not any("patch" in argv for argv, _ in live.processes.calls)
    assert (
        client.post(
            path + "/apply", json={"plan": plan.json()["id"], "acknowledge_rollout": False}
        ).status_code
        == 422
    )
    result = completed(
        client,
        client.post(path + "/apply", json={"plan": plan.json()["id"], "acknowledge_rollout": True}),
    )
    assert result["state"] == "succeeded", result
    assert result["result"]["redaction"]["rollout_verified"]
    assert live.processes.config["data"]["unrelated-setting"] == "preserve"
    assert live.processes.config["data"]["hubble-redact-http-urlquery"] == "true"
    assert (
        live.processes.daemon["spec"]["template"]["metadata"]["annotations"]["unrelated"]
        == "preserve"
    )
    assert (
        client.post(
            path + "/apply", json={"plan": plan.json()["id"], "acknowledge_rollout": True}
        ).status_code
        == 409
    )


def test_redaction_cannot_expose_transparent_credentials(live_client) -> None:
    client, live = live_client
    new_tab(client)
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"] + "/redaction"
    api = "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies"
    live.processes.profile_policies = {api: []}
    plan = client.post(path + "/plan", json={"enabled": False})
    assert plan.status_code == 200, plan.text
    live.processes.profile_policies[api] = [
        {"metadata": {"name": "sj-credential-transparent-default"}}
    ]
    refused = client.post(path + "/plan", json={"enabled": False})
    assert refused.status_code == 409 and "credential" in refused.text
    failed = completed(
        client,
        client.post(path + "/apply", json={"plan": plan.json()["id"], "acknowledge_rollout": True}),
    )
    assert failed["state"] == "error" and "credential" in failed["message"]
    assert not any("patch" in argv for argv, _ in live.processes.calls)


def test_redaction_stale_review_and_partial_rollout_failure_are_explicit(live_client) -> None:
    client, live = live_client
    new_tab(client)
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"] + "/redaction"
    plan = client.post(path + "/plan", json={"enabled": True}).json()
    live.processes.config["metadata"]["resourceVersion"] = "11"
    failed = completed(
        client, client.post(path + "/apply", json={"plan": plan["id"], "acknowledge_rollout": True})
    )
    assert failed["state"] == "error" and "Nothing was written" in failed["message"]
    assert not any("patch" in argv for argv, _ in live.processes.calls)
    plan = client.post(path + "/plan", json={"enabled": True}).json()
    live.processes.fail_rollout = True
    failed = completed(
        client, client.post(path + "/apply", json={"plan": plan["id"], "acknowledge_rollout": True})
    )
    assert failed["state"] == "error"
    assert "completion was not verified" in failed["message"]
    assert failed["result"] == {"config_saved": True, "rollout_started": True}


def test_connection_cleanup_is_correlated_per_browser_tab(live_client) -> None:
    client, live = live_client
    first_token = new_tab(client)
    connection = connect(client)
    new_tab(client)
    assert client.get("/api/live/connections/" + connection["id"]).status_code == 404
    assert client.delete("/api/live/connections/" + connection["id"]).status_code == 204
    client.headers["X-Companion-Tab"] = first_token
    assert client.get("/api/live/connections/" + connection["id"]).status_code == 200


def test_redaction_can_retry_a_rollout_after_only_the_config_write_succeeded(live_client) -> None:
    client, live = live_client
    new_tab(client)
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"] + "/redaction"
    first = client.post(path + "/plan", json={"enabled": True}).json()
    live.processes.fail_daemon_patch = True
    failed = completed(
        client,
        client.post(path + "/apply", json={"plan": first["id"], "acknowledge_rollout": True}),
    )
    assert failed["state"] == "error"
    assert failed["result"] == {"config_saved": True, "rollout_started": False}
    retry = client.post(path + "/plan", json={"enabled": True})
    assert retry.status_code == 200, retry.text
    assert retry.json()["changes"] == []
    assert retry.json()["configuration_already_matches"]
    live.processes.fail_daemon_patch = False
    succeeded = completed(
        client,
        client.post(
            path + "/apply", json={"plan": retry.json()["id"], "acknowledge_rollout": True}
        ),
    )
    assert succeeded["state"] == "succeeded", succeeded
    assert succeeded["result"]["redaction"]["rollout_verified"]
    config_writes = [
        argv for argv, _ in live.processes.calls if "patch" in argv and "configmap" in argv
    ]
    assert len(config_writes) == 1
