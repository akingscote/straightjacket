import json
import time

import pytest
from test_live import connect
from test_live import live_client as live_client

TARGET = {
    "source": "gvisor-runtime",
    "namespace": "workloads",
    "pod": "demo-pod",
    "pod_uid": "demo-pod-uid",
}


def test_runtime_logs_and_native_level_are_independent_of_guest_capture_and_viewer_filters(
    live_client,
) -> None:
    client, live = live_client
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"]
    response = client.post(path + "/streams", json={**TARGET, "minimum_severity": "info"})
    assert response.status_code == 201, response.text
    stream_id = response.json()["id"]
    for _ in range(100):
        state = client.get(path).json()["stream"]
        if state["runtime"].get("received") == 3:
            break
        time.sleep(0.01)
    assert state["state"] == "streaming", state
    stream = live.connections[connection["id"]].stream
    records = [json.loads(data) for _, data in stream.history.items]
    logs = [record for record in records if record["kind"] == "runtime-log"]
    assert [record["details"]["severity"] for record in logs] == ["info", "warn"]
    assert stream.history.filtered == 1
    assert any(record["kind"] == "collector-loss" for record in records)
    assert any(record["kind"] == "gap" for record in records)
    assert all(record["source"] == "gvisor-runtime" for record in logs)
    assert all(record["native_timestamp_format"] == "rfc3339" for record in logs)
    assert state["runtime"]["invalid"] == 1 and state["runtime"]["oversized"] == 1
    endpoint = path + f"/streams/{stream_id}/runtime-level"
    assert client.put(endpoint, json={"level": "critical"}).status_code == 422
    assert client.put(endpoint, json={"level": "debug", "command": "reboot"}).status_code == 422
    changed = client.put(endpoint, json={"level": "debug"})
    assert changed.status_code == 200 and changed.json()["restart_required"] is False
    assert stream.runtime_status["last_requested_level"] == "debug"
    assert (
        client.put(path + "/streams/stale-stream/runtime-level", json={"level": "info"}).status_code
        == 409
    )
    assert (
        client.put(path + f"/streams/{stream_id}/capture", json={"profile": "network"}).status_code
        == 409
    )
    assert client.delete(path + f"/streams/{stream_id}").status_code == 204
    assert not live.processes.following
    assert any('"operation":"release"' in argv[-1] for argv, _ in live.processes.calls)
    assert not any("restart" in argv or "apply" in argv for argv, _ in live.processes.calls)
    assert client.put(endpoint, json={"level": "warning"}).status_code == 409


@pytest.mark.parametrize(
    "changes",
    [
        {"pod_uid": ""},
        {"container": "app"},
        {"capture_profile": "network"},
        {"acknowledge_guest_capture": True},
    ],
)
def test_runtime_source_rejects_guest_only_controls_and_missing_pod_identity(
    live_client, changes: dict
) -> None:
    client, _ = live_client
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"]
    assert client.post(path + "/streams", json={**TARGET, **changes}).status_code == 422
