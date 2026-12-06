import json
import time

import pytest
from test_live import connect
from test_live import live_client as live_client


@pytest.mark.parametrize("detail", ["detailed", "summary"])
def test_guest_stream_subscribes_to_installed_policy_without_changing_capture(
    live_client, detail: str
) -> None:
    client, live = live_client
    live.processes.guest_dropped = 64
    connection = connect(client)
    path = "/api/live/connections/" + connection["id"]
    value = {
        "source": "gvisor",
        "namespace": "workloads",
        "pod": "demo-pod",
        "pod_uid": "demo-pod-uid",
        "detail": detail,
    }
    assert client.post(path + "/streams", json=value).status_code == 409
    policy = client.post(path + "/telemetry/policy", json=value)
    assert policy.status_code == 200 and policy.json()["active"] is None
    assert not live.processes.telemetry_members
    value["capture_policy_revision"] = policy.json()["installed"]["revision"]
    response = client.post(path + "/streams", json={**value, "acknowledge_guest_capture": True})
    assert response.status_code == 201, response.text
    stream_id = response.json()["id"]
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        status = client.get(path).json()["stream"]
        if status["state"] == "streaming" and status["guest"].get("upstream_dropped") == 64:
            break
        time.sleep(0.02)
    assert status["state"] == "streaming", status
    assert status["guest"]["upstream_dropped"] == 64
    changed = client.put(path + f"/streams/{stream_id}/capture", json={"profile": "network"})
    assert changed.status_code == 409
    assert status["guest"]["profile"] == "workload-observation"
    stream = live.connections[connection["id"]].stream
    assert any(json.loads(data)["kind"] == "guest-syscall" for _, data in stream.history.items)
    assert client.delete(path + f"/streams/{stream_id}").status_code == 204
    assert not live.processes.following
    assert any(
        "exec" in args and '"operation":"release"' in args[-1] for args, _ in live.processes.calls
    )
    records = [json.loads(data) for _, data in stream.history.items]
    syscall = next(item for item in records if item["kind"] == "guest-syscall")
    assert syscall["details"]["syscall_name"] == "writev"
    assert "writev(fd=1, iovec_address=0x1000, iov_count=1) [enter]" in syscall["summary"]
    assert "sh pid=7" in syscall["summary"]
    assert ("arguments" in syscall["details"]) == (detail == "detailed")
    assert any("= 3 [exit]" in item["summary"] for item in records)
    loss = [item for item in records if item["kind"] == "upstream-loss"]
    assert len(loss) == 1 and loss[0]["details"]["count"] == 64
    assert "not a viewer filter" in loss[0]["summary"]
    assert syscall["collector_sequence"] > 0
    assert syscall["telemetry_session_id"] == stream.telemetry_session.id
    assert syscall["agent_epoch"] == stream.telemetry_session.epoch
    assert not any("restart" in args or "apply" in args for args, _ in live.processes.calls)
