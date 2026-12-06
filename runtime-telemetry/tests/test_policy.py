import copy
import json

import pytest
from test_sessions import POLICY

from straightjacket_telemetry.policy import CapturePolicy, load_policy
from straightjacket_telemetry.wire import TelemetryError


def test_native_policy_keeps_points_and_uses_only_the_owned_nonblocking_sink(tmp_path) -> None:
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(POLICY))
    policy = load_policy(path)
    metadata = (
        "Name: syscall/sysno/1/exit, optional fields: [], context fields: "
        "[time|group_id|thread_group_start_time|container_id]"
    )
    config = policy.native(metadata, "/run/owned/events.sock")
    assert config["points"] == POLICY["trace_session"]["points"]
    assert config["sinks"] == [
        {"name": "remote", "config": {"endpoint": "/run/owned/events.sock", "retries": 0}}
    ]
    assert policy.revision == CapturePolicy(json.loads(path.read_text())).revision
    with pytest.raises(TelemetryError, match="unavailable"):
        policy.native(metadata.replace("container_id", "other_field"), "/run/owned/events.sock")
    with pytest.raises(TelemetryError, match="unavailable"):
        policy.native("", "/run/owned/events.sock")


@pytest.mark.parametrize(
    "change", ["sink", "ignore_missing", "optional", "identity", "duplicate", "named"]
)
def test_policy_rejects_unreviewed_capture_and_missing_identity(change: str) -> None:
    value = copy.deepcopy(POLICY)
    session = value["trace_session"]
    point = session["points"][0]
    if change == "sink":
        session["sinks"] = [{"name": "remote", "config": {"endpoint": "/unowned"}}]
    elif change == "ignore_missing":
        session["ignore_missing"] = True
    elif change == "optional":
        point["optional_fields"] = ["envv"]
    elif change == "identity":
        point["context_fields"].remove("container_id")
    elif change == "duplicate":
        session["points"].append(copy.deepcopy(point))
    else:
        point["name"] = "syscall/execve/enter"
    with pytest.raises(TelemetryError):
        CapturePolicy(value)
