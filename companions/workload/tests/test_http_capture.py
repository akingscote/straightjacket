import asyncio
import base64
import json
import shutil

import pytest
import yaml
from conftest import REPOSITORY
from test_live import connect
from test_live import live_client as live_client

from straightjacket_companion.capture_files import CaptureFile
from straightjacket_companion.http_capture import BASELINE_PATH, LABEL, HttpCapture
from straightjacket_companion.live import Connection, Stream, StreamInput
from straightjacket_companion.processes import OperationError


def chunks(event, trace=1, message=1):
    encoded = json.dumps(event).encode()
    parts = (len(encoded) + 16383) // 16384
    return [
        {
            "kind": "record-chunk",
            "trace": trace,
            "message": message,
            "part": part,
            "parts": parts,
            "time": "2026-01-01T00:00:00Z",
            "data": base64.b64encode(encoded[offset : offset + 16384]).decode(),
        }
        for part, offset in enumerate(range(0, len(encoded), 16384))
    ]


def test_full_files_keep_large_body_bytes_while_browser_preview_is_bounded(tmp_path):
    capture = CaptureFile(tmp_path / "captures", "synthetic", "workloads", "demo", "pod-uid")
    body = bytes(range(256)) * 1024
    previews = []
    for message, phase in enumerate(("request_body", "response_body"), 1):
        event = {
            "observability_mode": True,
            phase: {
                "body": base64.b64encode(body).decode(),
                "end_of_stream": True,
            },
        }
        for chunk in chunks(event, message=message):
            preview = capture.accept(chunk)
            if preview:
                previews.append(preview)
    capture.accept({"kind": "trace-end", "trace": 1})
    capture.close()
    records = [json.loads(line) for line in capture.path.read_text().splitlines()]
    for record, phase in zip(records[:2], ("request_body", "response_body"), strict=True):
        assert base64.b64decode(record["event"][phase]["body"]) == body
    assert all(p["body_bytes"] == len(body) and p["preview_only"] for p in previews)
    assert records[-2]["complete"] and capture.info["incomplete_traces"] == 0
    assert records[-1]["kind"] == "capture-end"
    assert capture.path.stat().st_mode & 0o777 == 0o600
    assert capture.manifest.stat().st_mode & 0o777 == 0o600
    assert capture.path.parent.stat().st_mode & 0o777 == 0o700


def test_capture_rejects_gaps_and_reports_unfinished_exchanges(tmp_path):
    capture = CaptureFile(tmp_path / "captures", "synthetic", "workloads", "demo", "pod-uid")
    with pytest.raises(ValueError, match="sequence"):
        capture.accept(chunks({"observability_mode": True, "request_headers": {}}, message=2)[0])
    capture.accept(
        chunks({"observability_mode": True, "request_headers": {"end_of_stream": True}})[0]
    )
    with pytest.raises(OperationError, match="lost data"):
        capture.accept({"kind": "health", "dropped": 1})
    capture.close("Observed loss")
    assert capture.info["state"] == "failed"
    assert capture.info["incomplete_traces"] == 1


def test_capture_disk_failure_does_not_report_success(tmp_path, monkeypatch):
    capture = CaptureFile(tmp_path / "captures", "synthetic", "workloads", "demo", "pod-uid")
    usage = shutil.disk_usage(tmp_path)
    monkeypatch.setattr(
        "straightjacket_companion.capture_files.shutil.disk_usage",
        lambda _: type(usage)(usage.total, usage.used, 1),
    )
    with pytest.raises(OSError, match="reserve"):
        capture.accept(chunks({"observability_mode": True, "request_headers": {}})[0])
    capture.close("Disk reserve reached")
    assert capture.info["state"] == "failed"
    records = [json.loads(line) for line in capture.path.read_text().splitlines()]
    assert all(record["kind"] == "capture-end" for record in records)


def test_body_policy_keeps_dns_sni_tls_and_exact_authority_rules(live_client):
    _, live = live_client
    baseline = yaml.safe_load(
        (REPOSITORY / "assets/policies/workloads/dns-https-allowlist.yaml").read_text()
    )
    baseline["metadata"].update(uid="baseline-uid", generation=1)
    value = {
        "baseline": baseline,
        "domains": ["akingscote.co.uk"],
        "pod": {
            "metadata": {"name": "demo", "namespace": "payments", "uid": "pod-uid"},
            "spec": {"nodeName": "synthetic-node"},
        },
    }
    documents = HttpCapture(live).documents(value, "a" * 24)
    role = documents[1]
    assert role["rules"][0]["resourceNames"] == ["demo"]
    assert all("secrets" not in rule["resources"] for rule in role["rules"])
    policy = documents[-1]["spec"]
    assert policy["endpointSelector"] == {"matchLabels": {LABEL: "a" * 24}}
    assert policy["egress"][0] == baseline["spec"]["egress"][0]
    port = policy["egress"][1]["toPorts"][0]
    original = baseline["spec"]["egress"][1]["toPorts"][0]
    for key in ("ports", "serverNames", "originatingTLS", "terminatingTLS"):
        assert port[key] == original[key]
    assert "rules" not in port
    listener, origin, _ = documents[-2]["spec"]["resources"]
    assert origin["type"] == "ORIGINAL_DST"
    chain = listener["filter_chains"][0]
    assert chain["filter_chain_match"] == {"transport_protocol": "tls"}
    hcm = chain["filters"][0]["typed_config"]
    assert hcm["route_config"]["virtual_hosts"][0]["domains"] == [
        "akingscote.co.uk",
        "akingscote.co.uk:443",
    ]
    observer = hcm["http_filters"][0]["typed_config"]
    assert observer["observability_mode"] is True
    assert observer["processing_mode"]["request_body_mode"] == "STREAMED"
    assert observer["processing_mode"]["response_body_mode"] == "STREAMED"
    assert observer["failure_mode_allow"] is True


def test_companion_adapters_preserve_shared_class_and_error_identities():
    from straightjacket_telemetry.capture_files import CaptureFile as SharedCaptureFile
    from straightjacket_telemetry.http_capture import HttpCapture as SharedHttpCapture
    from straightjacket_telemetry.processes import OperationError as SharedOperationError
    from straightjacket_telemetry.processes import Processes as SharedProcesses

    from straightjacket_companion.processes import Processes

    assert CaptureFile is SharedCaptureFile
    assert HttpCapture is SharedHttpCapture
    assert OperationError is SharedOperationError
    assert Processes is SharedProcesses


def test_full_capture_requires_review_and_explicit_confirmation(live_client):
    client, live = live_client
    root = "/api/live/connections/" + connect(client)["id"]
    value = {
        "source": "capture",
        "namespace": "workloads",
        "pod": "demo-pod",
        "pod_uid": "demo-pod-uid",
    }
    assert client.post(root + "/streams", json=value).status_code == 409
    assert (
        client.post(root + "/streams", json={**value, "acknowledge_full_capture": True}).status_code
        == 409
    )
    with pytest.raises(ValueError):
        StreamInput(source="flows", acknowledge_full_capture=True)
    assert not any("create" in args for args, _ in live.processes.calls)


@pytest.mark.parametrize("change", ["reviewed", "missing-capture-exclusion", "unknown-policy"])
def test_full_capture_accepts_only_reviewed_native_external_extensions(
    live_client, monkeypatch, change
):
    client, live = live_client
    connection = live.connections[connect(client)["id"]]
    baseline = yaml.safe_load(
        (REPOSITORY / "assets/policies/workloads/dns-https-allowlist.yaml").read_text()
    )
    extensions = [
        yaml.safe_load((REPOSITORY / f"assets/policies/cilium/{name}.yaml").read_text())
        for name in ("external-port-deny", "external-http")
    ]
    if change == "missing-capture-exclusion":
        extensions[1]["spec"]["endpointSelector"]["matchExpressions"].pop()
    elif change == "unknown-policy":
        extensions[1]["metadata"]["name"] = "sj-profile-unreviewed"

    async def raw(_, path):
        if path == "/api/v1/namespaces/kube-system":
            return {"metadata": {"uid": connection.cluster_uid}}
        if path == BASELINE_PATH:
            return baseline
        if path.endswith("/pods/demo"):
            return {
                "metadata": {"name": "demo", "namespace": "workloads", "uid": "pod-uid"},
                "spec": {"runtimeClassName": "gvisor", "nodeName": "node"},
                "status": {"phase": "Running"},
            }
        assert path.endswith("/daemonsets/gvisor-installer")
        return {"metadata": {"uid": "installer-uid"}}

    async def items(_, path, **kwargs):
        if path.endswith("/ciliumclusterwidenetworkpolicies"):
            return [baseline, *extensions], "1"
        if path.endswith("/ciliumnetworkpolicies"):
            return [], "1"
        assert kwargs["fieldSelector"] == "spec.nodeName=node"
        return [
            {
                "metadata": {
                    "name": "installer",
                    "namespace": "straightjacket-runtime",
                    "ownerReferences": [{"kind": "DaemonSet", "uid": "installer-uid"}],
                },
                "spec": {"nodeName": "node"},
                "status": {"phase": "Running"},
            }
        ], "1"

    monkeypatch.setattr(live, "raw", raw)
    monkeypatch.setattr(live, "items", items)
    value = StreamInput(source="capture", namespace="workloads", pod="demo", pod_uid="pod-uid")
    if change == "reviewed":
        inventory = asyncio.run(live.http_capture.inventory(connection, value))
        assert inventory["installer"] == "installer"
    else:
        with pytest.raises(OperationError, match="separate capture compatibility review"):
            asyncio.run(live.http_capture.inventory(connection, value))


def test_capture_waits_for_realized_endpoint_identity(live_client, monkeypatch):
    _, live = live_client
    reads = []
    lease = "b" * 24

    async def items(*args, **kwargs):
        reads.append(True)
        return (
            [
                {
                    "metadata": {"ownerReferences": [{"uid": "pod-uid"}]},
                    "status": {
                        "state": "ready",
                        "identity": {
                            "labels": ["k8s:" + LABEL + "=" + lease] if len(reads) > 1 else [],
                        },
                    },
                }
            ],
            "1",
        )

    async def run():
        connection = Connection(
            "connection", "owner", "dev", "synthetic", "https://synthetic.invalid", "uid"
        )
        stream = Stream(
            "stream",
            connection,
            StreamInput(
                source="capture",
                namespace="workloads",
                pod="demo",
                pod_uid="pod-uid",
            ),
            "",
        )
        await live.http_capture.wait_ready(stream, lease)
        assert stream.message.startswith("Full capture attached")
        assert len(reads) == 2

    monkeypatch.setattr(live, "items", items)
    asyncio.run(run())


def test_capture_download_waits_for_stop_and_never_accepts_arbitrary_paths(live_client):
    client, live = live_client
    capture = CaptureFile(
        live.directory.parent / "captures", "synthetic", "workloads", "demo", "pod-uid"
    )
    url = "/api/live/captures/" + capture.id + "/file"
    assert client.get(url).status_code == 409
    capture.close()
    result = client.get(url)
    assert result.status_code == 200 and result.headers["cache-control"] == "no-store"
    assert "attachment" in result.headers["content-disposition"]
    assert client.get("/api/live/captures/not-a-capture/file").status_code == 422
    capture.path.unlink()
    capture.path.symlink_to(capture.manifest)
    assert client.get(url).status_code == 409
