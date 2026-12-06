import asyncio
import copy
import json
import sys
import time
from pathlib import Path

import pytest
import yaml

from straightjacket_engine.milestone_run import (
    PullAccess,
    RunConfig,
    application_received,
    enroll,
    main,
    pull_access,
    remove_namespace,
    run,
)
from straightjacket_engine.milestone_verify import EXPECTED, require_complete


def configuration(directory: Path) -> Path:
    for name in ("workload.kubeconfig", "engine.kubeconfig", "config.json", "release.yaml"):
        (directory / name).write_text("fixture, never executed")
    target = {
        "context": "workload-test",
        "kubeconfig": "workload.kubeconfig",
        "cluster_uid": "11111111-1111-4111-8111-111111111111",
    }
    value = {
        "workload": target,
        "engine": {
            **target,
            "context": "engine-test",
            "kubeconfig": "engine.kubeconfig",
            "cluster_uid": "22222222-2222-4222-8222-222222222222",
        },
        "image": "owned.invalid/ubuntu@sha256:" + "a" * 64,
        "engine_config": "config.json",
        "release_file": "release.yaml",
        "duration": 120,
    }
    path = directory / "run-config.json"
    path.write_text(json.dumps(value))
    return path


def test_plan_has_no_implicit_execution_or_state_creation(tmp_path, monkeypatch, capsys):
    path = configuration(tmp_path)
    state = tmp_path / "new-run"
    monkeypatch.setattr(sys, "argv", ["milestone", "--config", str(path), "--state", str(state)])
    main()
    assert not state.exists()
    assert "Plan only" in capsys.readouterr().out
    settings = RunConfig.load(path)
    assert settings.engine.kubeconfig == tmp_path / "engine.kubeconfig"


def test_missing_network_platform_blocks_before_any_live_write(tmp_path, monkeypatch):
    settings = RunConfig.load(configuration(tmp_path))

    class Kube:
        def __init__(self, binary, context, kubeconfig):
            self.cluster_uid = str(
                settings.engine.cluster_uid
                if context == settings.engine.context
                else settings.workload.cluster_uid
            )

        async def connect(self):
            pass

        async def raw(self, path):
            raise RuntimeError("Calico controllers unavailable")

    async def binary():
        return "fixture-kubectl"

    async def forbidden(*args, **kwargs):
        raise AssertionError("A failed network preflight must not perform writes or Azure calls.")

    monkeypatch.setattr("straightjacket_engine.milestone_run.Kubernetes", Kube)
    monkeypatch.setattr("straightjacket_engine.milestone_run.kubectl", binary)
    monkeypatch.setattr("straightjacket_engine.milestone_run.azure", forbidden)
    monkeypatch.setattr("straightjacket_engine.milestone_run.write_resource", forbidden)
    state = tmp_path / "run"
    with pytest.raises(RuntimeError, match="network platform is not ready"):
        asyncio.run(run(settings, state))
    assert json.loads((state / "engine-network-readiness.json").read_text())["state"] == "unknown"
    assert not (state / "network").exists()


def test_collection_completion_waits_for_the_durable_final_record(monkeypatch):
    calls = []

    class Kube:
        base = ["fixture", "--context", "engine-test"]

        async def check_identity(self):
            pass

    async def execute(arguments, **kwargs):
        assert arguments[arguments.index("exec") + 1] == "deployment/engine-ingress"
        assert json.loads(arguments[-1]) == {"broker": "broker-test", "run_id": "run-test"}
        calls.append(arguments)
        return json.dumps({"complete": len(calls) == 2, "requests": 35}).encode()

    async def pause(_seconds):
        pass

    monkeypatch.setattr("straightjacket_engine.milestone_run.capture", execute)
    monkeypatch.setattr("straightjacket_engine.milestone_run.asyncio.sleep", pause)
    result = asyncio.run(
        application_received(Kube(), "broker-test", "run-test", time.monotonic() + 10)
    )
    assert result == {"complete": True, "requests": 35} and len(calls) == 2
    with pytest.raises(RuntimeError, match="final record"):
        asyncio.run(application_received(Kube(), "broker-test", "run-test", time.monotonic() - 1))
    assert len(calls) == 2


@pytest.mark.parametrize(
    "change", ["same-cluster", "unbounded", "mutable-image", "arbitrary-field"]
)
def test_invalid_milestone_scope_fails_before_access(tmp_path, change):
    path = configuration(tmp_path)
    value = json.loads(path.read_text())
    if change == "same-cluster":
        value["engine"]["cluster_uid"] = value["workload"]["cluster_uid"]
    elif change == "unbounded":
        value["duration"] = 901
    elif change == "mutable-image":
        value["image"] = "ubuntu:latest"
    else:
        value["command"] = "not accepted"
    path.write_text(json.dumps(value))
    with pytest.raises(ValueError):
        RunConfig.load(path)


def test_cleanup_refuses_replaced_namespace_without_writes(tmp_path, monkeypatch):
    class Kube:
        async def check_identity(self):
            pass

        async def raw(self, path):
            return {
                "metadata": {
                    "uid": "replacement",
                    "labels": {"straightjacket.dev/milestone": "run"},
                }
            }

    async def forbidden(*args, **kwargs):
        raise AssertionError("No subprocess may run after an ownership mismatch.")

    monkeypatch.setattr("straightjacket_engine.milestone_run.capture", forbidden)
    with pytest.raises(RuntimeError, match="identity changed"):
        asyncio.run(
            remove_namespace(
                Kube(), tmp_path, {"name": "sj-milestone-test", "uid": "original"}, "run", set()
            )
        )


def test_pinned_azure_cli_uses_names_and_preserves_existing_pull_grant(tmp_path, monkeypatch):
    settings = RunConfig.load(configuration(tmp_path))
    subscription = "33333333-3333-4333-8333-333333333333"
    scope = (
        f"/subscriptions/{subscription}/resourceGroups/registry/"
        "providers/Microsoft.ContainerRegistry/registries/owned"
    )
    settings.pull_access = PullAccess(
        registry_id=scope,
        workload_resource_id=(
            f"/subscriptions/{subscription}/resourceGroups/lab/"
            "providers/Microsoft.ContainerService/managedClusters/workload"
        ),
    )
    principal = "44444444-4444-4444-8444-444444444444"
    calls = []

    async def azure(*arguments):
        calls.append(arguments)
        assert "--ids" not in arguments
        if arguments[:2] == ("aks", "show"):
            assert arguments[arguments.index("--resource-group") + 1] == "lab"
            assert arguments[arguments.index("--name") + 1] == "workload"
            return {
                "fqdn": "workload.invalid",
                "identityProfile": {"kubeletidentity": {"objectId": principal}},
            }
        if arguments[:2] == ("acr", "show"):
            assert arguments[arguments.index("--name") + 1] == "owned"
            return {"loginServer": "owned.invalid"}
        assert arguments[:3] == ("role", "assignment", "list")
        return [{"principalId": principal, "roleDefinitionName": "AcrPull", "scope": scope}]

    monkeypatch.setattr("straightjacket_engine.milestone_run.azure", azure)

    class Kube:
        base = ["fixture", "--server", "https://workload.invalid"]

    async def check():
        async with pull_access(settings, Kube(), tmp_path):
            pass

    asyncio.run(check())
    assert len(calls) == 3
    assert not (tmp_path / "owned-pull-grant.json").exists()


@pytest.mark.parametrize("invalid_release", [False, True])
def test_enrollment_preserves_metadata_and_preflights_canonical_release(
    tmp_path, monkeypatch, invalid_release
):
    settings = RunConfig.load(configuration(tmp_path))
    previous = {
        "cluster_uid": str(settings.workload.cluster_uid),
        "engine_cluster_uid": str(settings.engine.cluster_uid),
        "engine_api_cidrs": ["10.0.0.1/32"],
        "control_enabled": False,
        "targets": [],
        "producers": [],
    }
    settings.engine_config.write_text(json.dumps(previous))
    resource = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": "engine-config",
            "namespace": "straightjacket-processing",
            "uid": "original",
            "resourceVersion": "12",
            "labels": {"keep": "yes"},
        },
        "data": {"config.json": json.dumps(previous), "unrelated": "preserved"},
    }
    release = copy.deepcopy(resource)
    if invalid_release:
        release["data"]["config.json"] = json.dumps({**previous, "max_events": 999})
    settings.release_file.write_text(yaml.safe_dump(release))
    calls = []

    class Kube:
        base = ["fixture-kubectl", "--context", "engine-test"]

        async def check_identity(self):
            pass

        async def raw(self, path):
            return copy.deepcopy(resource)

    async def execute(arguments, **kwargs):
        calls.append(arguments)
        if "replace" in arguments:
            written = json.loads(Path(arguments[arguments.index("-f") + 1]).read_text())
            assert written["metadata"] == resource["metadata"]
            assert written["data"]["unrelated"] == "preserved"
            return json.dumps(written).encode()
        assert arguments[-1] in ("deployment/engine-ingress", "--timeout=180s")
        return b"ready"

    monkeypatch.setattr("straightjacket_engine.milestone_run.capture", execute)
    directory = tmp_path / "run"
    directory.mkdir()
    producer = {
        "producer_id": "network-test",
        "broker_id": "test-broker",
        "cluster_uid": previous["cluster_uid"],
        "mode": "live",
        "actor": "system:serviceaccount:straightjacket-processing:engine-bridge",
    }
    if invalid_release:
        with pytest.raises(RuntimeError, match="Canonical release configuration differs"):
            asyncio.run(enroll(settings, Kube(), directory, [producer]))
        assert not calls
    else:
        asyncio.run(enroll(settings, Kube(), directory, [producer]))
        assert json.loads(settings.engine_config.read_text())["producers"] == [producer]
        assert len(calls) == 3


def proof():
    return {
        "source_kinds": [
            {"source": source, "kind": kind, "records": 1} for source, kind in EXPECTED.items()
        ],
        "integrity_checked_sources": list(EXPECTED),
        "source_totals": [{"source": source, "accepted": 1, "projected": 1} for source in EXPECTED],
        "peer_forwarded_flows": 1,
        "peer_dropped_flows": 1,
        "correlated_http_exchanges": 1,
        "http_response_body_messages": 1,
        "application_finished": [{"requests": 8}],
        "application_request_ids": 8,
        "native_health": [{"collector_dropped": 0}],
        "network_health": [{"kernel_socket_drops": 0}],
        "actions": 0,
        "loss_and_gap_reports": [],
    }


@pytest.mark.parametrize(
    "change", ["payload", "projection", "verdict", "action", "loss", "cleanup"]
)
def test_verification_requires_real_payloads_projection_and_no_reported_loss(change):
    value = proof()
    require_complete(value)
    broken = copy.deepcopy(value)
    if change == "payload":
        broken["source_kinds"][0]["kind"] = "health"
    elif change == "projection":
        broken["source_totals"][0]["projected"] = 0
    elif change == "verdict":
        broken["peer_dropped_flows"] = 0
    elif change == "action":
        broken["actions"] = 1
    elif change == "loss":
        broken["native_health"][0]["collector_dropped"] = 1
    else:
        broken["loss_and_gap_reports"] = [{"kind": "control-error", "reports": 1}]
    with pytest.raises(RuntimeError):
        require_complete(broken)
