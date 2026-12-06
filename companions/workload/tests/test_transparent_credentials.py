import asyncio
import json
from pathlib import Path

import pytest
from live_fakes import fake_live

from straightjacket_companion.credential_gateway import CredentialGateway, CredentialRoute
from straightjacket_companion.live import Connection
from straightjacket_companion.operations import Job
from straightjacket_companion.processes import OperationError


def test_transparent_editor_delegates_review_and_exact_apply_to_core(tmp_path, monkeypatch):
    live = fake_live(tmp_path / "live")
    connection = Connection(
        "connection",
        "owner",
        "lab",
        "synthetic-context",
        live.processes.server,
        live.processes.cluster_uid,
    )
    repository = tmp_path / "repository"
    binary = repository / "cli/.data/bin/sj"
    binary.parent.mkdir(parents=True)
    binary.write_text("#!/bin/sh\nexit 99\n")
    binary.chmod(0o700)
    gateway = CredentialGateway(live, ["kube-system"], repository)
    calls = []
    document = {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumClusterwideNetworkPolicy",
        "metadata": {"name": "sj-credential-transparent-default"},
        "spec": {"endpointSelector": {"matchLabels": {"app": "worker"}}},
    }
    plan = {
        "clusterUID": connection.cluster_uid,
        "server": connection.server,
        "route": {"transparent": True},
        "snapshot": {"pods": {"worker": {"uid": "pod-uid"}}},
        "documents": [document],
    }
    applied = {
        "applied": ["CiliumClusterwideNetworkPolicy//sj-credential-transparent-default"],
        "enforcement_verified": False,
        "secret_values_read": False,
    }

    async def identity(_connection):
        assert _connection is connection

    async def capture(argv, **kwargs):
        calls.append(argv)
        assert argv[0] == str(binary)
        assert argv[argv.index("--context") + 1] == connection.context
        assert kwargs["timeout"] == 90 and kwargs["limit"] == 1_048_576
        if "configure" in argv:
            assert "--transparent" in argv and "--apply" not in argv
            assert argv[argv.index("--upstream") + 1] == "service.example.org"
            assert argv[argv.index("--header") + 1] == "X-Service-Token"
            return json.dumps(plan).encode()
        assert "apply-reviewed" in argv
        path = Path(argv[argv.index("--plan-file") + 1])
        assert path.stat().st_mode & 0o077 == 0
        assert json.loads(path.read_text()) == plan
        return json.dumps(applied).encode()

    monkeypatch.setattr(live, "check_identity", identity)
    monkeypatch.setattr(live.processes, "capture", capture)

    async def exercise():
        value = CredentialRoute(
            caller_namespace="workloads",
            caller_labels="app=worker",
            upstream_host="service.example.org",
            path_prefix="/api/query",
            secret_name="service-token",
            header="X-Service-Token",
            injection_mode="transparent",
        )
        review = await gateway.plan(connection, value)
        assert review["matched_pods"] == 1
        assert "CiliumClusterwideNetworkPolicy" in review["yaml"]
        assert "original HTTPS URL" in review["warning"]
        job = Job("job", "owner", "credential-route-apply")
        assert await gateway.apply(job, connection, review["id"]) == applied
        with pytest.raises(OperationError, match="expired"):
            await gateway.apply(job, connection, review["id"])
        other = await gateway.plan(connection, value)
        plan["server"] = "https://wrong.example"
        with pytest.raises(OperationError, match="does not match"):
            await gateway.plan(connection, value)
        assert other["id"] in gateway.plans

    asyncio.run(exercise())
    assert len(calls) == 4
    assert not any("/secrets" in arg for argv in calls for arg in argv)


def test_transparent_editor_requires_explicit_core_build(tmp_path, monkeypatch):
    live = fake_live(tmp_path / "live")
    connection = Connection(
        "connection",
        "owner",
        "lab",
        "synthetic-context",
        live.processes.server,
        live.processes.cluster_uid,
    )

    async def identity(_connection):
        pass

    monkeypatch.setattr(live, "check_identity", identity)
    gateway = CredentialGateway(live, ["kube-system"], tmp_path)
    with pytest.raises(OperationError, match="sj-build"):
        asyncio.run(gateway.status(connection, transparent=True))
