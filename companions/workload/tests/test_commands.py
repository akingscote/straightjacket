import asyncio
import shlex
import subprocess
from pathlib import Path

import pytest
from conftest import REPOSITORY, fake_contexts
from fastapi.testclient import TestClient
from live_fakes import FakeProcesses, FakeTools

from straightjacket_companion.app import create_app
from straightjacket_companion.commands import network_manifest, sections
from straightjacket_companion.contexts import discover_contexts, resolve_context
from straightjacket_companion.models import ClusterInput
from straightjacket_companion.processes import OperationError
from straightjacket_companion.store import Store

SYSTEM = [
    "kube-system",
    "kube-public",
    "kube-node-lease",
    "cilium-secrets",
    "kyverno",
    "straightjacket-system",
    "straightjacket-runtime",
]


def test_context_discovery_only_reads_managed_context_names(tmp_path: Path) -> None:
    processes = FakeProcesses(tmp_path)
    result = asyncio.run(discover_contexts(FakeTools(processes), processes, {}))
    assert result["contexts"] == fake_contexts()["contexts"]
    assert processes.calls[0][0] == [
        "/synthetic/mise/kubectl",
        "config",
        "get-contexts",
        "-o",
        "name",
    ]
    assert processes.calls[0][1]["timeout"] == 5


@pytest.mark.parametrize(
    "error",
    [
        OperationError("Managed kubectl is missing.", 409),
        OperationError("Reading context names timed out.", 504),
        OperationError("Kubeconfig could not be read.", 502),
    ],
)
def test_context_discovery_failure_is_explicit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: OperationError
) -> None:
    processes = FakeProcesses(tmp_path)

    async def capture(*args: object, **kwargs: object) -> bytes:
        raise error

    monkeypatch.setattr(processes, "capture", capture)
    result = asyncio.run(discover_contexts(FakeTools(processes), processes, {}))
    assert result["status"] == "unavailable"
    assert result["contexts"] == [] and result["error"]


def test_explicit_missing_context_never_falls_back_to_another_cluster() -> None:
    assert (
        resolve_context({"name": "straightjacket-dev", "context": "missing"}, fake_contexts())
        is None
    )


def test_command_quoting_and_manifest_preserve_the_security_baseline() -> None:
    context = "prod context; $(echo must-not-run)"
    groups = sections(
        "network-tests", context, "payments", "net-check", ["akingscote.co.uk"], SYSTEM
    )
    recipes = [item for group in groups for item in group["commands"] if item["command"]]
    for recipe in recipes:
        subprocess.run(["bash", "-n"], input=recipe["command"], text=True, check=True)
    create = next(item for item in recipes if item["title"].startswith("Create namespace"))
    assert shlex.split(create["command"])[2] == context
    manifest = network_manifest("payments", "net-check")
    spec = manifest["spec"]
    assert spec["runtimeClassName"] == "gvisor"
    assert spec["nodeSelector"] == {"agentpool": "workloads"}
    assert spec["automountServiceAccountToken"] is False
    assert spec["securityContext"]["runAsNonRoot"] is True
    assert spec["containers"][0]["securityContext"]["capabilities"]["drop"] == ["ALL"]
    assert "@sha256:" in spec["containers"][0]["image"]
    assert spec["volumes"][0]["configMap"]["name"] == "lab-root-ca"
    trust = next(item for item in recipes if item["title"] == "Prepare public lab-CA trust")
    assert "secret lab-root-ca" in trust["command"]
    assert "lab-proxy-tls" not in trust["command"]
    assert "set -euo pipefail" in trust["command"]


def test_guest_runtime_streaming_is_not_presented_as_implemented() -> None:
    groups = sections(
        "gvisor", "straightjacket-dev", "payments", "net-check", ["akingscote.co.uk"], SYSTEM
    )
    planned = next(
        item
        for group in groups
        for item in group["commands"]
        if item["title"] == "gVisor guest runtime-event streaming"
    )
    assert planned["command"] is None and planned["available"] is False
    assert "owned, bounded seccheck lease" in planned["description"]


@pytest.mark.parametrize("namespace", ["kube-system", "team;touch-bad", "../default"])
def test_recipe_namespaces_are_validated(namespace: str) -> None:
    with pytest.raises(ValueError):
        sections("cilium", "dev", namespace, "net-check", ["akingscote.co.uk"], SYSTEM)


def test_context_import_and_copy_only_commands(client: TestClient) -> None:
    assert client.get("/api/contexts").json()["contexts"] == fake_contexts()["contexts"]
    imported = client.post("/api/clusters/import-context", json={"context": "other-local-context"})
    assert imported.status_code == 200
    profile = imported.json()
    repeated = client.post(
        "/api/clusters/import-context", json={"context": "other-local-context"}
    ).json()
    assert repeated["id"] == profile["id"]
    response = client.get(
        f"/api/clusters/{profile['id']}/products/cilium/commands",
        params={"namespace": "payments", "pod_name": "net-check"},
    )
    assert response.status_code == 200
    assert response.json()["context"] == "other-local-context"
    assert response.json()["mode"] == "copy-only"
    assert all(
        "other-local-context" in entry["command"]
        for group in response.json()["sections"]
        for entry in group["commands"]
        if entry["command"]
    )
    assert client.post("/api/execute", json={"command": "anything"}).status_code == 404
    assert (
        client.post("/api/clusters/import-context", json={"context": "missing"}).status_code == 422
    )
    assert (
        client.get(
            "/api/clusters/dev/products/cilium/commands", params={"namespace": "kube-system"}
        ).status_code
        == 422
    )


def test_missing_context_keeps_profiles_but_disables_commands(client: TestClient) -> None:
    profile = client.post("/api/clusters", json={"name": "planned"}).json()
    assert client.get(f"/api/clusters/{profile['id']}/products/cilium").status_code == 200
    assert client.get(f"/api/clusters/{profile['id']}/products/cilium/commands").status_code == 409


def test_import_context_handles_profile_name_collisions(tmp_path: Path) -> None:
    store = Store(tmp_path / "collision.db", REPOSITORY)
    original = store.save_cluster(ClusterInput(name="existing", context="another"))
    imported = store.import_context("existing")
    assert imported["context"] == "existing"
    assert imported["id"] != original["id"]
    assert store.cluster(original["id"])["context"] == "another"
    first = store.import_context("x" * 100 + "first")
    second = store.import_context("x" * 100 + "second")
    assert first["name"] != second["name"]
    assert len(second["name"]) <= 100
    assert store.import_context(second["context"])["id"] == second["id"]


def test_missing_kubectl_reports_unavailable_without_losing_profiles(tmp_path: Path) -> None:
    def unavailable() -> dict:
        return {"status": "unavailable", "contexts": [], "error": "kubectl is missing"}

    with TestClient(
        create_app(tmp_path / "offline.db", REPOSITORY, context_reader=unavailable),
        base_url="http://localhost",
    ) as client:
        assert client.get("/api/clusters").status_code == 200
        assert client.get("/api/contexts").json()["status"] == "unavailable"
        assert client.get("/api/clusters/dev/products/cilium/commands").status_code == 503
