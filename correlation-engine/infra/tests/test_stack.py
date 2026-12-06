import ast
import json
import runpy
from dataclasses import replace
from pathlib import Path

import pulumi
import pytest
import yaml
from conftest import CLUSTER_UID, SUBSCRIPTION, TENANT, EngineMocks

from straightjacket_engine_infra.components.identities import (
    ACR_PULL,
    MANAGED_IDENTITY_OPERATOR,
    NETWORK_CONTRIBUTOR,
)
from straightjacket_engine_infra.config import PROJECT_DIRECTORY, RegistryConfig, Settings
from straightjacket_engine_infra.stack import EngineStack


@pytest.mark.parametrize("system_nodes", [1, 2])
@pulumi.runtime.test
def test_independent_graph_has_managed_cni_secure_pools_and_no_lab_services(
    mocks: EngineMocks, settings: Settings, system_nodes: int
) -> pulumi.Output[None]:
    engine = EngineStack(replace(settings, system_nodes=system_nodes))

    def check(_values: list) -> None:
        cluster = mocks.resources["engine-aks"].inputs
        assert cluster["resourceName"] == "data-processing-straightjacket-test"
        assert cluster["resourceGroupName"] == "sj-engine-test-engine-rg"
        assert cluster["nodeResourceGroup"] == "sj-engine-test-engine-nodes-rg"
        assert cluster["sku"] == {"name": "Base", "tier": "Free"}
        assert cluster["networkProfile"]["networkPlugin"] == "azure"
        assert cluster["networkProfile"]["networkPluginMode"] == "overlay"
        assert cluster["networkProfile"]["networkPolicy"] == "calico"
        assert cluster["networkProfile"]["networkDataplane"] == "azure"
        assert cluster["addonProfiles"]["omsagent"] == {"enabled": False}
        assert cluster["azureMonitorProfile"]["metrics"]["enabled"] is False
        assert cluster["securityProfile"]["defender"]["securityMonitoring"]["enabled"] is False
        assert cluster["storageProfile"] == {
            "diskCSIDriver": {"enabled": True},
            "fileCSIDriver": {"enabled": True},
            "blobCSIDriver": {"enabled": False},
            "snapshotController": {"enabled": True},
        }
        assert cluster["apiServerAccessProfile"]["authorizedIPRanges"] == ["8.8.8.8/32"]
        system = cluster["agentPoolProfiles"][0]
        processing = mocks.resources["engine-processing-pool"].inputs
        assert system["count"] == system_nodes and system["enableAutoScaling"] is False
        assert system["nodeTaints"] == ["CriticalAddonsOnly=true:NoSchedule"]
        assert processing["count"] == processing["minCount"] == 1
        assert processing["maxCount"] == 2 and processing["enableAutoScaling"] is True
        assert processing["nodeTaints"] == ["straightjacket.dev/processing=true:NoSchedule"]
        assert mocks.ignored_changes["engine-processing-pool"] == ["count"]
        assert system["vnetSubnetID"] != processing["vnetSubnetID"]
        for pool in (system, processing):
            assert pool["upgradeSettings"] == {"maxSurge": "1"}
            assert pool["securityProfile"] == {
                "enableSecureBoot": True,
                "enableVTPM": True,
                "sshAccess": "Disabled",
            }
            assert pool["osSKU"] == "Ubuntu"
            assert pool["enableNodePublicIP"] is False
            assert "hostGroupID" not in pool
        assert "engine-acr" not in mocks.resources and "engine-acr-pull" not in mocks.resources
        assert not any(
            resource.typ.endswith(
                (
                    ":Deployment",
                    ":StatefulSet",
                    ":DaemonSet",
                    ":Pod",
                    ":Release",
                    ":Workspace",
                    ":DedicatedHost",
                    ":DedicatedHostGroup",
                    ":Secret",
                    ":RuntimeClass",
                )
            )
            or "cilium.io" in resource.typ
            for resource in mocks.resources.values()
        )
        for resource in mocks.resources.values():
            if "tags" in resource.inputs:
                assert resource.inputs["tags"]["purpose"] == "independent-correlation-engine"
        network_role = mocks.resources["engine-network-role"].inputs
        assert network_role["scope"].endswith("/engine-vnet")
        assert network_role["roleDefinitionId"].endswith(NETWORK_CONTRIBUTOR)
        kubelet_role = mocks.resources["engine-kubelet-role"].inputs
        assert kubelet_role["scope"].endswith("/engine-kubelet-identity")
        assert kubelet_role["roleDefinitionId"].endswith(MANAGED_IDENTITY_OPERATOR)
        for role in ("engine-network-role", "engine-kubelet-role"):
            assert any(urn.endswith("::" + role) for urn in mocks.dependencies["engine-aks"])

    return pulumi.Output.all(
        engine.discovery.api,
        *(resource.urn for resource in engine.security.dependencies),
        engine.cluster.cluster.id,
    ).apply(check)


@pulumi.runtime.test
def test_namespace_security_and_only_standard_network_policies(
    mocks: EngineMocks, settings: Settings
) -> pulumi.Output[None]:
    engine = EngineStack(settings)

    def check(_values: list) -> None:
        metadata = mocks.resources["engine-namespace"].inputs["metadata"]
        assert metadata["name"] == "straightjacket-processing"
        assert metadata["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"
        for name in ("namespace-guard", "placement-guard"):
            assert mocks.resources[f"engine-{name}"].inputs["spec"]["failurePolicy"] == "Fail"
            assert mocks.resources[f"engine-{name}-binding"].inputs["spec"][
                "validationActions"
            ] == ["Deny"]
            assert any(
                urn.endswith(f"::engine-{name}-binding")
                for urn in mocks.dependencies["engine-namespace"]
            )
        deny = mocks.resources["engine-default-deny"].inputs["spec"]
        assert deny == {
            "podSelector": {},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [],
            "egress": [],
        }
        dns = mocks.resources["engine-cluster-dns"].inputs["spec"]["egress"]
        assert dns[0]["to"] == [
            {
                "namespaceSelector": {
                    "matchLabels": {"kubernetes.io/metadata.name": "kube-system"}
                },
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
            }
        ]
        assert {port["protocol"] for port in dns[0]["ports"]} == {"UDP", "TCP"}
        assert not any("ipBlock" in peer for rule in dns for peer in rule["to"])

    return pulumi.Output.all(*(resource.urn for resource in engine.security.dependencies)).apply(
        check
    )


@pulumi.runtime.test
def test_discovery_reads_only_own_cluster_and_never_exports_credentials(
    mocks: EngineMocks, settings: Settings
) -> pulumi.Output[None]:
    engine = EngineStack(settings)

    def check(values: list) -> None:
        assert values[0] == CLUSTER_UID
        assert values[1] == ["10.105.0.1/32", "10.106.0.4/32", "10.106.0.5/32"]
        assert values[2] is True
        assert mocks.reads == {
            "engine-cluster-identity": "kube-system",
            "engine-api-service": "default/kubernetes",
            "engine-api-endpoints": "default/kubernetes",
        }
        assert not any(
            term in key
            for key in engine.outputs
            for term in ("kubeconfig", "password", "credential")
        )
        assert len(mocks.calls) == 1
        assert mocks.calls[0].args["resourceGroupName"] == "sj-engine-test-engine-rg"
        assert mocks.calls[0].args["resourceName"] == "data-processing-straightjacket-test"

    return pulumi.Output.all(
        engine.discovery.uid,
        engine.outputs["engine_api_cidrs"],
        pulumi.Output.from_input(engine.cluster.admin_kubeconfig.is_secret()),
    ).apply(check)


@pytest.mark.parametrize("create", [False, True])
@pulumi.runtime.test
def test_registry_opt_in_grants_only_kubelet_pull_on_exact_scope(
    mocks: EngineMocks, settings: Settings, create: bool
) -> pulumi.Output[None]:
    external = (
        "/subscriptions/44444444-4444-4444-8444-444444444444/resourceGroups/registry-rg/"
        "providers/Microsoft.ContainerRegistry/registries/reviewedacr"
    )
    engine = EngineStack(
        replace(
            settings,
            registry=RegistryConfig(
                create_basic=create, existing_resource_id=None if create else external
            ),
        )
    )
    assert engine.registry.pull_role is not None

    def check(values: list) -> None:
        role = mocks.resources["engine-acr-pull"].inputs
        assert role["principalId"] == values[1]
        assert role["roleDefinitionId"].endswith(ACR_PULL)
        if create:
            registry = mocks.resources["engine-acr"].inputs
            assert registry["sku"] == {"name": "Basic"}
            assert registry["adminUserEnabled"] is False
            assert registry["resourceGroupName"] == "sj-engine-test-engine-rg"
            assert role["scope"].endswith("/engine-acr")
        else:
            assert "engine-acr" not in mocks.resources
            assert role["scope"] == external
            assert (
                "/subscriptions/44444444-4444-4444-8444-444444444444/" in role["roleDefinitionId"]
            )

    return pulumi.Output.all(
        engine.registry.pull_role.id, engine.identities.kubelet.principal_id
    ).apply(check)


def test_project_isolation_has_its_own_backend_and_no_lab_imports() -> None:
    root = Path(__file__).resolve().parents[1]
    project = yaml.safe_load((root / "Pulumi.yaml").read_text())
    assert project["name"] == "straightjacket-engine"
    assert project["backend"]["url"] == "file://./.state"
    assert project["runtime"]["options"]["virtualenv"] == ".venv"
    for path in (root / "src").rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            modules = (
                [item.name for item in node.names]
                if isinstance(node, ast.Import)
                else [node.module or ""]
                if isinstance(node, ast.ImportFrom)
                else []
            )
            assert all(
                module != "straightjacket" and not module.startswith("straightjacket.")
                for module in modules
            ), path


@pulumi.runtime.test
def test_thin_entrypoint_uses_only_own_config_and_public_outputs(
    mocks: EngineMocks, monkeypatch: pytest.MonkeyPatch
) -> pulumi.Output[None]:
    config = yaml.safe_load((PROJECT_DIRECTORY / "Pulumi.dev.yaml.example").read_text())["config"]
    config["azure-native:subscriptionId"] = SUBSCRIPTION
    config["azure-native:tenantId"] = TENANT
    config["straightjacket-engine:authorized_api_cidrs"] = ["8.8.8.8/32"]
    config["straightjacket-engine:system"]["vm_size"] = "Standard_D4s_v4"
    config["straightjacket-engine:processing"]["vm_size"] = "Standard_D8s_v4"
    pulumi.runtime.set_all_config(
        {
            key: value if isinstance(value, str) else json.dumps(value)
            for key, value in config.items()
        }
    )
    monkeypatch.setenv("PULUMI_BACKEND_URL", (PROJECT_DIRECTORY / ".state").as_uri())
    exports: dict[str, object] = {}
    monkeypatch.setattr(pulumi, "export", lambda name, value: exports.update({name: value}))
    prior_backend_exists = (PROJECT_DIRECTORY / ".state").exists()
    program = runpy.run_path(str(PROJECT_DIRECTORY / "__main__.py"))
    engine = program["engine"]

    def check(values: list) -> None:
        assert values[0] == CLUSTER_UID
        assert values[1] is False
        assert values[2] == "data-processing-straightjacket-dev"
        assert (PROJECT_DIRECTORY / ".state").exists() == prior_backend_exists
        assert "kubeconfig" not in exports
        assert "engine_api_cidrs" in exports
        assert (
            mocks.resources["engine-aks"].inputs["resourceGroupName"] == "sj-engine-dev-engine-rg"
        )
        assert mocks.resources["engine-aks"].inputs["agentPoolProfiles"][0]["count"] == 1

    return pulumi.Output.all(
        exports["engine_cluster_uid"],
        pulumi.Output.from_input(engine.discovery.uid.is_secret()),
        exports["engine_cluster_name"],
    ).apply(check)
