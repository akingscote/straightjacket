import json
import runpy
from pathlib import Path

import pulumi
import pytest
import yaml
from conftest import LabMocks

from straightjacket.config import ClusterConfig, ProcessingConfig, Settings
from straightjacket.lab import Lab
from straightjacket.namespaces import (
    PROCESSING_NAMESPACE,
    PROCESSING_TAINT_KEY,
    workload_namespace_selector,
)


@pytest.mark.parametrize("autoscaling", [True, False])
@pulumi.runtime.test
def test_processing_is_independent_and_reuses_subnet_without_replacing_workload_capacity(
    mocks: LabMocks, autoscaling: bool
) -> pulumi.Output[None]:
    lab = Lab(
        Settings(
            "test",
            "subscription",
            "tenant",
            cluster=ClusterConfig(workload_nodes=1, workload_min_nodes=1, workload_max_nodes=2),
            processing=ProcessingConfig(
                enabled=True,
                vm_size="Standard_D8s_v5",
                autoscaling_enabled=autoscaling,
            ),
        )
    )
    assert lab.processing is not None

    def check(_values: list[object]) -> None:
        system = mocks.resources["aks"].inputs["agentPoolProfiles"][0]
        workload = mocks.resources["aks-workloads"].inputs
        processing = mocks.resources["aks-processing"].inputs
        assert system["count"] == 2 and system["enableAutoScaling"] is False
        assert workload["count"] == workload["minCount"] == 1
        assert workload["maxCount"] == 2
        assert workload["enableAutoScaling"] is True
        assert mocks.ignored_changes["aks-workloads"] == ["count"]
        assert processing["agentPoolName"] == "processing"
        assert processing["count"] == 1
        assert processing["vmSize"] == "Standard_D8s_v5"
        assert processing["mode"] == "User"
        assert processing["vnetSubnetID"] == workload["vnetSubnetID"]
        assert processing["vnetSubnetID"] != system["vnetSubnetID"]
        assert processing["upgradeSettings"] == {"maxSurge": "1"}
        assert processing["enableAutoScaling"] is autoscaling
        assert processing["securityProfile"] == {"enableSecureBoot": True, "enableVTPM": True}
        assert processing["nodeTaints"] == [f"{PROCESSING_TAINT_KEY}=true:NoSchedule"]
        assert processing["enableNodePublicIP"] is False
        assert "hostGroupID" not in processing
        if autoscaling:
            assert processing["minCount"] == 1 and processing["maxCount"] == 2
            assert mocks.ignored_changes["aks-processing"] == ["count"]
        else:
            assert "minCount" not in processing and "maxCount" not in processing
            assert mocks.ignored_changes["aks-processing"] == []

    return pulumi.Output.all(
        lab.aks.cluster.id,
        lab.aks.workload_pool.id,
        *(resource.urn for resource in lab.processing.dependencies),
    ).apply(check)


@pulumi.runtime.test
def test_processing_groundwork_is_restricted_and_deny_first_without_running_services(
    mocks: LabMocks,
) -> pulumi.Output[None]:
    lab = Lab(
        Settings(
            "test",
            "subscription",
            "tenant",
            processing=ProcessingConfig(enabled=True, vm_size="Standard_D8s_v5"),
        )
    )
    assert lab.processing is not None

    def check(_values: list[object]) -> None:
        namespace = mocks.resources["processing-namespace"].inputs["metadata"]
        assert namespace["name"] == PROCESSING_NAMESPACE
        assert namespace["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"
        assert namespace["labels"]["pod-security.kubernetes.io/enforce-version"] == "latest"
        namespace_deps = mocks.dependencies["processing-namespace"]
        for policy in (
            "pod-backstop",
            "namespace-backstop",
            "binding-backstop",
            "workload-placement-backstop",
        ):
            spec = mocks.resources[f"processing-{policy}"].inputs["spec"]
            assert spec["failurePolicy"] == "Fail"
            binding = mocks.resources[f"processing-{policy}-binding"].inputs["spec"]
            assert binding["validationActions"] == ["Deny"]
            assert any(urn.endswith(f"::processing-{policy}-binding") for urn in namespace_deps)
        pod_guard = mocks.resources["processing-pod-backstop"].inputs["spec"]
        assert pod_guard["matchConstraints"]["namespaceSelector"] == {
            "matchLabels": {"kubernetes.io/metadata.name": PROCESSING_NAMESPACE}
        }
        rules = pod_guard["matchConstraints"]["resourceRules"]
        assert {resource for rule in rules for resource in rule["resources"]} == {
            "pods",
            "pods/ephemeralcontainers",
            "replicationcontrollers",
            "deployments",
            "statefulsets",
            "daemonsets",
            "replicasets",
            "jobs",
            "cronjobs",
        }
        workload_guard = mocks.resources["processing-workload-placement-backstop"].inputs["spec"]
        assert workload_guard["matchConstraints"]["namespaceSelector"] == (
            workload_namespace_selector()
        )
        baseline = mocks.resources["processing-default-deny"].inputs
        assert baseline["kind"] == "CiliumClusterwideNetworkPolicy"
        assert "namespace" not in baseline["metadata"]
        assert baseline["spec"] == {
            "endpointSelector": {
                "matchLabels": {"k8s:io.kubernetes.pod.namespace": PROCESSING_NAMESPACE}
            },
            "enableDefaultDeny": {"ingress": True, "egress": True},
            "ingress": [{}],
            "egress": [{}],
        }
        dns = mocks.resources["processing-dns"].inputs["spec"]
        assert dns["egress"][0]["toEndpoints"] == [
            {
                "matchLabels": {
                    "k8s:io.kubernetes.pod.namespace": "kube-system",
                    "k8s:k8s-app": "kube-dns",
                }
            }
        ]
        assert not any(
            resource.inputs.get("metadata", {}).get("namespace") == PROCESSING_NAMESPACE
            and resource.typ.endswith(
                (
                    ":Pod",
                    ":Deployment",
                    ":StatefulSet",
                    ":Service",
                    ":ServiceAccount",
                    ":RoleBinding",
                )
            )
            for resource in mocks.resources.values()
        )
        for name in ("default-deny", "dns"):
            assert any(
                urn.endswith("::addons-cilium") for urn in mocks.dependencies[f"processing-{name}"]
            )
        assert any(urn.endswith("::processing-default-deny") for urn in namespace_deps), (
            "The clusterwide foundation must exist before the reserved namespace can be created"
        )
        assert any(
            urn.endswith("::processing-namespace") for urn in mocks.dependencies["processing-dns"]
        )

    return pulumi.Output.all(
        *(resource.urn for resource in lab.processing.dependencies),
    ).apply(check)


@pytest.mark.parametrize("enabled", [False, True])
@pulumi.runtime.test
def test_reserved_namespace_guards_exist_before_workload_exclusions_in_both_modes(
    mocks: LabMocks, enabled: bool
) -> pulumi.Output[None]:
    lab = Lab(
        Settings(
            "test",
            "subscription",
            "tenant",
            profile="development:latest" if enabled else "development:4",
            processing=ProcessingConfig(
                enabled=enabled,
                vm_size="Standard_D8s_v5" if enabled else None,
            ),
        )
    )

    def dependencies(name: str) -> set[str]:
        pending = [name]
        found: set[str] = set()
        while pending:
            current = pending.pop()
            for urn in mocks.dependencies.get(current, []):
                dependency = urn.rsplit("::", 1)[-1]
                if dependency not in found:
                    found.add(dependency)
                    pending.append(dependency)
        return found

    def check(_values: list[object]) -> None:
        reservation_bindings = {
            f"processing-{name}-binding"
            for name in (
                "pod-backstop",
                "namespace-backstop",
                "binding-backstop",
                "workload-placement-backstop",
            )
        }
        for name in ("pod-backstop", "namespace-backstop", "binding-backstop"):
            spec = mocks.resources[f"processing-{name}"].inputs["spec"]
            variables = {variable["name"]: variable["expression"] for variable in spec["variables"]}
            assert variables["processingEnabled"] == ("true" if enabled else "false")
            assert spec["failurePolicy"] == "Fail"
            assert mocks.resources[f"processing-{name}-binding"].inputs["spec"][
                "validationActions"
            ] == ["Deny"]
        binding_guard = mocks.resources["processing-binding-backstop"].inputs["spec"]
        assert binding_guard["matchConstraints"]["resourceRules"][0]["resources"] == [
            "pods/binding"
        ]
        foundation = mocks.resources["processing-default-deny"].inputs
        assert foundation["kind"] == "CiliumClusterwideNetworkPolicy"
        assert "namespace" not in foundation["metadata"]
        assert foundation["spec"]["endpointSelector"] == {
            "matchLabels": {"k8s:io.kubernetes.pod.namespace": PROCESSING_NAMESPACE}
        }
        assert reservation_bindings <= dependencies("processing-default-deny")
        if enabled:
            assert "ingressDeny" not in foundation["spec"]
            assert "egressDeny" not in foundation["spec"]
            assert lab.processing is not None
        else:
            assert foundation["spec"]["ingressDeny"] == [{"fromEntities": ["all"]}]
            assert foundation["spec"]["egressDeny"] == [{"toEntities": ["all"]}]
            assert "processing-namespace" not in mocks.resources
            assert "aks-processing" not in mocks.resources
            assert "processing-dns" not in mocks.resources
            assert lab.processing is None
            historical_allow = next(
                resource.inputs
                for resource in mocks.resources.values()
                if resource.inputs.get("metadata", {}).get("name") == "sj-profile-external-http"
            )
            assert (
                PROCESSING_NAMESPACE
                not in historical_allow["spec"]["endpointSelector"]["matchExpressions"][1]["values"]
            ), "The always-on deny must protect even a previously published allowance"
        for name in (
            "sandbox-gvisor-backstop",
            "sandbox-namespace-backstop",
            "sandbox-default-gvisor",
            "sandbox-kyverno",
            "workloads-default-deny",
            "workloads-allowlist",
            "workload-trust-generation",
            "deployed-profile",
        ):
            ancestors = dependencies(name)
            assert reservation_bindings <= ancestors, (name, ancestors)
            assert "processing-default-deny" in ancestors, (name, ancestors)

    return pulumi.Output.all(
        lab.profile.record.id,
        lab.sandbox.kyverno.id,
        *(resource.urn for resource in lab.processing_reservation.dependencies),
    ).apply(check)


@pulumi.runtime.test
def test_processing_exports_account_for_three_pool_surge_and_shared_subnet(
    mocks: LabMocks, monkeypatch: pytest.MonkeyPatch
) -> pulumi.Output[None]:
    infra = Path(__file__).resolve().parents[1] / "infra"
    config = yaml.safe_load((infra / "Pulumi.dev.yaml.example").read_text())["config"]
    config["straightjacket:processing"].update(enabled=True, vm_size="Standard_D8s_v5")
    pulumi.runtime.set_all_config(
        {
            key: value if isinstance(value, str) else json.dumps(value)
            for key, value in config.items()
        }
    )
    exports: dict[str, object] = {}
    monkeypatch.setattr(pulumi, "export", lambda name, value: exports.update({name: value}))
    program = runpy.run_path(str(infra / "__main__.py"))
    lab = program["lab"]

    def check(_values: list[object]) -> None:
        assert exports["processing_enabled"] is True
        assert exports["maximum_nodes_including_surge"] == 8
        assert exports["shared_workload_subnet_nodes_including_surge"] == 6
        assert exports["pod_cidr_node_allocations"] == 64
        assert exports["node_pool_capacity"] == {
            "system": {
                "vm_size": "Standard_D4s_v4",
                "initial": 1,
                "maximum": 1,
                "upgrade_surge": 1,
            },
            "workloads": {
                "vm_size": "Standard_D2s_v4",
                "initial": 1,
                "maximum": 2,
                "upgrade_surge": 1,
            },
            "processing": {
                "vm_size": "Standard_D8s_v5",
                "initial": 1,
                "maximum": 2,
                "upgrade_surge": 1,
            },
        }

    return pulumi.Output.all(
        *(resource.urn for resource in lab.processing.dependencies),
    ).apply(check)
