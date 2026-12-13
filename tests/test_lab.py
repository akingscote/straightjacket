from pathlib import Path

import pulumi
import pytest
import yaml
from conftest import KUBECONFIG, LabMocks
from straightjacket_profiles.policies import ANNOTATIONS
from straightjacket_telemetry.policy import CapturePolicy
from test_profiles import baseline, publish

from straightjacket.assets import read_yaml
from straightjacket.components.identities import MANAGED_IDENTITY_OPERATOR
from straightjacket.config import (
    ClusterConfig,
    CredentialGatewayConfig,
    DedicatedHostConfig,
    NetworkConfig,
    PkiConfig,
    Settings,
)
from straightjacket.host_canaries import CANARIES
from straightjacket.lab import Lab
from straightjacket.namespaces import workload_endpoint_selector


@pulumi.runtime.test
def test_default_lab_preserves_networking_without_cloud_ingestion(
    mocks: LabMocks,
) -> pulumi.Output[None]:
    settings = Settings(
        "test",
        "subscription",
        "tenant",
        network=NetworkConfig(pod_cidr="10.102.0.0/18"),
    )
    lab = Lab(settings)

    def check(_values: list[object]) -> None:
        cluster = mocks.resources["aks"].inputs
        assert cluster["networkProfile"]["networkPlugin"] == "none"
        assert cluster["networkProfile"]["kubeProxyConfig"]["enabled"] is False
        assert cluster["networkProfile"]["podCidr"] == "10.102.0.0/18"
        assert "workloads-shared-egress-denies" not in mocks.resources
        assert not any(
            rule["direction"] == "Outbound"
            for rule in mocks.resources["network-workload-nsg"].inputs["securityRules"]
        )
        assert cluster["addonProfiles"]["omsagent"] == {"enabled": False}
        assert lab.monitoring is None
        assert lab.credential_gateway is None
        assert not any("envoy-gateway" in name for name in mocks.resources)
        assert "kubernetesVersion" not in cluster
        assert cluster["agentPoolProfiles"][0]["nodeTaints"] == [
            "CriticalAddonsOnly=true:NoSchedule"
        ]
        assert mocks.resources["aks"].typ.startswith(
            "azure-native_containerservice_v20260502preview:"
        )
        assert lab.dedicated_hosts is None
        assert lab.processing is None
        assert lab.aks.processing_pool is None
        assert "processing-namespace" not in mocks.resources
        assert "aks-processing" not in mocks.resources
        assert "processing-default-deny" in mocks.resources
        assert not any(
            resource.typ.endswith((":DedicatedHost", ":DedicatedHostGroup"))
            for resource in mocks.resources.values()
        )
        for pool in (
            cluster["agentPoolProfiles"][0],
            mocks.resources["aks-workloads"].inputs,
        ):
            assert "hostGroupID" not in pool
            assert pool["securityProfile"]["enableSecureBoot"] is True
            assert pool["securityProfile"]["enableVTPM"] is True

        values = mocks.resources["addons-cilium"].inputs["values"]
        assert values["kubeProxyReplacement"] is True
        assert values["k8sServiceHost"] == "mock.aks.example"
        assert not values["k8sServiceHost"].startswith("https://")
        assert values["ipam"]["operator"]["clusterPoolIPv4PodCIDRList"] == ["10.102.0.0/18"]
        operator_taints = {entry["key"] for entry in values["operator"]["tolerations"]}
        assert {"CriticalAddonsOnly", "node.kubernetes.io/not-ready"} <= operator_taints
        crds = [
            resource
            for resource in mocks.resources.values()
            if resource.typ == "kubernetes:apiextensions.k8s.io/v1:CustomResourceDefinition"
            and resource.inputs["metadata"]["name"].endswith(".gateway.networking.k8s.io")
        ]
        assert crds
        for crd in crds:
            assert any(
                urn.endswith("::" + crd.name) for urn in mocks.dependencies["addons-cilium"]
            ), f"Cilium must be removed before its {crd.name} CRD"
        marker = mocks.resources["deployed-profile"].inputs
        assert marker["data"] == settings.deployment_profile.marker()
        assert marker["metadata"]["namespace"] == "straightjacket-system"
        assert any(
            urn.endswith("::workloads-allowlist") for urn in mocks.dependencies["deployed-profile"]
        ), "The profile must not be recorded before its native configuration succeeds"
        stamped = set()
        for resource in mocks.resources.values():
            if not resource.typ.startswith("kubernetes:"):
                continue
            document = resource.inputs
            kind = document.get("kind", resource.typ.rsplit(":", 1)[-1])
            metadata = document.get("metadata", {})
            identity = "/".join((kind, metadata.get("namespace", ""), metadata.get("name", "")))
            binding = settings.deployment_profile.bindings.get(identity)
            if binding:
                for field, annotation in ANNOTATIONS.items():
                    assert metadata["annotations"][annotation] == binding[field]
                stamped.add(identity)
        assert stamped == set(settings.deployment_profile.bindings)
        telemetry = mocks.resources["sandbox-telemetry-policy"].inputs
        policy = CapturePolicy(yaml.safe_load(telemetry["data"]["policy.json"]))
        assert policy.profile == "workload-observation"
        installer = mocks.resources["sandbox-installer"].inputs["spec"]["template"]["spec"]
        volume = next(item for item in installer["volumes"] if item["name"] == "telemetry-policy")
        mount = next(
            item
            for item in installer["containers"][0]["volumeMounts"]
            if item["name"] == "telemetry-policy"
        )
        assert volume["configMap"]["name"] == telemetry["metadata"]["name"]
        assert mount["readOnly"] and mount["mountPath"] == "/telemetry-policy"
        assert any(
            urn.endswith("::sandbox-telemetry-policy")
            for urn in mocks.dependencies["sandbox-installer"]
        )

        role = mocks.resources["identities-kubelet-role"].inputs
        assert role["scope"].endswith("/identities-kubelet")
        assert role["roleDefinitionId"].endswith(MANAGED_IDENTITY_OPERATOR)
        assert role["principalId"] == _values[6]
        assert not any(
            resource.typ.startswith(
                (
                    "azure-native:operationalinsights:",
                    "azure-native:securityinsights:",
                    "azure-native:monitor:",
                )
            )
            or resource.name.startswith(("sentinel", "telemetry", "monitoring"))
            for resource in mocks.resources.values()
        )
        workloads = [
            resource
            for resource in mocks.resources.values()
            if resource.typ in ("kubernetes:apps/v1:Deployment", "kubernetes:apps/v1:StatefulSet")
        ]
        assert not workloads
        assert not any(
            resource.typ.endswith(":TracingPolicyNamespaced")
            for resource in mocks.resources.values()
        )
        observation = {
            resource.inputs["metadata"]["name"]: resource.inputs["spec"]
            for resource in mocks.resources.values()
            if resource.typ.endswith(":TracingPolicy")
        }
        assert observation.keys() == {"sj-profile-node-observation", "sj-host-canaries-v1"}
        canaries = observation["sj-host-canaries-v1"]
        assert canaries["nodeSelector"]["matchLabels"] == installer["nodeSelector"]
        assert canaries["options"] == [{"name": "policy-mode", "value": "monitor"}]
        (hook,) = canaries["kprobes"]
        assert hook["call"] == "security_file_open" and hook["message"] == "host_canary_access"
        assert hook["selectors"] == [
            {
                "matchArgs": [{"index": 0, "operator": "Equal", "values": list(CANARIES)}],
                "matchActions": [{"action": "Post"}],
            }
        ]
        assert any(
            urn.endswith("::addons-tetragon") for urn in mocks.dependencies["addons-host-canaries"]
        )
        assert all(
            action == {"action": "Post"}
            for probe in observation["sj-profile-node-observation"]["kprobes"]
            for selector in probe["selectors"]
            for action in selector["matchActions"]
        )

    return pulumi.Output.all(
        lab.aks.cluster.id,
        lab.addons.tetragon.id,
        lab.certificates.cache.id,
        lab.identities.kubelet_role.id,
        lab.network.vnet.id,
        lab.workloads.allowlist.id,
        lab.identities.control_plane.principal_id,
        lab.addons.gateway_crds.resources.apply(
            lambda resources: pulumi.Output.all(*(resource.urn for resource in resources.values()))
        ),
        lab.profile.record.id,
        lab.sandbox.installer.id,
        lab.addons.canary_policy.id,
    ).apply(check)


@pulumi.runtime.test
def test_shared_egress_denies_cover_the_same_transports_at_both_boundaries(
    mocks: LabMocks,
) -> pulumi.Output[None]:
    lab = Lab(
        Settings("test", "subscription", "tenant", network=NetworkConfig(shared_egress_denies=True))
    )

    def check(_values: list[object]) -> None:
        expected = {("TCP", "53"), ("UDP", "53"), ("TCP", "853"), ("UDP", "853"), ("UDP", "443")}
        rules = mocks.resources["network-workload-nsg"].inputs["securityRules"]
        outbound = [rule for rule in rules if rule["direction"] == "Outbound"]
        azure_ports = set()
        for rule in outbound:
            assert rule["access"] == "Deny" and rule["destinationAddressPrefix"] == "Internet"
            assert rule["sourceAddressPrefix"] == "*" and rule["sourcePortRange"] == "*"
            azure_ports.update(
                (rule["protocol"].upper(), port) for port in rule["destinationPortRanges"]
            )
        assert azure_ports == expected
        assert not any(
            rule["direction"] == "Outbound"
            for rule in mocks.resources["network-system-nsg"].inputs["securityRules"]
        )
        subnets = mocks.resources["network"].inputs["subnets"]
        assert {s["name"]: s["networkSecurityGroup"]["id"].rsplit("/", 1)[-1] for s in subnets} == {
            "system": "network-system-nsg",
            "workloads": "network-workload-nsg",
        }
        policy = mocks.resources["workloads-shared-egress-denies"].inputs
        assert policy["spec"] == read_yaml("policies/workloads/shared-egress-denies.yaml")["spec"]
        assert policy["spec"]["endpointSelector"] == workload_endpoint_selector()
        (deny,) = policy["spec"]["egressDeny"]
        assert deny["toEntities"] == ["world"]
        (port_rule,) = deny["toPorts"]
        assert {(p["protocol"], p["port"]) for p in port_rule["ports"]} == azure_ports

    assert lab.workloads.shared_egress_denies is not None
    return pulumi.Output.all(
        lab.network.vnet.id, lab.workloads.allowlist.id, lab.workloads.shared_egress_denies.id
    ).apply(check)


@pulumi.runtime.test
def test_optional_credential_gateway_is_internal_and_system_owned(
    mocks: LabMocks,
) -> pulumi.Output[None]:
    settings = Settings(
        "test",
        "subscription",
        "tenant",
        credential_gateway=CredentialGatewayConfig(enabled=True),
    )
    lab = Lab(settings)

    def check(_value: object) -> None:
        assert lab.credential_gateway is not None
        release = mocks.resources["credential-gateway-controller"].inputs
        assert release["version"] == "v1.10.0"
        assert release["namespace"] == "straightjacket-system"
        assert release["skipCrds"] is True
        values = release["values"]
        assert values["crds"]["enabled"] is False
        assert values["deployment"]["pod"]["nodeSelector"] == {"agentpool": "system"}
        assert values["config"]["envoyGateway"]["extensionApis"]["enableBackend"] is True
        crds = list(
            yaml.safe_load_all(
                (Path(__file__).resolve().parents[1] / "assets/envoy-gateway/crds.yaml").read_text()
            )
        )
        crds = [item for item in crds if item]
        assert len(crds) == 8
        assert all(item["metadata"]["name"].endswith("gateway.envoyproxy.io") for item in crds)
        assert any(
            "gateway.envoyproxy.io" in urn
            for urn in mocks.dependencies["credential-gateway-controller"]
        ), mocks.dependencies["credential-gateway-controller"]
        base = list(
            yaml.safe_load_all(
                (Path(__file__).resolve().parents[1] / "assets/envoy-gateway/base.yaml").read_text()
            )
        )
        proxy = next(item for item in base if item["kind"] == "EnvoyProxy")
        deployment = proxy["spec"]["provider"]["kubernetes"]["envoyDeployment"]
        assert deployment["replicas"] == 1
        assert deployment["pod"]["nodeSelector"] == {"agentpool": "system"}
        assert deployment["container"]["image"].endswith(
            "@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded"
        )
        gateway = next(item for item in base if item["kind"] == "Gateway")
        assert gateway["spec"]["listeners"][0]["allowedRoutes"]["namespaces"]["from"] == "Same"
        alias = next(item for item in base if item["kind"] == "Service")
        assert alias["spec"]["type"] == "ClusterIP"
        assert (
            alias["spec"]["selector"]["gateway.envoyproxy.io/owning-gateway-name"]
            == "credential-gateway"
        )

    return pulumi.Output.all(
        lab.credential_gateway.release.id, lab.credential_gateway.resources.resources
    ).apply(check)


@pulumi.runtime.test
def test_certificate_only_origin_is_not_a_global_egress_grant(
    mocks: LabMocks,
) -> pulumi.Output[None]:
    lab = Lab(
        Settings(
            "test",
            "subscription",
            "tenant",
            pki=PkiConfig(additional_domains=["api.openai.com"]),
        )
    )

    def check(_values: list[object]) -> None:
        command = mocks.resources["pki-bootstrap"].inputs["create"]
        assert "api.openai.com" in command
        allow = mocks.resources["workloads-allowlist"].inputs["spec"]["egress"][1]
        assert allow["toFQDNs"] == [{"matchName": "akingscote.co.uk"}]
        assert allow["toPorts"][0]["serverNames"] == ["akingscote.co.uk"]

    return pulumi.Output.all(lab.pki.bootstrap.urn, lab.workloads.allowlist.urn).apply(check)


@pulumi.runtime.test
def test_kubeconfig_stays_secret(mocks: LabMocks) -> pulumi.Output[None]:
    lab = Lab(Settings("test", "subscription", "tenant"))

    def check(values: list[object]) -> None:
        assert values[0] is True
        assert values[1] == KUBECONFIG

    return pulumi.Output.all(
        pulumi.Output.from_input(lab.aks.kubeconfig.is_secret()), lab.aks.kubeconfig
    ).apply(check)


@pulumi.runtime.test
def test_profile_dns_and_namespaced_policies_keep_native_dependencies(
    mocks: LabMocks,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> pulumi.Output[None]:
    value = baseline()
    value["dns"]["enabled"] = False
    value["dns_rules"] = [{"matchPattern": "*"}]
    for namespace in ("workloads", "team-a"):
        value["policies"].append(
            yaml.safe_dump(
                {
                    "apiVersion": "cilium.io/v2",
                    "kind": "CiliumNetworkPolicy",
                    "metadata": {"name": "sj-profile-peer", "namespace": namespace},
                    "spec": {
                        "endpointSelector": {"matchLabels": {"app": "client"}},
                        "egress": [{"toEndpoints": [{"matchLabels": {"app": "server"}}]}],
                    },
                }
            )
        )
    publish(tmp_path / "profiles", value, 1)
    monkeypatch.setattr("straightjacket.profiles.ASSET_ROOT", tmp_path)
    settings = Settings("test", "subscription", "tenant")
    lab = Lab(settings)

    def check(_record: str) -> None:
        egress = mocks.resources["workloads-allowlist"].inputs["spec"]["egress"]
        assert egress[0]["toPorts"][0]["rules"]["dns"] == [{"matchPattern": "*"}]
        assert egress[1]["toFQDNs"] == [{"matchName": "akingscote.co.uk"}]
        assert egress[1]["toPorts"][0]["originatingTLS"]["secret"]["name"] == "lab-origin-trust"
        extras = [
            resource
            for name, resource in mocks.resources.items()
            if name.startswith("profile-cilium-")
        ]
        assert {item.inputs["metadata"]["namespace"] for item in extras} == {"workloads", "team-a"}
        for item in extras:
            assert (
                item.inputs["metadata"]["labels"]["straightjacket.dev/managed-by"]
                == "profile-bundles"
            )
            assert any(
                urn.endswith("::" + item.name) for urn in mocks.dependencies["deployed-profile"]
            )

    return lab.profile.record.id.apply(check)


@pytest.mark.parametrize(
    ("enabled", "dedicated", "system_nodes", "system_vm_size"),
    [(True, True, 2, None), (True, False, 1, "Standard_D4s_v4"), (False, True, 2, None)],
)
@pulumi.runtime.test
def test_autoscaling_bounds_and_count_ownership(
    mocks: LabMocks,
    enabled: bool,
    dedicated: bool,
    system_nodes: int,
    system_vm_size: str | None,
) -> pulumi.Output[None]:
    lab = Lab(
        Settings(
            "test",
            "subscription",
            "tenant",
            cluster=ClusterConfig(
                vm_size="Standard_D2s_v4",
                system_vm_size=system_vm_size,
                system_nodes=system_nodes,
                workload_nodes=3,
                workload_autoscaling_enabled=enabled,
                workload_min_nodes=2,
                workload_max_nodes=5,
            ),
            dedicated_host=DedicatedHostConfig(enabled=dedicated),
        )
    )

    def check(_values: list[object]) -> None:
        system = mocks.resources["aks"].inputs["agentPoolProfiles"][0]
        workload = mocks.resources["aks-workloads"].inputs
        assert system["enableAutoScaling"] is False
        assert system["count"] == system_nodes
        assert system["vmSize"] == (system_vm_size or "Standard_D2s_v4")
        assert workload["vmSize"] == "Standard_D2s_v4"
        assert system["upgradeSettings"]["maxSurge"] == "1"
        assert workload["upgradeSettings"]["maxSurge"] == "1"
        assert workload["enableAutoScaling"] is enabled
        assert workload["count"] == 3
        if enabled:
            assert workload["minCount"] == 2
            assert workload["maxCount"] == 5
            assert mocks.ignored_changes["aks-workloads"] == ["count"]
        else:
            assert "minCount" not in workload
            assert "maxCount" not in workload
            assert mocks.ignored_changes["aks-workloads"] == []

    return pulumi.Output.all(lab.aks.cluster.id, lab.aks.workload_pool.id).apply(check)


@pytest.mark.parametrize(
    ("host_config", "vm_size"),
    [
        (DedicatedHostConfig(enabled=True), "Standard_D4s_v5"),
        (
            DedicatedHostConfig(enabled=True, sku="Dsv4-Type2", zone="2", count=2),
            "Standard_D4s_v4",
        ),
        (DedicatedHostConfig(enabled=False, zone="2", count=2), "Standard_D4s_v5"),
    ],
)
@pulumi.runtime.test
def test_every_pool_has_secure_boot_and_configurable_dedicated_placement(
    mocks: LabMocks, host_config: DedicatedHostConfig, vm_size: str
) -> pulumi.Output[None]:
    settings = Settings(
        "test",
        "subscription",
        "tenant",
        cluster=ClusterConfig(vm_size=vm_size),
        dedicated_host=host_config,
    )
    lab = Lab(settings)

    def check(values: list[object]) -> None:
        pools = [
            mocks.resources["aks"].inputs["agentPoolProfiles"][0],
            mocks.resources["aks-workloads"].inputs,
        ]
        for pool in pools:
            assert pool["securityProfile"]["enableSecureBoot"] is True
            assert pool["securityProfile"]["enableVTPM"] is True
            assert pool["vmSize"] == vm_size
            assert pool.get("hostGroupID") == values[2]
            assert pool.get("availabilityZones") == (
                [host_config.zone] if host_config.enabled and host_config.zone else None
            )
        hosts = [
            resource
            for resource in mocks.resources.values()
            if resource.typ.endswith(":DedicatedHost")
        ]
        if host_config.enabled:
            group = mocks.resources["dedicated-hosts-group"].inputs
            assert group["supportAutomaticPlacement"] is True
            assert group["platformFaultDomainCount"] == 1
            assert group.get("zones") == ([host_config.zone] if host_config.zone else None)
            assert len(hosts) == host_config.count
            assert all(host.inputs["sku"]["name"] == host_config.sku for host in hosts)
            assert all(host.inputs["hostGroupName"] == group["hostGroupName"] for host in hosts)
            assert set(mocks.hosts_at_cluster_registration) == {host.name for host in hosts}
        else:
            assert not hosts
            assert "dedicated-hosts-group" not in mocks.resources

    return pulumi.Output.all(
        lab.aks.cluster.id,
        lab.aks.workload_pool.id,
        lab.dedicated_hosts.host_group.id if lab.dedicated_hosts is not None else None,
    ).apply(check)


@pulumi.runtime.test
def test_empty_workloads_are_denied_except_inspected_https(mocks: LabMocks) -> pulumi.Output[None]:
    settings = Settings("test", "subscription", "tenant")
    lab = Lab(settings)

    def check(_values: list[object]) -> None:
        deny = mocks.resources["workloads-default-deny"].inputs
        assert "namespace" not in deny["metadata"]
        assert deny["kind"] == "CiliumClusterwideNetworkPolicy"
        assert deny["spec"]["endpointSelector"] == workload_endpoint_selector()
        assert deny["spec"]["enableDefaultDeny"] == {"ingress": True, "egress": True}
        assert deny["spec"]["ingress"] == deny["spec"]["egress"] == [{}]
        assert "ingressDeny" not in deny["spec"]
        assert "egressDeny" not in deny["spec"]
        for resource in (
            mocks.resources["workloads-allowlist"],
            next(
                resource
                for resource in mocks.resources.values()
                if resource.inputs.get("metadata", {}).get("name") == "sj-profile-external-http"
            ),
        ):
            policy = resource.inputs["spec"]
            assert {
                "key": "k8s:straightjacket.dev/egress-scope",
                "operator": "DoesNotExist",
            } in policy["endpointSelector"]["matchExpressions"]
        allow = mocks.resources["workloads-allowlist"].inputs["spec"]["egress"]
        assert allow[0]["toPorts"][0]["rules"]["dns"] == settings.deployment_profile.dns_rules
        assert allow[1]["toFQDNs"] == [{"matchName": "akingscote.co.uk"}]
        port = allow[1]["toPorts"][0]
        assert port["ports"] == [{"port": "443", "protocol": "TCP"}]
        assert port["serverNames"] == ["akingscote.co.uk"]
        assert port["terminatingTLS"]["secret"]["name"] == "lab-proxy-tls"
        assert port["originatingTLS"]["secret"]["name"] == "lab-origin-trust"
        values = mocks.resources["addons-cilium"].inputs["values"]
        assert values["gatewayAPI"]["enabled"] is True
        assert values["ingressController"]["enabled"] is False
        assert values["envoy"]["enabled"] is True

    return pulumi.Output.all(lab.workloads.allowlist.id, lab.profile.record.id).apply(check)
