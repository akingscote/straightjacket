from dataclasses import replace

import pytest

from straightjacket.config import (
    ClusterConfig,
    CredentialGatewayConfig,
    DedicatedHostConfig,
    MonitoringConfig,
    NetworkConfig,
    PkiConfig,
    ProcessingConfig,
    SandboxControllerConfig,
    Settings,
    WorkloadConfig,
)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"workload_subnet_cidr": "192.168.0.0/25"}, "subnets must not overlap"),
        ({"system_subnet_cidr": "192.168.1.0/25"}, "inside the VNet"),
        ({"pod_cidr": "192.168.0.0/24"}, "must not overlap"),
        ({"service_cidr": "10.100.0.0/20", "dns_service_ip": "10.100.0.10"}, "must not overlap"),
        ({"dns_service_ip": "10.102.0.10"}, "usable service IP"),
        ({"dns_service_ip": "10.101.0.1"}, "Kubernetes service IP"),
        ({"pod_cidr": "172.30.0.0/16"}, "reserved ranges"),
        ({"shared_egress_denies": "false"}, "shared_egress_denies must be a boolean"),
    ],
)
def test_invalid_networks_fail_before_resource_creation(
    changes: dict[str, str], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        NetworkConfig(**changes)


def test_pod_capacity_includes_upgrade_surge() -> None:
    settings = Settings(
        "test",
        "subscription",
        "tenant",
        network=NetworkConfig(pod_cidr="10.100.0.0/21"),
        cluster=ClusterConfig(workload_autoscaling_enabled=False),
    )
    with pytest.raises(ValueError, match="upgrade surge"):
        replace(
            settings,
            cluster=ClusterConfig(
                system_nodes=4, workload_nodes=4, workload_autoscaling_enabled=False
            ),
        )


@pytest.mark.parametrize(
    ("network", "message"),
    [
        (NetworkConfig(pod_cidr="10.100.0.0/21"), "pod CIDR.*maximum scale"),
        (NetworkConfig(workload_subnet_cidr="192.168.0.128/29"), "workload subnet.*maximum"),
    ],
)
def test_network_capacity_covers_autoscaling_maximum(network: NetworkConfig, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        Settings("test", "subscription", "tenant", network=network)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"system_nodes": 0}, "positive integer"),
        ({"system_nodes": True}, "positive integer"),
        ({"system_vm_size": ""}, "explicit Azure"),
        ({"system_vm_size": 4}, "explicit Azure"),
        ({"workload_autoscaling_enabled": "true"}, "must be a boolean"),
        ({"workload_min_nodes": 0}, "positive integer"),
        ({"workload_max_nodes": 1.5}, "positive integer"),
        ({"workload_min_nodes": 7}, "minimum must not exceed"),
        ({"workload_nodes": 1}, "initial workload node count"),
        ({"workload_nodes": 7}, "initial workload node count"),
    ],
)
def test_invalid_autoscaling_configuration_fails_explicitly(
    changes: dict[str, object], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        ClusterConfig(**changes)


@pytest.mark.parametrize("domain", ["https://akingscote.co.uk", "*.akingscote.co.uk", "127.0.0.1"])
def test_allowlist_requires_exact_domain_names(domain: str) -> None:
    with pytest.raises(ValueError, match="exact lowercase DNS"):
        WorkloadConfig(allowed_domains=[domain])


@pytest.mark.parametrize(
    "domains", [["*.openai.com"], ["https://api.openai.com"], ["127.0.0.1"], "api.openai.com"]
)
def test_certificate_only_names_require_exact_dns_names(domains) -> None:
    with pytest.raises(ValueError, match="exact lowercase DNS"):
        PkiConfig(additional_domains=domains)


def test_certificate_names_do_not_change_workload_permissions() -> None:
    settings = Settings(
        "test",
        "subscription",
        "tenant",
        pki=PkiConfig(additional_domains=["api.openai.com", "akingscote.co.uk"]),
    )
    assert settings.inspection_certificate_domains == ["akingscote.co.uk", "api.openai.com"]
    assert settings.workload.allowed_domains == ["akingscote.co.uk"]


def test_default_deny_cannot_target_system_namespaces() -> None:
    with pytest.raises(ValueError, match="system namespace"):
        WorkloadConfig(namespace="kube-system")


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"enabled": "true"}, "must be a boolean"),
        ({"count": 0}, "positive integer"),
        ({"count": 1.5}, "positive integer"),
        ({"sku": ""}, "non-empty"),
        ({"zone": 1}, "quoted zone"),
    ],
)
def test_invalid_dedicated_host_configuration_fails_explicitly(
    changes: dict[str, object], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        DedicatedHostConfig(**changes)


@pytest.mark.parametrize("enabled", ["false", 0, None])
def test_monitoring_opt_in_requires_a_boolean(enabled: object) -> None:
    with pytest.raises(ValueError, match="monitoring.enabled must be a boolean"):
        MonitoringConfig(enabled=enabled)


@pytest.mark.parametrize(
    "changes",
    [
        {"level": "enabled"},
        {"level": True},
        {"enabled": True, "level": "platform"},
        {"storage_resource_ids": ["https://example.invalid/account"]},
        {"storage_resource_ids": "not-a-list"},
    ],
)
def test_invalid_monitoring_levels_and_storage_scopes_are_rejected(changes: dict) -> None:
    with pytest.raises(ValueError):
        MonitoringConfig(**changes)


def test_storage_diagnostics_cannot_target_another_subscription() -> None:
    identifier = (
        "/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/owned/"
        "providers/Microsoft.Storage/storageAccounts/ownedstorage/blobServices/default"
    )
    with pytest.raises(ValueError, match="this stack's subscription"):
        Settings(
            "test",
            "other-subscription",
            "tenant",
            monitoring=MonitoringConfig(
                level="platform",
                storage_resource_ids=[identifier],
            ),
        )
    with pytest.raises(ValueError, match="duplicate"):
        MonitoringConfig(level="platform", storage_resource_ids=[identifier, identifier])


def test_sandbox_controller_validates_managed_container() -> None:
    configured = SandboxControllerConfig(enabled=True, storage_container="evidence")
    assert configured.storage_container == "evidence"
    with pytest.raises(ValueError, match="Blob container"):
        SandboxControllerConfig(enabled=True, storage_container="Invalid_Name")
    with pytest.raises(ValueError, match="grant_deployer_downloads"):
        SandboxControllerConfig(grant_deployer_downloads="true")


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"enabled": "true"}, "boolean"),
        ({"enabled": True}, "vm_size is required"),
        ({"vm_size": ""}, "explicit Azure"),
        ({"vm_size": " Standard_D8s_v5"}, "explicit Azure"),
        ({"autoscaling_enabled": 1}, "boolean"),
        ({"nodes": True}, "positive integer"),
        ({"min_nodes": 0}, "positive integer"),
        ({"max_nodes": 2.5}, "positive integer"),
        ({"min_nodes": 3}, "minimum must not exceed"),
        ({"nodes": 3}, "initial processing node count"),
    ],
)
def test_processing_requires_explicit_sizing_and_independent_valid_bounds(
    changes: dict, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        ProcessingConfig(**changes)


def test_processing_cannot_silently_leave_dedicated_hosts() -> None:
    with pytest.raises(ValueError, match="Processing with Dedicated Hosts"):
        Settings(
            "test",
            "subscription",
            "tenant",
            processing=ProcessingConfig(enabled=True, vm_size="Standard_D8s_v5"),
            dedicated_host=DedicatedHostConfig(enabled=True),
        )


def test_processing_capacity_sums_shared_subnet_pools_and_all_surge_nodes() -> None:
    cluster = ClusterConfig(workload_nodes=1, workload_min_nodes=1, workload_max_nodes=2)
    processing = ProcessingConfig(enabled=True, vm_size="Standard_D8s_v5")
    settings = Settings(
        "test",
        "subscription",
        "tenant",
        cluster=cluster,
        network=NetworkConfig(pod_cidr="10.100.0.0/21"),
    )
    # Two system + two workload + two processing nodes need nine /24s including surge.
    with pytest.raises(ValueError, match="pod CIDR.*surge"):
        replace(settings, processing=processing)
    # /29 has three usable node addresses: enough for workloads+surge, not both pools.
    settings = replace(
        settings,
        network=NetworkConfig(workload_subnet_cidr="192.168.0.128/29"),
    )
    with pytest.raises(ValueError, match="workload subnet.*summed maximum"):
        replace(settings, processing=processing)
    # /28 fits six node+surge addresses without changing the existing VNet.
    assert (
        replace(
            settings,
            processing=processing,
            network=NetworkConfig(workload_subnet_cidr="192.168.0.128/28"),
        ).processing.capacity
        == 2
    )


def test_fixed_processing_capacity_uses_live_configured_count_not_unused_maximum() -> None:
    settings = Settings(
        "test",
        "subscription",
        "tenant",
        cluster=ClusterConfig(workload_nodes=1, workload_min_nodes=1, workload_max_nodes=1),
        processing=ProcessingConfig(
            enabled=True,
            vm_size="Standard_D8s_v5",
            nodes=1,
            autoscaling_enabled=False,
            max_nodes=100,
        ),
        network=NetworkConfig(pod_cidr="10.100.0.0/21"),
    )
    assert settings.processing.capacity == 1
    assert replace(settings, processing=ProcessingConfig(max_nodes=100)).processing.capacity == 0


def test_processing_namespace_is_reserved_but_lookalikes_are_workloads() -> None:
    with pytest.raises(ValueError, match="system namespace"):
        WorkloadConfig(namespace="straightjacket-processing")
    assert WorkloadConfig(namespace="straightjacket-processing-app").namespace.endswith("-app")


def test_credential_gateway_is_opt_in_and_version_pinned() -> None:
    config = CredentialGatewayConfig()
    assert not config.enabled
    with pytest.raises(ValueError, match="boolean"):
        CredentialGatewayConfig(enabled="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="pinned"):
        CredentialGatewayConfig(version="latest")
