from ipaddress import IPv4Network

import pulumi

from straightjacket.config import Settings
from straightjacket.lab import Lab
from straightjacket.namespaces import SYSTEM_NAMESPACES

settings = Settings.from_pulumi()
lab = Lab(settings)

pulumi.export("cluster_name", lab.aks.cluster.name)
pulumi.export("profile_selector", settings.profile)
pulumi.export("profile", settings.deployment_profile.marker())
pulumi.export("resource_group_name", lab.resource_group.name)
pulumi.export(
    "dedicated_host_group_id",
    lab.dedicated_hosts.host_group.id if lab.dedicated_hosts is not None else None,
)
pulumi.export("vnet_id", lab.network.vnet.id)
pulumi.export("shared_egress_denies_enabled", settings.network.shared_egress_denies)
pulumi.export("monitoring_enabled", settings.monitoring.active)
pulumi.export("platform_diagnostics_enabled", settings.monitoring.platform_enabled)
pulumi.export("runtime_monitoring_enabled", settings.monitoring.runtime_enabled)
if lab.monitoring is not None:
    pulumi.export("monitoring_workspace_id", lab.monitoring.workspace.id)
    pulumi.export("monitoring_workspace_name", lab.monitoring.workspace.name)
    if settings.monitoring.runtime_enabled:
        pulumi.export("sentinel_workspace_id", lab.monitoring.workspace.id)
        pulumi.export("sentinel_workspace_name", lab.monitoring.workspace.name)
pulumi.export("workload_identity_client_id", lab.identities.workload.client_id)
pulumi.export("key_vault_name", lab.pki.vault.name)
pulumi.export("key_vault_id", lab.pki.vault.id)
pulumi.export("pki_directory", str(lab.pki.directory))
pulumi.export("allowed_domains", settings.workload.allowed_domains)
pulumi.export("inspection_certificate_domains", settings.inspection_certificate_domains)
pulumi.export("certificate_revision", settings.pki.certificate_revision)
pulumi.export("managed_tls_inspection_enabled", settings.pki.managed_inspection)
pulumi.export("inspection_gate_enabled", settings.inspection_gate.enabled)
if lab.inspection_gate is not None:
    pulumi.export("inspection_gate_revision", settings.inspection_revision)
    pulumi.export("inspection_gate_daemonset", lab.inspection_gate.daemonset.metadata.name)
    pulumi.export("inspection_http_topic", "sj.http.v1")
if lab.inspection is not None:
    pulumi.export("inspection_issuer", "straightjacket-system/straightjacket-inspection")
    pulumi.export("inspection_signing_vault_name", lab.inspection.vault.name)
pulumi.export("workload_namespace", settings.workload.namespace)
pulumi.export("bootstrap_workload_namespace", settings.workload.namespace)
pulumi.export("workload_scope", "all-non-system-namespaces")
pulumi.export("system_namespaces", list(SYSTEM_NAMESPACES))
pulumi.export("processing_enabled", settings.processing.enabled)
pulumi.export(
    "processing_reservation_network_policy",
    lab.processing_reservation.network_policy_name,
)
if lab.processing is not None:
    pulumi.export("processing_namespace", lab.processing.namespace.metadata.name)
    pulumi.export("processing_pool_id", lab.processing.pool.id)
workload_maximum = (
    settings.cluster.workload_max_nodes
    if settings.cluster.workload_autoscaling_enabled
    else settings.cluster.workload_nodes
)
pool_capacity = {
    "system": {
        "vm_size": settings.cluster.system_vm_size or settings.cluster.vm_size,
        "initial": settings.cluster.system_nodes,
        "maximum": settings.cluster.system_nodes,
        "upgrade_surge": 1,
    },
    "workloads": {
        "vm_size": settings.cluster.vm_size,
        "initial": settings.cluster.workload_nodes,
        "maximum": workload_maximum,
        "upgrade_surge": 1,
    },
}
if settings.processing.enabled:
    pool_capacity["processing"] = {
        "vm_size": settings.processing.vm_size,
        "initial": settings.processing.nodes,
        "maximum": settings.processing.capacity,
        "upgrade_surge": 1,
    }
pulumi.export("node_pool_capacity", pool_capacity)
pulumi.export(
    "maximum_nodes_including_surge",
    settings.cluster.system_nodes
    + workload_maximum
    + settings.processing.capacity
    + 2
    + int(settings.processing.enabled),
)
pulumi.export(
    "node_capacity_review",
    "Configured node counts, not quota verification. Review actual VM-family/regional vCPU "
    "and per-pool surge quotas, allocatable service capacity and /24 pod allocations.",
)
pulumi.export(
    "pod_cidr_node_allocations", 2 ** (24 - IPv4Network(settings.network.pod_cidr).prefixlen)
)
pulumi.export(
    "shared_workload_subnet_nodes_including_surge",
    workload_maximum + settings.processing.capacity + 1 + int(settings.processing.enabled),
)
pulumi.export("workload_runtime_class", lab.sandbox.runtime_class.metadata.name)
pulumi.export("gvisor_release", settings.sandbox.release)
pulumi.export("gvisor_telemetry_policy", lab.sandbox.telemetry_policy.metadata.name)
pulumi.export("host_canary_policy", lab.addons.canary_policy_name)
pulumi.export("sandbox_controller_enabled", settings.sandbox_controller.enabled)
pulumi.export("credential_gateway_enabled", settings.credential_gateway.enabled)
if lab.credential_gateway is not None:
    pulumi.export("credential_gateway_version", settings.credential_gateway.version)
    pulumi.export("credential_gateway_service", "straightjacket-system/credential-gateway")
if lab.sandbox_controller is not None:
    pulumi.export("sandbox_controller_daemonset", lab.sandbox_controller.daemonset.metadata.name)
    pulumi.export("sandbox_snapshot_container", settings.sandbox_controller.storage_container)
    pulumi.export("sandbox_snapshot_storage_account", lab.sandbox_controller.storage_account.name)
pulumi.export("workload_trust_configmap", lab.certificates.workload_trust.metadata.name)
pulumi.export("workload_trust_rotation", "review-and-recreate-pods; file mounts are snapshots")
pulumi.export("kubeconfig", lab.aks.kubeconfig)
pulumi.export(
    "get_credentials",
    pulumi.Output.format(
        "az aks get-credentials --subscription {0} --resource-group {1} "
        "--name {2} --overwrite-existing",
        settings.subscription_id,
        lab.resource_group.name,
        lab.aks.cluster.name,
    ),
)
