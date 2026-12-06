import base64
from urllib.parse import urlsplit

import pulumi
import pulumi_kubernetes as k8s
import yaml
from pulumi_azure_native import containerservice as aks
from pulumi_azure_native import resources

from straightjacket_engine_infra.components.identities import Identities
from straightjacket_engine_infra.components.network import Network
from straightjacket_engine_infra.config import PROCESSING_TAINT, Settings


def decode_credentials(result: aks.ListManagedClusterAdminCredentialsResult, fqdn: str) -> str:
    if not result.kubeconfigs:
        raise ValueError("The engine cluster returned no administrator credentials.")
    text = base64.b64decode(result.kubeconfigs[0].value, validate=True).decode("utf-8")
    document = yaml.safe_load(text)
    clusters = document.get("clusters", [])
    users = document.get("users", [])
    contexts = document.get("contexts", [])
    if len(clusters) != 1 or len(users) != 1 or len(contexts) != 1:
        raise ValueError("Expected credentials scoped to exactly one engine cluster.")
    cluster = clusters[0]["cluster"]
    user = users[0].get("user", {})
    certificate_fields = {"client-certificate-data", "client-key-data"}
    server = urlsplit(cluster["server"])
    if (
        server.scheme != "https"
        or server.hostname != fqdn
        or server.username
        or server.password
        or server.query
        or server.fragment
        or server.port not in (None, 443)
        or server.path not in ("", "/")
        or cluster.get("insecure-skip-tls-verify", False)
        or not cluster.get("certificate-authority-data")
        or not certificate_fields <= set(user)
        or set(user) - certificate_fields - {"token"}
        or any(not isinstance(user[key], str) or not user[key] for key in certificate_fields)
        or contexts[0].get("context", {}).get("cluster") != clusters[0]["name"]
        or contexts[0].get("context", {}).get("user") != users[0]["name"]
        or document.get("current-context") != contexts[0]["name"]
    ):
        raise ValueError(
            "Engine provider credentials must use its verified HTTPS API and inline TLS."
        )
    # AKS can return an additional bearer token; retain only the verified certificate identity.
    return yaml.safe_dump(
        {
            "apiVersion": "v1",
            "kind": "Config",
            "clusters": [
                {
                    "name": clusters[0]["name"],
                    "cluster": {
                        "server": cluster["server"],
                        "certificate-authority-data": cluster["certificate-authority-data"],
                    },
                }
            ],
            "users": [
                {
                    "name": users[0]["name"],
                    "user": {key: user[key] for key in certificate_fields},
                }
            ],
            "contexts": [
                {
                    "name": contexts[0]["name"],
                    "context": {
                        "cluster": clusters[0]["name"],
                        "user": users[0]["name"],
                    },
                }
            ],
            "current-context": contexts[0]["name"],
        }
    )


class Cluster(pulumi.ComponentResource):
    def __init__(
        self,
        settings: Settings,
        group: resources.ResourceGroup,
        network: Network,
        identities: Identities,
        opts: pulumi.ResourceOptions,
    ) -> None:
        super().__init__("straightjacket-engine:azure:Cluster", "engine-cluster", None, opts)
        security = aks.AgentPoolSecurityProfileArgs(
            enable_secure_boot=True, enable_vtpm=True, ssh_access="Disabled"
        )
        upgrades = aks.AgentPoolUpgradeSettingsArgs(max_surge="1")
        self.cluster = aks.ManagedCluster(
            "engine-aks",
            resource_group_name=group.name,
            resource_name_=f"data-processing-straightjacket-{settings.name.removeprefix('sj-engine-')}",
            node_resource_group=f"{settings.name}-engine-nodes-rg",
            location=group.location,
            dns_prefix=settings.name,
            kubernetes_version=settings.kubernetes_version,
            sku=aks.ManagedClusterSKUArgs(name="Base", tier="Free"),
            enable_rbac=True,
            disable_local_accounts=False,
            api_server_access_profile=aks.ManagedClusterAPIServerAccessProfileArgs(
                authorized_ip_ranges=settings.authorized_api_cidrs,
                enable_private_cluster=False,
                disable_run_command=True,
            ),
            identity=aks.ManagedClusterIdentityArgs(
                type=aks.ResourceIdentityType.USER_ASSIGNED,
                user_assigned_identities=[identities.control_plane.id],
            ),
            identity_profile={
                "kubeletidentity": aks.UserAssignedIdentityArgs(
                    client_id=identities.kubelet.client_id,
                    object_id=identities.kubelet.principal_id,
                    resource_id=identities.kubelet.id,
                )
            },
            network_profile=aks.ContainerServiceNetworkProfileArgs(
                network_plugin="azure",
                network_plugin_mode="overlay",
                network_policy="calico",
                network_dataplane="azure",
                pod_cidr=settings.network.pod_cidr,
                service_cidr=settings.network.service_cidr,
                dns_service_ip=settings.network.dns_service_ip,
                ip_families=["IPv4"],
                load_balancer_sku="standard",
                outbound_type="loadBalancer",
            ),
            agent_pool_profiles=[
                aks.ManagedClusterAgentPoolProfileArgs(
                    name="system",
                    mode="System",
                    count=settings.system_nodes,
                    enable_auto_scaling=False,
                    vm_size=settings.system.vm_size,
                    os_sku="Ubuntu",
                    os_type="Linux",
                    os_disk_type="Managed",
                    os_disk_size_gb=64,
                    type="VirtualMachineScaleSets",
                    max_pods=110,
                    security_profile=security,
                    upgrade_settings=upgrades,
                    node_taints=["CriticalAddonsOnly=true:NoSchedule"],
                    enable_node_public_ip=False,
                    vnet_subnet_id=network.system_subnet,
                    tags=settings.tags,
                )
            ],
            addon_profiles={
                "omsagent": aks.ManagedClusterAddonProfileArgs(enabled=False),
                "azurepolicy": aks.ManagedClusterAddonProfileArgs(enabled=False),
            },
            azure_monitor_profile=aks.ManagedClusterAzureMonitorProfileArgs(
                metrics=aks.ManagedClusterAzureMonitorProfileMetricsArgs(enabled=False)
            ),
            security_profile=aks.ManagedClusterSecurityProfileArgs(
                defender=aks.ManagedClusterSecurityProfileDefenderArgs(
                    security_monitoring=aks.ManagedClusterSecurityProfileDefenderSecurityMonitoringArgs(
                        enabled=False
                    )
                )
            ),
            storage_profile=aks.ManagedClusterStorageProfileArgs(
                disk_csi_driver=aks.ManagedClusterStorageProfileDiskCSIDriverArgs(enabled=True),
                file_csi_driver=aks.ManagedClusterStorageProfileFileCSIDriverArgs(enabled=True),
                blob_csi_driver=aks.ManagedClusterStorageProfileBlobCSIDriverArgs(enabled=False),
                snapshot_controller=aks.ManagedClusterStorageProfileSnapshotControllerArgs(
                    enabled=True
                ),
            ),
            tags=settings.tags,
            opts=pulumi.ResourceOptions(
                parent=self,
                depends_on=[identities.network_role, identities.kubelet_role],
                replace_on_changes=["agentPoolProfiles", "networkProfile", "nodeResourceGroup"],
                delete_before_replace=True,
                custom_timeouts=pulumi.CustomTimeouts(create="60m", update="60m", delete="60m"),
            ),
        )
        self.processing_pool = aks.AgentPool(
            "engine-processing-pool",
            resource_group_name=group.name,
            resource_name_=self.cluster.name,
            agent_pool_name="processing",
            mode="User",
            count=settings.processing.initial_nodes,
            enable_auto_scaling=True,
            min_count=settings.processing.min_nodes,
            max_count=settings.processing.max_nodes,
            vm_size=settings.processing.vm_size,
            os_sku="Ubuntu",
            os_type="Linux",
            os_disk_type="Managed",
            os_disk_size_gb=128,
            type="VirtualMachineScaleSets",
            max_pods=110,
            security_profile=security,
            upgrade_settings=upgrades,
            node_taints=[f"{PROCESSING_TAINT}=true:NoSchedule"],
            enable_node_public_ip=False,
            vnet_subnet_id=network.processing_subnet,
            tags=settings.tags,
            opts=pulumi.ResourceOptions(
                parent=self,
                ignore_changes=["count"],
                replace_on_changes=["vmSize"],
                delete_before_replace=True,
            ),
        )
        credentials = aks.list_managed_cluster_admin_credentials_output(
            resource_group_name=group.name,
            resource_name=self.cluster.name,
            opts=pulumi.InvokeOutputOptions(parent=self, depends_on=[self.cluster]),
        )
        self.admin_kubeconfig: pulumi.Output[str] = pulumi.Output.secret(
            pulumi.Output.all(credentials, self.cluster.fqdn).apply(
                lambda values: decode_credentials(values[0], values[1])
            )
        )
        self.provider = k8s.Provider(
            "engine-kubernetes",
            kubeconfig=self.admin_kubeconfig,
            enable_server_side_apply=True,
            opts=pulumi.ResourceOptions(parent=self),
        )
        self.register_outputs({"cluster_id": self.cluster.id, "pool_id": self.processing_pool.id})
