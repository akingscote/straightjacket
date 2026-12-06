import base64

import pulumi
import pulumi_azure_native_containerservice_v20260502preview as aks_sdk
import pulumi_kubernetes as k8s
from pulumi_azure_native import resources
from pulumi_azure_native_containerservice_v20260502preview import containerservice as aks

from straightjacket.components.dedicated_hosts import DedicatedHosts
from straightjacket.components.identities import Identities
from straightjacket.components.network import Network
from straightjacket.config import Settings
from straightjacket.namespaces import PROCESSING_POOL_NAME, PROCESSING_TAINT_KEY


def decode_kubeconfig(result: aks.ListManagedClusterAdminCredentialsResult) -> str:
    if not result.kubeconfigs:
        raise ValueError("AKS returned no admin kubeconfig.")
    return base64.b64decode(result.kubeconfigs[0].value, validate=True).decode("utf-8")


class Aks(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        settings: Settings,
        resource_group: resources.ResourceGroup,
        network: Network,
        identities: Identities,
        azure_provider: aks_sdk.Provider,
        opts: pulumi.ResourceOptions | None = None,
        *,
        dedicated_hosts: DedicatedHosts | None = None,
        monitoring_workspace_id: pulumi.Input[str] | None = None,
    ) -> None:
        super().__init__("straightjacket:azure:Aks", name, None, opts)
        node_security = aks.AgentPoolSecurityProfileArgs(enable_secure_boot=True, enable_vtpm=True)
        node_upgrades = aks.AgentPoolUpgradeSettingsArgs(max_surge="1")
        host_group_id = dedicated_hosts.host_group.id if dedicated_hosts is not None else None
        zones = (
            [settings.dedicated_host.zone]
            if dedicated_hosts is not None and settings.dedicated_host.zone is not None
            else None
        )
        cluster_dependencies: list[pulumi.Resource] = [
            identities.cluster_role,
            identities.kubelet_role,
        ]
        if dedicated_hosts is not None:
            cluster_dependencies.extend(dedicated_hosts.hosts)
        self.cluster = aks.ManagedCluster(
            name,
            resource_group_name=resource_group.name,
            resource_name_=settings.name,
            location=resource_group.location,
            dns_prefix=settings.name,
            kubernetes_version=settings.cluster.kubernetes_version,
            sku=aks.ManagedClusterSKUArgs(name="Base", tier="Free"),
            enable_rbac=True,
            disable_local_accounts=False,
            api_server_access_profile=aks.ManagedClusterAPIServerAccessProfileArgs(
                authorized_ip_ranges=settings.cluster.authorized_ip_ranges,
                disable_run_command=True,
            ),
            identity=aks.ManagedClusterIdentityArgs(
                type="UserAssigned",
                user_assigned_identities=[identities.control_plane.id],
            ),
            identity_profile={
                "kubeletidentity": aks.UserAssignedIdentityArgs(
                    client_id=identities.kubelet.client_id,
                    object_id=identities.kubelet.principal_id,
                    resource_id=identities.kubelet.id,
                )
            },
            addon_profiles={
                "omsagent": aks.ManagedClusterAddonProfileArgs(
                    enabled=monitoring_workspace_id is not None,
                    config=(
                        {
                            "logAnalyticsWorkspaceResourceID": monitoring_workspace_id,
                            "useAADAuth": "true",
                        }
                        if monitoring_workspace_id is not None
                        else None
                    ),
                ),
                "azurepolicy": aks.ManagedClusterAddonProfileArgs(enabled=False),
                "azureKeyvaultSecretsProvider": aks.ManagedClusterAddonProfileArgs(
                    enabled=True,
                    config={
                        "enableSecretRotation": "true",
                        "rotationPollInterval": settings.pki.rotation_poll_interval,
                    },
                ),
            },
            network_profile=aks.ContainerServiceNetworkProfileArgs(
                network_plugin="none",
                kube_proxy_config=aks.ContainerServiceNetworkProfileKubeProxyConfigArgs(
                    enabled=False
                ),
                pod_cidr=settings.network.pod_cidr,
                service_cidr=settings.network.service_cidr,
                dns_service_ip=settings.network.dns_service_ip,
                load_balancer_sku="standard",
                outbound_type="loadBalancer",
            ),
            agent_pool_profiles=[
                aks.ManagedClusterAgentPoolProfileArgs(
                    name="system",
                    count=settings.cluster.system_nodes,
                    enable_auto_scaling=False,
                    upgrade_settings=node_upgrades,
                    vm_size=settings.cluster.system_vm_size or settings.cluster.vm_size,
                    security_profile=node_security,
                    host_group_id=host_group_id,
                    availability_zones=zones,
                    mode="System",
                    os_sku="Ubuntu",
                    os_type="Linux",
                    type="VirtualMachineScaleSets",
                    enable_node_public_ip=False,
                    enable_fips=False,
                    node_taints=["CriticalAddonsOnly=true:NoSchedule"],
                    vnet_subnet_id=network.system_subnet_id,
                )
            ],
            oidc_issuer_profile=aks.ManagedClusterOIDCIssuerProfileArgs(enabled=True),
            security_profile=aks.ManagedClusterSecurityProfileArgs(
                workload_identity=aks.ManagedClusterSecurityProfileWorkloadIdentityArgs(
                    enabled=True
                )
            ),
            storage_profile=aks.ManagedClusterStorageProfileArgs(
                blob_csi_driver=aks.ManagedClusterStorageProfileBlobCSIDriverArgs(enabled=False),
                disk_csi_driver=aks.ManagedClusterStorageProfileDiskCSIDriverArgs(enabled=True),
                file_csi_driver=aks.ManagedClusterStorageProfileFileCSIDriverArgs(enabled=False),
                snapshot_controller=aks.ManagedClusterStorageProfileSnapshotControllerArgs(
                    enabled=True
                ),
            ),
            opts=pulumi.ResourceOptions(
                parent=self,
                provider=azure_provider,
                depends_on=cluster_dependencies,
                replace_on_changes=["agentPoolProfiles"],
                delete_before_replace=True,
                custom_timeouts=pulumi.CustomTimeouts(create="60m", update="60m", delete="60m"),
            ),
        )
        self.workload_pool = aks.AgentPool(
            f"{name}-workloads",
            resource_group_name=resource_group.name,
            resource_name_=self.cluster.name,
            agent_pool_name="workloads",
            count=settings.cluster.workload_nodes,
            vm_size=settings.cluster.vm_size,
            security_profile=node_security,
            host_group_id=host_group_id,
            availability_zones=zones,
            mode="User",
            os_sku="Ubuntu",
            os_type="Linux",
            type="VirtualMachineScaleSets",
            enable_auto_scaling=settings.cluster.workload_autoscaling_enabled,
            min_count=(
                settings.cluster.workload_min_nodes
                if settings.cluster.workload_autoscaling_enabled
                else None
            ),
            max_count=(
                settings.cluster.workload_max_nodes
                if settings.cluster.workload_autoscaling_enabled
                else None
            ),
            upgrade_settings=node_upgrades,
            enable_node_public_ip=False,
            vnet_subnet_id=network.workload_subnet_id,
            opts=pulumi.ResourceOptions(
                parent=self,
                provider=azure_provider,
                # AKS owns the running count after creation when autoscaling is enabled.
                ignore_changes=["count"] if settings.cluster.workload_autoscaling_enabled else [],
                replace_on_changes=["hostGroupID", "availabilityZones"],
                delete_before_replace=True,
            ),
        )
        self.processing_pool: aks.AgentPool | None = None
        if settings.processing.enabled:
            self.processing_pool = aks.AgentPool(
                f"{name}-processing",
                resource_group_name=resource_group.name,
                resource_name_=self.cluster.name,
                agent_pool_name=PROCESSING_POOL_NAME,
                count=settings.processing.nodes,
                vm_size=settings.processing.vm_size,
                security_profile=node_security,
                mode="User",
                os_sku="Ubuntu",
                os_type="Linux",
                type="VirtualMachineScaleSets",
                enable_auto_scaling=settings.processing.autoscaling_enabled,
                min_count=(
                    settings.processing.min_nodes
                    if settings.processing.autoscaling_enabled
                    else None
                ),
                max_count=(
                    settings.processing.max_nodes
                    if settings.processing.autoscaling_enabled
                    else None
                ),
                node_taints=[f"{PROCESSING_TAINT_KEY}=true:NoSchedule"],
                upgrade_settings=node_upgrades,
                enable_node_public_ip=False,
                vnet_subnet_id=network.workload_subnet_id,
                opts=pulumi.ResourceOptions(
                    parent=self,
                    provider=azure_provider,
                    ignore_changes=["count"] if settings.processing.autoscaling_enabled else [],
                    delete_before_replace=True,
                ),
            )
        credentials = aks.list_managed_cluster_admin_credentials_output(
            resource_group_name=resource_group.name,
            resource_name=self.cluster.name,
            opts=pulumi.InvokeOutputOptions(
                provider=azure_provider,
                parent=self,
                depends_on=[self.cluster],
            ),
        )
        self.kubeconfig: pulumi.Output[str] = pulumi.Output.secret(
            credentials.apply(decode_kubeconfig)
        )
        self.kubernetes_provider = k8s.Provider(
            f"{name}-kubernetes",
            kubeconfig=self.kubeconfig,
            enable_server_side_apply=True,
            opts=pulumi.ResourceOptions(parent=self),
        )
        self.register_outputs(
            {
                "cluster_id": self.cluster.id,
                "cluster_name": self.cluster.name,
                "kubeconfig": self.kubeconfig,
            }
        )
