import pulumi
from pulumi_azure_native import Provider, resources

from straightjacket_engine_infra.components.cluster import Cluster
from straightjacket_engine_infra.components.identities import Identities
from straightjacket_engine_infra.components.network import Network
from straightjacket_engine_infra.components.registry import Registry
from straightjacket_engine_infra.components.security import Security
from straightjacket_engine_infra.config import Settings
from straightjacket_engine_infra.discovery import Discovery


class EngineStack(pulumi.ComponentResource):
    def __init__(self, settings: Settings) -> None:
        provider = Provider(
            "engine-azure",
            subscription_id=settings.subscription_id,
            tenant_id=settings.tenant_id,
        )
        super().__init__(
            "straightjacket-engine:Stack",
            settings.name,
            None,
            pulumi.ResourceOptions(providers=[provider]),
        )
        child = pulumi.ResourceOptions(parent=self)
        self.resource_group = resources.ResourceGroup(
            "engine-resource-group",
            resource_group_name=f"{settings.name}-engine-rg",
            location=settings.location,
            tags=settings.tags,
            opts=child,
        )
        self.network = Network(settings, self.resource_group, child)
        self.identities = Identities(settings, self.resource_group, self.network, child)
        self.registry = Registry(settings, self.resource_group, self.identities, child)
        self.cluster = Cluster(settings, self.resource_group, self.network, self.identities, child)
        self.security = Security(self.cluster, child)
        self.discovery = Discovery(self.cluster, settings, child)
        self.outputs = {
            "engine_cluster_id": self.cluster.cluster.id,
            "engine_cluster_name": self.cluster.cluster.name,
            "engine_resource_group_name": self.resource_group.name,
            "engine_node_resource_group_name": self.cluster.cluster.node_resource_group,
            "engine_cluster_uid": self.discovery.uid,
            "engine_api_server": pulumi.Output.concat("https://", self.cluster.cluster.fqdn),
            "engine_api": self.discovery.api,
            "engine_api_service_ip": self.discovery.api["service_ip"],
            "engine_api_peer_cidrs": self.discovery.api["peer_cidrs"],
            "engine_api_cidrs": self.discovery.api["cidrs"],
            "engine_namespace": self.security.namespace.metadata.name,
            "engine_processing_pool_id": self.cluster.processing_pool.id,
            "engine_kubelet_principal_id": self.identities.kubelet.principal_id,
            "engine_registry_id": self.registry.resource_id,
            "engine_registry_login_server": self.registry.login_server,
            "engine_capacity_budget": settings.capacity,
            "engine_network": {
                "plugin": "azure",
                "mode": "overlay",
                "policy": "calico",
                "vnet_cidr": settings.network.vnet_cidr,
                "pod_cidr": settings.network.pod_cidr,
                "service_cidr": settings.network.service_cidr,
            },
        }
        self.register_outputs(self.outputs)
