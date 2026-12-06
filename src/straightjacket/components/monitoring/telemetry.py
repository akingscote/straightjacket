from collections.abc import Mapping

import pulumi
import pulumi_kubernetes as k8s
from pulumi_azure_native import monitor
from pulumi_azure_native_containerservice_v20260502preview import containerservice as aks

from straightjacket.assets import read_yaml
from straightjacket.components.addons import Addons
from straightjacket.components.aks import Aks
from straightjacket.components.identities import MONITORING_METRICS_PUBLISHER, assign_role
from straightjacket.components.monitoring.sentinel import Sentinel
from straightjacket.config import Settings


def monitoring_principal(
    profiles: Mapping[str, aks.outputs.ManagedClusterAddonProfileResponse] | None,
) -> str:
    if profiles is None or "omsagent" not in profiles:
        raise ValueError("AKS returned no Container Insights add-on profile.")
    principal = profiles["omsagent"].identity.object_id
    if not principal:
        raise ValueError("AKS returned no managed identity for Container Insights.")
    return principal


class Telemetry(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        settings: Settings,
        cluster: Aks,
        addons: Addons,
        sentinel: Sentinel,
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        super().__init__("straightjacket:monitoring:Telemetry", name, None, opts)
        streams = [
            "Microsoft-ContainerLogV2",
            "Microsoft-KubeEvents",
            "Microsoft-KubePodInventory",
        ]
        self.rule = monitor.DataCollectionRule(
            name,
            data_collection_rule_name=f"{settings.name}-container-insights",
            resource_group_name=sentinel.resource_group.name,
            location=sentinel.resource_group.location,
            kind="Linux",
            destinations=monitor.DataCollectionRuleDestinationsArgs(
                log_analytics=[
                    monitor.LogAnalyticsDestinationArgs(
                        name="ciworkspace", workspace_resource_id=sentinel.workspace.id
                    )
                ]
            ),
            data_flows=[monitor.DataFlowArgs(streams=streams, destinations=["ciworkspace"])],
            data_sources=monitor.DataCollectionRuleDataSourcesArgs(
                extensions=[
                    monitor.ExtensionDataSourceArgs(
                        name="ContainerInsightsExtension",
                        extension_name="ContainerInsights",
                        streams=streams,
                        extension_settings={
                            "dataCollectionSettings": {
                                "interval": "1m",
                                "namespaceFilteringMode": "Off",
                                "enableContainerLogV2": True,
                            }
                        },
                    )
                ]
            ),
            opts=pulumi.ResourceOptions(parent=self),
        )
        self.publisher_role = assign_role(
            f"{name}-publisher-role",
            settings.subscription_id,
            self.rule.id,
            cluster.cluster.addon_profiles.apply(monitoring_principal),
            MONITORING_METRICS_PUBLISHER,
            pulumi.ResourceOptions(parent=self),
        )
        self.association = monitor.DataCollectionRuleAssociation(
            f"{name}-association",
            association_name=f"{settings.name}-container-insights",
            resource_uri=cluster.cluster.id,
            data_collection_rule_id=self.rule.id,
            opts=pulumi.ResourceOptions(parent=self, depends_on=[self.publisher_role]),
        )
        configmap = read_yaml("monitoring/container-insights-configmap.yaml")
        self.agent_config = k8s.core.v1.ConfigMap(
            f"{name}-agent-config",
            metadata=configmap["metadata"],
            data=configmap["data"],
            opts=pulumi.ResourceOptions(
                parent=self,
                provider=cluster.kubernetes_provider,
                depends_on=[self.association, addons.tetragon],
            ),
        )
        self.register_outputs({"data_collection_rule_id": self.rule.id})
