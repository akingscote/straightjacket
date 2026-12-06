import uuid

import pulumi
from pulumi_azure_native import operationalinsights, resources, securityinsights

from straightjacket.assets import read_text
from straightjacket.config import Settings


class Sentinel(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        settings: Settings,
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        super().__init__("straightjacket:azure:Sentinel", name, None, opts)
        self.resource_group = resources.ResourceGroup(
            f"{name}-rg",
            resource_group_name=f"{settings.name}-sentinel-rg",
            location=settings.location,
            opts=pulumi.ResourceOptions(parent=self),
        )
        self.workspace = operationalinsights.Workspace(
            f"{name}-workspace",
            resource_group_name=self.resource_group.name,
            location=self.resource_group.location,
            retention_in_days=30,
            sku=operationalinsights.WorkspaceSkuArgs(name="PerGB2018"),
            opts=pulumi.ResourceOptions(parent=self),
        )
        self.onboarding: securityinsights.SentinelOnboardingState | None = None
        self.shadow_alert: securityinsights.ScheduledAlertRule | None = None
        if settings.monitoring.runtime_enabled:
            self.enable_runtime_detections(name, settings)
        self.register_outputs(
            {"workspace_id": self.workspace.id, "workspace_name": self.workspace.name}
        )

    def enable_runtime_detections(self, name: str, settings: Settings) -> None:
        self.onboarding = securityinsights.SentinelOnboardingState(
            f"{name}-onboarding",
            resource_group_name=self.resource_group.name,
            workspace_name=self.workspace.name,
            sentinel_onboarding_state_name="default",
            customer_managed_key=False,
            opts=pulumi.ResourceOptions(parent=self),
        )
        self.shadow_alert = securityinsights.ScheduledAlertRule(
            f"{name}-shadow-alert",
            resource_group_name=self.resource_group.name,
            workspace_name=self.workspace.name,
            rule_id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"{settings.name}/shadow-file-activity")),
            kind="Scheduled",
            display_name="Unusual shadow file activity",
            description="Flags /etc/shadow access observed by Tetragon.",
            enabled=True,
            severity="Medium",
            tactics=["CredentialAccess"],
            techniques=["T1003.008"],
            query=read_text("monitoring/queries/shadow-file-activity.kql"),
            query_frequency="PT5M",
            query_period="P1D",
            trigger_operator=securityinsights.TriggerOperator.GREATER_THAN,
            trigger_threshold=0,
            suppression_enabled=True,
            suppression_duration="PT5H",
            incident_configuration=securityinsights.IncidentConfigurationArgs(
                create_incident=True,
                grouping_configuration=securityinsights.GroupingConfigurationArgs(
                    enabled=True,
                    lookback_duration="P1D",
                    matching_method="AllEntities",
                    reopen_closed_incident=False,
                ),
            ),
            opts=pulumi.ResourceOptions(parent=self, depends_on=[self.onboarding]),
        )
