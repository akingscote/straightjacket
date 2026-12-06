import uuid

import pulumi
from pulumi_azure_native import authorization, managedidentity, resources

from straightjacket.config import Settings

CONTRIBUTOR = "b24988ac-6180-42a0-ab88-20f7382dd24c"
MANAGED_IDENTITY_OPERATOR = "f1a07417-d97a-45cb-824c-7a7467783830"
MONITORING_METRICS_PUBLISHER = "3913510d-42f4-4e42-8a64-420c390055eb"
KEY_VAULT_SECRETS_USER = "4633458b-17de-408a-b874-0445c86b69e6"
KEY_VAULT_SECRETS_OFFICER = "b86a8fe4-44ce-4948-aee5-eccb2c155cd7"
KEY_VAULT_CERTIFICATES_OFFICER = "a4417e6f-fecd-4de8-b567-7b0420556985"


def assign_role(
    name: str,
    subscription_id: str,
    scope: pulumi.Input[str],
    principal_id: pulumi.Input[str],
    role_id: str,
    opts: pulumi.ResourceOptions,
    principal_type: str | None = "ServicePrincipal",
) -> authorization.RoleAssignment:
    assignment_id = pulumi.Output.all(scope, principal_id).apply(
        lambda values: str(uuid.uuid5(uuid.NAMESPACE_URL, f"{values[0]}/{values[1]}/{role_id}"))
    )
    return authorization.RoleAssignment(
        name,
        role_assignment_name=assignment_id,
        scope=scope,
        principal_id=principal_id,
        principal_type=principal_type,
        role_definition_id=f"/subscriptions/{subscription_id}/providers/Microsoft.Authorization/roleDefinitions/{role_id}",
        opts=opts,
    )


class Identities(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        settings: Settings,
        resource_group: resources.ResourceGroup,
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        super().__init__("straightjacket:azure:Identities", name, None, opts)
        self.control_plane = managedidentity.UserAssignedIdentity(
            f"{name}-cluster",
            resource_group_name=resource_group.name,
            location=resource_group.location,
            resource_name_=f"{settings.name}-cluster",
            opts=pulumi.ResourceOptions(parent=self),
        )
        self.kubelet = managedidentity.UserAssignedIdentity(
            f"{name}-kubelet",
            resource_group_name=resource_group.name,
            location=resource_group.location,
            resource_name_=f"{settings.name}-kubelet",
            opts=pulumi.ResourceOptions(parent=self),
        )
        self.workload = managedidentity.UserAssignedIdentity(
            f"{name}-workload",
            resource_group_name=resource_group.name,
            location=resource_group.location,
            resource_name_=f"{settings.name}-wi-user",
            opts=pulumi.ResourceOptions(parent=self),
        )
        self.sandbox_controller = (
            managedidentity.UserAssignedIdentity(
                f"{name}-sandbox-controller",
                resource_group_name=resource_group.name,
                location=resource_group.location,
                resource_name_=f"{settings.name}-sandbox-controller",
                opts=pulumi.ResourceOptions(parent=self),
            )
            if settings.sandbox_controller.enabled
            else None
        )
        self.cluster_role = assign_role(
            f"{name}-cluster-role",
            settings.subscription_id,
            resource_group.id,
            self.control_plane.principal_id,
            CONTRIBUTOR,
            pulumi.ResourceOptions(parent=self),
        )
        self.kubelet_role = assign_role(
            f"{name}-kubelet-role",
            settings.subscription_id,
            self.kubelet.id,
            self.control_plane.principal_id,
            MANAGED_IDENTITY_OPERATOR,
            pulumi.ResourceOptions(parent=self),
        )
        self.register_outputs(
            {
                "control_plane_id": self.control_plane.id,
                "kubelet_id": self.kubelet.id,
                "workload_client_id": self.workload.client_id,
                **(
                    {"sandbox_controller_client_id": self.sandbox_controller.client_id}
                    if self.sandbox_controller is not None
                    else {}
                ),
            }
        )
