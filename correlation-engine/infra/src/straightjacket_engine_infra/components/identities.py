from uuid import NAMESPACE_URL, uuid5

import pulumi
from pulumi_azure_native import authorization, managedidentity, resources

from straightjacket_engine_infra.components.network import Network
from straightjacket_engine_infra.config import Settings

NETWORK_CONTRIBUTOR = "4d97b98b-1d4f-4787-a291-c67834d212e7"
MANAGED_IDENTITY_OPERATOR = "f1a07417-d97a-45cb-824c-7a7467783830"
ACR_PULL = "7f951dda-4ed3-4680-a7ca-43fe172d538d"


def grant(
    name: str,
    scope: pulumi.Input[str],
    principal: pulumi.Input[str],
    role: str,
    parent: pulumi.Resource,
) -> authorization.RoleAssignment:
    values = pulumi.Output.all(scope, principal)
    return authorization.RoleAssignment(
        name,
        role_assignment_name=values.apply(
            lambda value: str(uuid5(NAMESPACE_URL, f"{value[0]}/{value[1]}/{role}"))
        ),
        scope=scope,
        principal_id=principal,
        principal_type="ServicePrincipal",
        role_definition_id=pulumi.Output.from_input(scope).apply(
            lambda value: (
                f"/subscriptions/{value.split('/')[2]}"
                f"/providers/Microsoft.Authorization/roleDefinitions/{role}"
            )
        ),
        opts=pulumi.ResourceOptions(parent=parent),
    )


class Identities(pulumi.ComponentResource):
    def __init__(
        self,
        settings: Settings,
        group: resources.ResourceGroup,
        network: Network,
        opts: pulumi.ResourceOptions,
    ) -> None:
        super().__init__("straightjacket-engine:azure:Identities", "engine-identities", None, opts)
        identities = [
            managedidentity.UserAssignedIdentity(
                f"engine-{role}-identity",
                resource_group_name=group.name,
                resource_name_=f"{settings.name}-{role}",
                location=group.location,
                tags=settings.tags,
                opts=pulumi.ResourceOptions(parent=self),
            )
            for role in ("control-plane", "kubelet")
        ]
        self.control_plane, self.kubelet = identities
        self.network_role = grant(
            "engine-network-role",
            network.vnet.id,
            self.control_plane.principal_id,
            NETWORK_CONTRIBUTOR,
            self,
        )
        self.kubelet_role = grant(
            "engine-kubelet-role",
            self.kubelet.id,
            self.control_plane.principal_id,
            MANAGED_IDENTITY_OPERATOR,
            self,
        )
        self.register_outputs({"kubelet_principal_id": self.kubelet.principal_id})
