import hashlib

import pulumi
from pulumi_azure_native import containerregistry, resources

from straightjacket_engine_infra.components.identities import ACR_PULL, Identities, grant
from straightjacket_engine_infra.config import Settings


class Registry(pulumi.ComponentResource):
    def __init__(
        self,
        settings: Settings,
        group: resources.ResourceGroup,
        identities: Identities,
        opts: pulumi.ResourceOptions,
    ) -> None:
        super().__init__("straightjacket-engine:azure:Registry", "engine-registry", None, opts)
        self.registry: containerregistry.Registry | None = None
        self.resource_id: pulumi.Input[str] | None = settings.registry.existing_resource_id
        self.login_server: pulumi.Output[str] | None = None
        if settings.registry.create_basic:
            suffix = hashlib.sha256(
                f"{settings.subscription_id}/{settings.name}".encode()
            ).hexdigest()[:20]
            self.registry = containerregistry.Registry(
                "engine-acr",
                registry_name="sjengine" + suffix,
                resource_group_name=group.name,
                location=group.location,
                sku=containerregistry.SkuArgs(name="Basic"),
                admin_user_enabled=False,
                public_network_access="Enabled",
                tags=settings.tags,
                opts=pulumi.ResourceOptions(parent=self),
            )
            self.resource_id = self.registry.id
            self.login_server = self.registry.login_server
        self.pull_role = (
            grant(
                "engine-acr-pull",
                self.resource_id,
                identities.kubelet.principal_id,
                ACR_PULL,
                self,
            )
            if self.resource_id is not None
            else None
        )
        self.register_outputs({"registry_id": self.resource_id, "login_server": self.login_server})
