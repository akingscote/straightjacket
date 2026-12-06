import pulumi
from pulumi_azure_native import compute, resources

from straightjacket.config import Settings


class DedicatedHosts(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        settings: Settings,
        resource_group: resources.ResourceGroup,
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        super().__init__("straightjacket:azure:DedicatedHosts", name, None, opts)
        config = settings.dedicated_host
        self.host_group = compute.DedicatedHostGroup(
            f"{name}-group",
            host_group_name=f"{settings.name}-hosts",
            resource_group_name=resource_group.name,
            location=resource_group.location,
            platform_fault_domain_count=1,
            support_automatic_placement=True,
            zones=[config.zone] if config.zone is not None else None,
            opts=pulumi.ResourceOptions(
                parent=self,
                replace_on_changes=["zones"],
                delete_before_replace=True,
            ),
        )
        self.hosts = [
            compute.DedicatedHost(
                f"{name}-{index}",
                host_name=f"{settings.name}-host-{index}",
                host_group_name=self.host_group.name,
                resource_group_name=resource_group.name,
                location=resource_group.location,
                sku=compute.SkuArgs(name=config.sku),
                platform_fault_domain=0,
                auto_replace_on_failure=True,
                opts=pulumi.ResourceOptions(parent=self),
            )
            for index in range(config.count)
        ]
        self.register_outputs({"host_group_id": self.host_group.id})
