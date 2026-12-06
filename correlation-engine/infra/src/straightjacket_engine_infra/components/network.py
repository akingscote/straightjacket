import pulumi
from pulumi_azure_native import network, resources

from straightjacket_engine_infra.config import Settings


class Network(pulumi.ComponentResource):
    def __init__(
        self, settings: Settings, group: resources.ResourceGroup, opts: pulumi.ResourceOptions
    ) -> None:
        super().__init__("straightjacket-engine:azure:Network", "engine-network", None, opts)
        child = pulumi.ResourceOptions(parent=self)
        rules = [
            network.SecurityRuleArgs(
                name="deny-node-ssh",
                priority=100,
                access="Deny",
                direction="Inbound",
                protocol="Tcp",
                source_port_range="*",
                destination_port_range="22",
                source_address_prefix="*",
                destination_address_prefix="*",
            )
        ]
        for index, (source, destination) in enumerate(
            (
                (settings.network.vnet_cidr, settings.network.vnet_cidr),
                (settings.network.vnet_cidr, settings.network.pod_cidr),
                (settings.network.pod_cidr, settings.network.vnet_cidr),
                (settings.network.pod_cidr, settings.network.pod_cidr),
            )
        ):
            rules.append(
                network.SecurityRuleArgs(
                    name=f"engine-overlay-{index}",
                    priority=200 + index,
                    access="Allow",
                    direction="Inbound",
                    protocol="*",
                    source_port_range="*",
                    destination_port_range="*",
                    source_address_prefix=source,
                    destination_address_prefix=destination,
                )
            )
        nsg = network.NetworkSecurityGroup(
            "engine-node-nsg",
            resource_group_name=group.name,
            network_security_group_name=f"{settings.name}-nodes-nsg",
            location=group.location,
            security_rules=rules,
            tags=settings.tags,
            opts=child,
        )
        self.vnet = network.VirtualNetwork(
            "engine-vnet",
            resource_group_name=group.name,
            virtual_network_name=f"{settings.name}-vnet",
            location=group.location,
            address_space=network.AddressSpaceArgs(address_prefixes=[settings.network.vnet_cidr]),
            subnets=[
                network.SubnetArgs(
                    name=name,
                    address_prefix=cidr,
                    network_security_group=network.NetworkSecurityGroupArgs(id=nsg.id),
                )
                for name, cidr in (
                    ("system", settings.network.system_subnet_cidr),
                    ("processing", settings.network.processing_subnet_cidr),
                )
            ],
            tags=settings.tags,
            opts=child,
        )
        self.system_subnet = pulumi.Output.concat(self.vnet.id, "/subnets/system")
        self.processing_subnet = pulumi.Output.concat(self.vnet.id, "/subnets/processing")
        self.register_outputs({"vnet_id": self.vnet.id})
