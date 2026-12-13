import pulumi
from pulumi_azure_native import network, resources

from straightjacket.assets import read_yaml
from straightjacket.config import Settings


class Network(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        settings: Settings,
        resource_group: resources.ResourceGroup,
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        super().__init__("straightjacket:azure:Network", name, None, opts)
        system_nsg = network.NetworkSecurityGroup(
            f"{name}-system-nsg",
            resource_group_name=resource_group.name,
            location=resource_group.location,
            network_security_group_name=f"{settings.name}-system-nsg",
            security_rules=[self._deny_ssh()],
            opts=pulumi.ResourceOptions(parent=self),
        )
        workload_nsg = network.NetworkSecurityGroup(
            f"{name}-workload-nsg",
            resource_group_name=resource_group.name,
            location=resource_group.location,
            network_security_group_name=f"{settings.name}-workload-nsg",
            security_rules=[
                self._deny_ssh(),
                self._allow("allow-internal", 1000, "VirtualNetwork", "VirtualNetwork"),
                self._allow("allow-internal-lb", 1100, "AzureLoadBalancer", "VirtualNetwork"),
                self._allow("allow-external-lb", 4096, "Internet", "*"),
                *(self._external_denies() if settings.network.shared_egress_denies else []),
            ],
            opts=pulumi.ResourceOptions(parent=self),
        )
        # Inline subnets avoid concurrent writes to the same VNet during initial creation.
        self.vnet = network.VirtualNetwork(
            name,
            resource_group_name=resource_group.name,
            location=resource_group.location,
            virtual_network_name=f"{settings.name}-vnet",
            address_space=network.AddressSpaceArgs(address_prefixes=[settings.network.vnet_cidr]),
            subnets=[
                network.SubnetArgs(
                    name="system",
                    address_prefix=settings.network.system_subnet_cidr,
                    network_security_group=network.NetworkSecurityGroupArgs(id=system_nsg.id),
                ),
                network.SubnetArgs(
                    name="workloads",
                    address_prefix=settings.network.workload_subnet_cidr,
                    network_security_group=network.NetworkSecurityGroupArgs(id=workload_nsg.id),
                    private_endpoint_network_policies="NetworkSecurityGroupEnabled",
                ),
            ],
            opts=pulumi.ResourceOptions(parent=self),
        )
        self.system_subnet_id = self.vnet.id.apply(lambda value: f"{value}/subnets/system")
        self.workload_subnet_id = self.vnet.id.apply(lambda value: f"{value}/subnets/workloads")
        self.register_outputs(
            {
                "vnet_id": self.vnet.id,
                "system_subnet_id": self.system_subnet_id,
                "workload_subnet_id": self.workload_subnet_id,
            }
        )

    @staticmethod
    def _external_denies() -> list[network.SecurityRuleArgs]:
        policy = read_yaml("policies/workloads/shared-egress-denies.yaml")
        (deny,) = policy["spec"]["egressDeny"]
        (port_rule,) = deny["toPorts"]
        by_protocol: dict[str, list[str]] = {}
        for port in port_rule["ports"]:
            by_protocol.setdefault(port["protocol"].title(), []).append(port["port"])
        return [
            network.SecurityRuleArgs(
                name=f"deny-internet-{protocol.lower()}",
                priority=300 + index,
                direction="Outbound",
                access="Deny",
                protocol=protocol,
                source_address_prefix="*",
                source_port_range="*",
                destination_address_prefix="Internet",
                destination_port_ranges=ports,
            )
            for index, (protocol, ports) in enumerate(sorted(by_protocol.items()))
        ]

    @staticmethod
    def _deny_ssh() -> network.SecurityRuleArgs:
        return network.SecurityRuleArgs(
            name="deny-ssh-nodepool",
            priority=200,
            direction="Inbound",
            access="Deny",
            protocol="Tcp",
            source_port_range="*",
            destination_port_range="22",
            source_address_prefix="*",
            destination_address_prefix="*",
        )

    @staticmethod
    def _allow(name: str, priority: int, source: str, destination: str) -> network.SecurityRuleArgs:
        return network.SecurityRuleArgs(
            name=name,
            priority=priority,
            direction="Inbound",
            access="Allow",
            protocol="*",
            source_port_range="*",
            destination_port_range="*",
            source_address_prefix=source,
            destination_address_prefix=destination,
        )
