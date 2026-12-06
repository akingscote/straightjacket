"""Offline validation before registering any engine infrastructure resources."""

import os
import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from itertools import combinations
from pathlib import Path
from urllib.parse import unquote, urlsplit
from uuid import UUID

import pulumi

PROJECT = "straightjacket-engine"
PROJECT_DIRECTORY = Path(__file__).resolve().parents[2]
PROCESSING_NAMESPACE = "straightjacket-processing"
PROCESSING_TAINT = "straightjacket.dev/processing"


def positive_integer(value: int, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer.")


def private_network(value: str, name: str, *, shared: bool = False) -> IPv4Network:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be an explicit IPv4 CIDR string.")
    network = IPv4Network(value)
    supported = [IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    if shared:
        supported.append(IPv4Network("100.64.0.0/10"))
    if not any(network.subnet_of(parent) for parent in supported):
        raise ValueError(f"{name} must use a supported private IPv4 range.")
    if any(network.overlaps(IPv4Network(cidr)) for cidr in ("172.30.0.0/16", "172.31.0.0/16")):
        raise ValueError(f"{name} overlaps an AKS reserved range.")
    return network


@dataclass(frozen=True)
class VmSize:
    vm_size: str
    vcpus: int
    memory_gib: int
    quota_family: str

    def __post_init__(self) -> None:
        if not isinstance(self.vm_size, str) or not re.fullmatch(
            r"Standard_[A-Za-z0-9_-]+", self.vm_size
        ):
            raise ValueError("An explicit reviewed Azure Standard VM size is required.")
        positive_integer(self.vcpus, "Reviewed VM vcpus")
        positive_integer(self.memory_gib, "Reviewed VM memory_gib")
        if not isinstance(self.quota_family, str) or not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9]+Family", self.quota_family
        ):
            raise ValueError("quota_family must be the reviewed Azure VM-family quota name.")


@dataclass(frozen=True)
class ProcessingPool(VmSize):
    initial_nodes: int = 1
    min_nodes: int = 1
    max_nodes: int = 2

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in ("initial_nodes", "min_nodes", "max_nodes"):
            positive_integer(getattr(self, name), f"processing.{name}")
        if not self.min_nodes <= self.initial_nodes <= self.max_nodes:
            raise ValueError("Processing needs min_nodes <= initial_nodes <= max_nodes.")
        if self.max_nodes > 100:
            raise ValueError("Processing max_nodes exceeds this small-cluster capacity review.")


@dataclass(frozen=True)
class NetworkConfig:
    vnet_cidr: str = "192.168.16.0/20"
    system_subnet_cidr: str = "192.168.16.0/24"
    processing_subnet_cidr: str = "192.168.17.0/24"
    pod_cidr: str = "10.104.0.0/18"
    service_cidr: str = "10.105.0.0/24"
    dns_service_ip: str = "10.105.0.10"

    def __post_init__(self) -> None:
        vnet = private_network(self.vnet_cidr, "VNet")
        system = private_network(self.system_subnet_cidr, "System subnet")
        processing = private_network(self.processing_subnet_cidr, "Processing subnet")
        pods = private_network(self.pod_cidr, "Pod CIDR", shared=True)
        services = private_network(self.service_cidr, "Service CIDR")
        for subnet in (system, processing):
            if not subnet.subnet_of(vnet) or subnet.prefixlen > 29:
                raise ValueError("Node subnets must be within the VNet and at least /29.")
        if system.overlaps(processing):
            raise ValueError("System and processing subnets must not overlap.")
        if any(left.overlaps(right) for left, right in combinations((vnet, pods, services), 2)):
            raise ValueError("VNet, pod and service CIDRs must not overlap.")
        if pods.prefixlen > 24:
            raise ValueError("Azure CNI Overlay requires /24 allocations per node.")
        if not 12 < services.prefixlen <= 29:
            raise ValueError("Service CIDR must be between /13 and /29.")
        if not isinstance(self.dns_service_ip, str):
            raise ValueError("dns_service_ip must be an explicit IPv4 address string.")
        dns = IPv4Address(self.dns_service_ip)
        if dns not in services or dns in (
            services.network_address,
            services.network_address + 1,
            services.broadcast_address,
        ):
            raise ValueError("DNS must be a usable service IP other than the API service IP.")


@dataclass(frozen=True)
class RegistryConfig:
    create_basic: bool = False
    existing_resource_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.create_basic, bool):
            raise ValueError("registry.create_basic must be an explicit boolean.")
        if self.create_basic and self.existing_resource_id is not None:
            raise ValueError("Choose Basic ACR creation or an existing registry, not both.")
        if self.existing_resource_id is not None:
            if not isinstance(self.existing_resource_id, str) or not re.fullmatch(
                r"/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[A-Za-z0-9_.()-]+/"
                r"providers/Microsoft.ContainerRegistry/registries/[A-Za-z0-9]{5,50}",
                self.existing_resource_id,
                re.IGNORECASE,
            ):
                raise ValueError("existing_resource_id must be one exact Azure registry ARM ID.")
            UUID(self.existing_resource_id.split("/")[2])


@dataclass(frozen=True)
class Settings:
    name: str
    subscription_id: str
    tenant_id: str
    location: str
    authorized_api_cidrs: list[str]
    system: VmSize
    processing: ProcessingPool
    system_nodes: int = 2
    network: NetworkConfig = field(default_factory=NetworkConfig)
    registry: RegistryConfig = field(default_factory=RegistryConfig)
    kubernetes_version: str | None = None

    def __post_init__(self) -> None:
        if not re.fullmatch(r"sj-engine-[a-z](?:[a-z0-9-]{0,19}[a-z0-9])?", self.name):
            raise ValueError("Use a purpose-distinct name: sj-engine- followed by 1-21 characters.")
        if not UUID(self.subscription_id).int or not UUID(self.tenant_id).int:
            raise ValueError("Nonzero subscription and tenant UUIDs are required.")
        if not re.fullmatch(r"[a-z][a-z0-9]+", self.location):
            raise ValueError("An explicit Azure region is required.")
        if self.system.vcpus < 4 or self.system.memory_gib < 4:
            raise ValueError("New AKS system pools require reviewed VMs with >=4 vCPU and >=4 GiB.")
        positive_integer(self.system_nodes, "system_nodes")
        if (
            not isinstance(self.authorized_api_cidrs, list)
            or not self.authorized_api_cidrs
            or not all(isinstance(cidr, str) for cidr in self.authorized_api_cidrs)
        ):
            raise ValueError("Explicit operator authorized_api_cidrs are required.")
        if len(set(self.authorized_api_cidrs)) != len(self.authorized_api_cidrs):
            raise ValueError("authorized_api_cidrs must not contain duplicates.")
        for cidr in self.authorized_api_cidrs:
            network = IPv4Network(cidr)
            if network.prefixlen < 24 or not network.network_address.is_global:
                raise ValueError("Operator API CIDRs must be explicit public IPv4 /24-/32 ranges.")
        if self.kubernetes_version is not None:
            match = re.fullmatch(r"1\.(\d+)(?:\.\d+)?", self.kubernetes_version)
            if not match or int(match[1]) < 30:
                raise ValueError(
                    "Use a region-supported AKS version >=1.30 for native admission v1."
                )
        maximum = self.system_nodes + self.processing.max_nodes
        if maximum + 2 > 2 ** (24 - IPv4Network(self.network.pod_cidr).prefixlen):
            raise ValueError("Pod CIDR must fit maximum nodes plus one surge node per pool.")
        for name, cidr, maximum in (
            ("system", self.network.system_subnet_cidr, self.system_nodes),
            ("processing", self.network.processing_subnet_cidr, self.processing.max_nodes),
        ):
            if maximum + 1 > IPv4Network(cidr).num_addresses - 5:
                raise ValueError(
                    f"The {name} subnet must fit maximum plus surge and Azure reserves."
                )

    @property
    def tags(self) -> dict[str, str]:
        return {
            "purpose": "independent-correlation-engine",
            "managed-by": "pulumi",
            "project": PROJECT,
            "deployment": self.name,
        }

    @property
    def capacity(self) -> dict:
        pools = {
            "system": {
                "vm_size": self.system.vm_size,
                "initial_nodes": self.system_nodes,
                "maximum_nodes": self.system_nodes,
                "surge_nodes": 1,
                "reviewed_vcpus_per_node": self.system.vcpus,
                "reviewed_memory_gib_per_node": self.system.memory_gib,
                "quota_family": self.system.quota_family,
            },
            "processing": {
                "vm_size": self.processing.vm_size,
                "initial_nodes": self.processing.initial_nodes,
                "maximum_nodes": self.processing.max_nodes,
                "surge_nodes": 1,
                "reviewed_vcpus_per_node": self.processing.vcpus,
                "reviewed_memory_gib_per_node": self.processing.memory_gib,
                "quota_family": self.processing.quota_family,
            },
        }
        families: dict[str, dict[str, int]] = {}
        family_names: dict[str, str] = {}
        for size, initial, maximum in (
            (self.system, self.system_nodes, self.system_nodes),
            (self.processing, self.processing.initial_nodes, self.processing.max_nodes),
        ):
            counts = families.setdefault(
                family_names.setdefault(size.quota_family.casefold(), size.quota_family),
                {"initial_vcpus": 0, "maximum_with_surge_vcpus": 0},
            )
            counts["initial_vcpus"] += initial * size.vcpus
            counts["maximum_with_surge_vcpus"] += (maximum + 1) * size.vcpus
        return {
            "pools": pools,
            "quota_families": families,
            "initial_nodes": self.system_nodes + self.processing.initial_nodes,
            "maximum_nodes_including_surge": self.system_nodes + self.processing.max_nodes + 2,
            "initial_vcpus": sum(value["initial_vcpus"] for value in families.values()),
            "maximum_vcpus_including_surge": sum(
                value["maximum_with_surge_vcpus"] for value in families.values()
            ),
            "pod_cidr_node_allocations": 2 ** (24 - IPv4Network(self.network.pod_cidr).prefixlen),
            "quota_verified": False,
        }

    @classmethod
    def from_pulumi(cls) -> "Settings":
        if pulumi.get_project() != PROJECT:
            raise ValueError(
                "This program must run in its independent straightjacket-engine project."
            )
        if (PROJECT_DIRECTORY / ".state").is_symlink():
            raise ValueError(
                "Refusing a symlinked backend directory; engine state must stay isolated."
            )
        override = os.environ.get("PULUMI_BACKEND_URL")
        if override:
            parsed = urlsplit(override)
            path = Path(unquote(parsed.path)).resolve()
            if (
                parsed.scheme != "file"
                or parsed.netloc
                or parsed.query
                or parsed.fragment
                or path != PROJECT_DIRECTORY / ".state"
            ):
                raise ValueError(
                    "Refusing a backend override outside this project's private .state."
                )
        config, azure = pulumi.Config(), pulumi.Config("azure-native")
        return cls(
            name=config.require("name"),
            subscription_id=azure.require("subscriptionId"),
            tenant_id=azure.require("tenantId"),
            location=config.require("location"),
            authorized_api_cidrs=config.require_object("authorized_api_cidrs"),
            system=VmSize(**config.require_object("system")),
            processing=ProcessingPool(**config.require_object("processing")),
            system_nodes=config.get_int("system_nodes", default=2),
            network=NetworkConfig(**config.get_object("network", default={})),
            registry=RegistryConfig(**config.get_object("registry", default={})),
            kubernetes_version=config.get("kubernetes_version"),
        )
