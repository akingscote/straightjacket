"""Stack configuration, validated before registering cloud resources."""

import hashlib
import json
import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from itertools import combinations

import pulumi

from straightjacket.inspected_routes import Routes, routes
from straightjacket.namespaces import SYSTEM_NAMESPACES
from straightjacket.profiles import DeploymentProfile


@dataclass(frozen=True)
class NetworkConfig:
    vnet_cidr: str = "192.168.0.0/24"
    system_subnet_cidr: str = "192.168.0.0/25"
    workload_subnet_cidr: str = "192.168.0.128/25"
    pod_cidr: str = "10.100.0.0/18"
    service_cidr: str = "10.101.0.0/20"
    dns_service_ip: str = "10.101.0.10"
    shared_egress_denies: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.shared_egress_denies, bool):
            raise ValueError("network.shared_egress_denies must be a boolean.")
        vnet, system, workload, pods, services = (
            IPv4Network(value)
            for value in (
                self.vnet_cidr,
                self.system_subnet_cidr,
                self.workload_subnet_cidr,
                self.pod_cidr,
                self.service_cidr,
            )
        )
        for subnet in (system, workload):
            if not subnet.subnet_of(vnet) or subnet.prefixlen > 29:
                raise ValueError("Node subnets must be inside the VNet and at least /29 in size.")
        if system.overlaps(workload):
            raise ValueError("System and workload subnets must not overlap.")
        for left, right in combinations((vnet, pods, services), 2):
            if left.overlaps(right):
                raise ValueError("VNet, pod and service CIDRs must not overlap.")
        forbidden = tuple(
            IPv4Network(cidr)
            for cidr in ("169.254.0.0/16", "172.30.0.0/16", "172.31.0.0/16", "192.0.2.0/24")
        )
        if any(
            network.overlaps(reserved)
            for network in (vnet, pods, services)
            for reserved in forbidden
        ):
            raise ValueError("CIDRs must not overlap AKS reserved ranges.")
        if not 12 < services.prefixlen <= 29:
            raise ValueError("The service CIDR must be between /13 and /29.")
        dns = IPv4Address(self.dns_service_ip)
        if dns not in services or dns in (
            services.network_address,
            services.network_address + 1,
            services.broadcast_address,
        ):
            raise ValueError(
                "DNS must be a usable service IP other than the Kubernetes service IP."
            )
        if pods.prefixlen > 24:
            raise ValueError("The pod CIDR must fit Cilium's /24 per-node allocations.")


@dataclass(frozen=True)
class ClusterConfig:
    kubernetes_version: str | None = None
    vm_size: str = "Standard_D2s_v5"
    system_vm_size: str | None = None
    system_nodes: int = 2
    workload_nodes: int = 2
    authorized_ip_ranges: list[str] = field(default_factory=lambda: ["0.0.0.0/0"])
    workload_autoscaling_enabled: bool = True
    workload_min_nodes: int = 2
    workload_max_nodes: int = 6

    def __post_init__(self) -> None:
        for name in ("system_nodes", "workload_nodes", "workload_min_nodes", "workload_max_nodes"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer.")
        if self.system_vm_size is not None and (
            not isinstance(self.system_vm_size, str)
            or not re.fullmatch(r"Standard_[A-Za-z0-9_]+", self.system_vm_size)
        ):
            raise ValueError("system_vm_size must be an explicit Azure Standard VM size.")
        if not isinstance(self.workload_autoscaling_enabled, bool):
            raise ValueError("workload_autoscaling_enabled must be a boolean.")
        if self.workload_min_nodes > self.workload_max_nodes:
            raise ValueError("The workload autoscaler minimum must not exceed its maximum.")
        if self.workload_autoscaling_enabled and not (
            self.workload_min_nodes <= self.workload_nodes <= self.workload_max_nodes
        ):
            raise ValueError("The initial workload node count must be within autoscaling limits.")
        if not self.authorized_ip_ranges:
            raise ValueError("Specify authorized API IP ranges explicitly.")
        for cidr in self.authorized_ip_ranges:
            IPv4Network(cidr)


@dataclass(frozen=True)
class DedicatedHostConfig:
    enabled: bool = False
    sku: str = "Dsv5-Type1"
    count: int = 1
    zone: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("dedicated_host.enabled must be a boolean.")
        if isinstance(self.count, bool) or not isinstance(self.count, int) or self.count < 1:
            raise ValueError("dedicated_host.count must be a positive integer.")
        if not isinstance(self.sku, str) or not self.sku.strip():
            raise ValueError("dedicated_host.sku must be a non-empty Azure Dedicated Host SKU.")
        if self.zone is not None and self.zone not in ("1", "2", "3"):
            raise ValueError("dedicated_host.zone must be null or a quoted zone '1', '2' or '3'.")


@dataclass(frozen=True)
class ProcessingConfig:
    enabled: bool = False
    vm_size: str | None = None
    nodes: int = 1
    autoscaling_enabled: bool = True
    min_nodes: int = 1
    max_nodes: int = 2

    def __post_init__(self) -> None:
        for name in ("enabled", "autoscaling_enabled"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"processing.{name} must be a boolean.")
        if self.vm_size is not None and (
            not isinstance(self.vm_size, str)
            or not re.fullmatch(r"Standard_[A-Za-z0-9_]+", self.vm_size)
        ):
            raise ValueError("processing.vm_size must be an explicit Azure Standard VM size.")
        if self.enabled and self.vm_size is None:
            raise ValueError(
                "processing.vm_size is required when processing is enabled; review service "
                "capacity, regional availability and VM-family/surge quota before deployment."
            )
        for name in ("nodes", "min_nodes", "max_nodes"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"processing.{name} must be a positive integer.")
        if self.min_nodes > self.max_nodes:
            raise ValueError("The processing autoscaler minimum must not exceed its maximum.")
        if self.autoscaling_enabled and not self.min_nodes <= self.nodes <= self.max_nodes:
            raise ValueError("The initial processing node count must be within autoscaling limits.")

    @property
    def capacity(self) -> int:
        if not self.enabled:
            return 0
        return self.max_nodes if self.autoscaling_enabled else self.nodes


@dataclass(frozen=True)
class MonitoringConfig:
    enabled: bool = False
    level: str | None = None
    storage_resource_ids: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("monitoring.enabled must be a boolean.")
        if self.level not in (None, "off", "platform", "runtime"):
            raise ValueError("monitoring.level must be off, platform or runtime.")
        if self.enabled and self.level is not None:
            raise ValueError("Use monitoring.level or legacy monitoring.enabled, not both.")
        if not isinstance(self.storage_resource_ids, list) or len(self.storage_resource_ids) > 20:
            raise ValueError(
                "monitoring.storage_resource_ids must be a list of at most 20 owned IDs."
            )
        for identifier in self.storage_resource_ids:
            if not isinstance(identifier, str) or not re.fullmatch(
                r"/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[^/?#]+/"
                r"providers/Microsoft.Storage/storageAccounts/[a-z0-9]{3,24}"
                r"(?:/(?:blob|file|queue|table)Services/default)?",
                identifier,
            ):
                raise ValueError(
                    "Monitoring storage targets must be exact Storage account or service IDs."
                )
        if len(set(identifier.lower() for identifier in self.storage_resource_ids)) != len(
            self.storage_resource_ids
        ):
            raise ValueError("Monitoring storage targets must not contain duplicate resource IDs.")

    @property
    def active(self) -> bool:
        return self.level != "off" if self.level is not None else self.enabled

    @property
    def runtime_enabled(self) -> bool:
        return self.level == "runtime" if self.level is not None else self.enabled

    @property
    def platform_enabled(self) -> bool:
        return self.level in ("platform", "runtime")


@dataclass(frozen=True)
class AddonConfig:
    cilium_version: str = "1.20.4"
    tetragon_version: str = "1.8.0"
    kyverno_version: str = "3.10.0"
    cert_manager_version: str = "v1.21.3"


@dataclass(frozen=True)
class CredentialGatewayConfig:
    enabled: bool = False
    version: str = "v1.10.0"

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("credential_gateway.enabled must be a boolean.")
        if not re.fullmatch(r"v[1-9][0-9]*\.[0-9]+\.[0-9]+", self.version):
            raise ValueError("credential_gateway.version must be a pinned Envoy Gateway release.")


@dataclass(frozen=True)
class SandboxConfig:
    release: str = "20261109.0"
    sha512: str = (
        "1a6b8f74c37b4931ef473f67ec1f601690855bedc52ac709f2fac965c69677aa0"
        "426ef44598d8eee1aed72cfdb9df87a2a5f352cb3348880fc61a7732bc10f2a"
    )

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[0-9]{8}\.[0-9]+", self.release):
            raise ValueError("sandbox.release must be a pinned gVisor point release.")
        if not re.fullmatch(r"[0-9a-f]{128}", self.sha512):
            raise ValueError("sandbox.sha512 must be the full pinned archive checksum.")


@dataclass(frozen=True)
class SandboxControllerConfig:
    enabled: bool = False
    storage_container: str = "sandbox-snapshots"
    grant_deployer_downloads: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("sandbox_controller.enabled must be a boolean.")
        if not isinstance(self.grant_deployer_downloads, bool):
            raise ValueError("sandbox_controller.grant_deployer_downloads must be a boolean.")
        if not re.fullmatch(
            r"(?=.{3,63}$)[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?", self.storage_container
        ):
            raise ValueError("sandbox_controller.storage_container must be a Blob container name.")


def _validate_domain_names(domains: list[str], field_name: str) -> None:
    if not isinstance(domains, list):
        raise ValueError(f"{field_name} must be a list of exact lowercase DNS names.")
    for domain in domains:
        if (
            not isinstance(domain, str)
            or len(domain) > 253
            or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain)
        ):
            raise ValueError(
                f"{field_name} must contain exact lowercase DNS names, not URLs or wildcards."
            )


@dataclass(frozen=True)
class WorkloadConfig:
    namespace: str = "workloads"
    allowed_domains: list[str] = field(default_factory=lambda: ["akingscote.co.uk"])

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", self.namespace):
            raise ValueError("workload.namespace must be a Kubernetes DNS label.")
        if self.namespace in SYSTEM_NAMESPACES:
            raise ValueError("The workload policy must not target a system namespace.")
        if not self.allowed_domains:
            raise ValueError("Specify at least one allowed HTTPS domain.")
        _validate_domain_names(self.allowed_domains, "allowed_domains")


@dataclass(frozen=True)
class PkiConfig:
    certificate_revision: int = 1
    rotation_poll_interval: str = "2m"
    additional_domains: list[str] = field(default_factory=list)
    managed_inspection: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.managed_inspection, bool):
            raise ValueError("pki.managed_inspection must be a boolean.")
        _validate_domain_names(self.additional_domains, "pki.additional_domains")
        if (
            isinstance(self.certificate_revision, bool)
            or not isinstance(self.certificate_revision, int)
            or self.certificate_revision < 1
        ):
            raise ValueError("pki.certificate_revision must be a positive integer.")
        if not re.fullmatch(r"[1-9][0-9]*(?:s|m|h)", self.rotation_poll_interval):
            raise ValueError("pki.rotation_poll_interval must be a positive duration such as 2m.")


@dataclass(frozen=True)
class InspectionGateConfig:
    enabled: bool = False
    image: str = ""
    brokers: list[str] = field(default_factory=list)
    kafka_cluster_id: str = ""
    topic_id: str = ""

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool:
            raise ValueError("inspection_gate.enabled must be a boolean.")
        if not self.enabled:
            return
        if not isinstance(self.image, str) or not re.fullmatch(
            r"[a-z0-9.-]+/[a-z0-9._/-]+@sha256:[a-f0-9]{64}", self.image
        ):
            raise ValueError("Use a reviewed inspection gate image pinned by SHA-256 digest.")
        if (
            not isinstance(self.kafka_cluster_id, str)
            or not isinstance(self.topic_id, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", self.kafka_cluster_id)
            or not re.fullmatch(r"[A-Za-z0-9_-]{21}[AQgw]", self.topic_id)
            or self.topic_id == "A" * 22
        ):
            raise ValueError("Pin the Kafka cluster ID and unpadded sj.http.v1 topic UUID.")
        if not isinstance(self.brokers, list) or not 1 <= len(self.brokers) <= 16:
            raise ValueError("Specify 1-16 Kafka TLS broker addresses.")
        for value in self.brokers:
            if not isinstance(value, str):
                raise ValueError("Invalid Kafka broker address.")
            host, _, port = value.partition(":")
            _validate_domain_names([host], "inspection_gate.brokers")
            if not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535:
                raise ValueError("Use explicit Kafka broker host:port addresses.")


@dataclass(frozen=True)
class Settings:
    name: str
    subscription_id: str
    tenant_id: str
    location: str = "uksouth"
    network: NetworkConfig = field(default_factory=NetworkConfig)
    cluster: ClusterConfig = field(default_factory=ClusterConfig)
    processing: ProcessingConfig = field(default_factory=ProcessingConfig)
    dedicated_host: DedicatedHostConfig = field(default_factory=DedicatedHostConfig)
    monitoring: MonitoringConfig = field(default_factory=MonitoringConfig)
    addons: AddonConfig = field(default_factory=AddonConfig)
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    sandbox_controller: SandboxControllerConfig = field(default_factory=SandboxControllerConfig)
    credential_gateway: CredentialGatewayConfig = field(default_factory=CredentialGatewayConfig)
    workload: WorkloadConfig = field(default_factory=WorkloadConfig)
    pki: PkiConfig = field(default_factory=PkiConfig)
    inspection_gate: InspectionGateConfig = field(default_factory=InspectionGateConfig)
    profile: str = "development:latest"
    deployment_profile: DeploymentProfile = field(init=False, repr=False)
    inspected_routes: Routes | None = field(init=False, default=None, repr=False)

    @property
    def inspection_certificate_domains(self) -> list[str]:
        return list(dict.fromkeys([*self.workload.allowed_domains, *self.pki.additional_domains]))

    @property
    def inspection_revision(self) -> str:
        inputs = [
            "http-commit-v1",
            self.deployment_profile.digest,
            self.workload.allowed_domains,
            self.inspection_gate.image,
            self.inspection_gate.brokers,
            self.inspection_gate.kafka_cluster_id,
            self.inspection_gate.topic_id,
            self.inspected_routes.envoy if self.inspected_routes else None,
        ]
        return hashlib.sha256(json.dumps(inputs, separators=(",", ":")).encode()).hexdigest()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "deployment_profile",
            DeploymentProfile.resolve(self.profile, processing_enabled=self.processing.enabled),
        )
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,49}", self.name):
            raise ValueError(
                "name must start with a letter and use 1-50 lowercase letters, digits or '-'."
            )
        if not self.location or not self.subscription_id or not self.tenant_id:
            raise ValueError("Azure location, subscription ID and tenant ID are required.")
        if self.inspection_gate.enabled:
            if not self.pki.managed_inspection or not self.network.shared_egress_denies:
                raise ValueError(
                    "The inspection gate requires managed_inspection and shared_egress_denies."
                )
            if self.credential_gateway.enabled:
                raise ValueError(
                    "The credential gateway has no verified pre-injection inspection path."
                )
            object.__setattr__(self, "inspected_routes", routes(self))
        if self.processing.enabled and self.dedicated_host.enabled:
            raise ValueError(
                "Processing with Dedicated Hosts is not supported; do not silently place "
                "processing nodes outside the reviewed host group."
            )
        if any(
            identifier.split("/")[2].lower() != self.subscription_id.lower()
            for identifier in self.monitoring.storage_resource_ids
        ):
            raise ValueError("Monitoring storage targets must belong to this stack's subscription.")
        workload_capacity = (
            self.cluster.workload_max_nodes
            if self.cluster.workload_autoscaling_enabled
            else self.cluster.workload_nodes
        )
        processing_surge = int(self.processing.enabled)
        total_nodes = self.cluster.system_nodes + workload_capacity + self.processing.capacity
        if total_nodes + 2 + processing_surge > 2 ** (
            24 - IPv4Network(self.network.pod_cidr).prefixlen
        ):
            raise ValueError(
                "The pod CIDR must fit every node at maximum scale plus one upgrade surge "
                "node per enabled pool."
            )
        for name, cidr, capacity, surge in (
            ("system", self.network.system_subnet_cidr, self.cluster.system_nodes, 1),
            (
                "workload",
                self.network.workload_subnet_cidr,
                workload_capacity + self.processing.capacity,
                1 + processing_surge,
            ),
        ):
            if capacity + surge > IPv4Network(cidr).num_addresses - 5:
                raise ValueError(
                    f"The {name} subnet must fit summed maximum node capacity plus one upgrade "
                    "surge node per pool sharing it, allowing for five Azure reserved addresses."
                )

    @classmethod
    def from_pulumi(cls) -> "Settings":
        config = pulumi.Config()
        azure = pulumi.Config("azure-native")
        return cls(
            name=config.get("name") or f"straightjacket-{pulumi.get_stack()}",
            subscription_id=azure.require("subscriptionId"),
            tenant_id=azure.require("tenantId"),
            location=config.get("location") or "uksouth",
            network=NetworkConfig(**config.get_object("network", default={})),
            cluster=ClusterConfig(**config.get_object("cluster", default={})),
            processing=ProcessingConfig(**config.get_object("processing", default={})),
            dedicated_host=DedicatedHostConfig(**config.get_object("dedicated_host", default={})),
            monitoring=MonitoringConfig(**config.get_object("monitoring", default={})),
            addons=AddonConfig(**config.get_object("addons", default={})),
            sandbox=SandboxConfig(**config.get_object("sandbox", default={})),
            sandbox_controller=SandboxControllerConfig(
                **config.get_object("sandbox_controller", default={})
            ),
            credential_gateway=CredentialGatewayConfig(
                **config.get_object("credential_gateway", default={})
            ),
            workload=WorkloadConfig(**config.get_object("workload", default={})),
            pki=PkiConfig(**config.get_object("pki", default={})),
            inspection_gate=InspectionGateConfig(
                **config.get_object("inspection_gate", default={})
            ),
            profile=config.get("profile") or "development:latest",
        )
