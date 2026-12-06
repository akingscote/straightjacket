"""Read-only, bounded cluster identity/API-peer discovery; never credential export."""

from ipaddress import IPv4Address, IPv4Network
from uuid import UUID

import pulumi
import pulumi_kubernetes as k8s

from straightjacket_engine_infra.components.cluster import Cluster
from straightjacket_engine_infra.config import Settings


def cluster_uid(uid: str) -> str:
    if not UUID(uid).int:
        raise ValueError("The engine cluster's kube-system namespace UID is invalid.")
    return uid


def api_peers(service: dict, subsets: list[dict], service_cidr: str) -> dict:
    service_ip = IPv4Address(service["clusterIP"])
    configured = IPv4Network(service_cidr)
    if service_ip != configured.network_address + 1:
        raise ValueError("The discovered Kubernetes API Service differs from this cluster's CIDR.")
    if not any(
        port.get("port") == 443 and port.get("protocol", "TCP") == "TCP"
        for port in service.get("ports", [])
    ):
        raise ValueError("The engine Kubernetes API Service has no HTTPS port.")
    peers: set[tuple[str, int]] = set()
    if not subsets or len(subsets) > 16:
        raise ValueError("The engine API has no bounded, ready endpoint snapshot.")
    for subset in subsets:
        ports = [
            port["port"]
            for port in subset.get("ports", [])
            if port.get("protocol", "TCP") == "TCP"
            and port.get("name", "https") == "https"
            and type(port.get("port")) is int
            and 1 <= port["port"] <= 65535
        ]
        addresses = subset.get("addresses", [])
        if not ports or not addresses or len(addresses) > 32:
            raise ValueError("The engine API endpoint snapshot is incomplete or unbounded.")
        for address in addresses:
            ip = IPv4Address(address["ip"])
            if ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_multicast:
                raise ValueError("The engine API reported an unsafe endpoint address.")
            peers.update((str(ip), port) for port in ports)
    return {
        "service_ip": str(service_ip),
        "service_ip_cidr": f"{service_ip}/32",
        "service_port": 443,
        "peers": [{"ip": ip, "cidr": f"{ip}/32", "port": port} for ip, port in sorted(peers)],
        "peer_cidrs": sorted({f"{ip}/32" for ip, _ in peers}),
        "cidrs": sorted({f"{service_ip}/32", *(f"{ip}/32" for ip, _ in peers)}),
        "ports": sorted({443, *(port for _, port in peers)}),
        "verified_connectivity": False,
    }


class Discovery(pulumi.ComponentResource):
    def __init__(self, cluster: Cluster, settings: Settings, opts: pulumi.ResourceOptions) -> None:
        super().__init__(
            "straightjacket-engine:kubernetes:Discovery", "engine-discovery", None, opts
        )
        child = pulumi.ResourceOptions(
            parent=self, provider=cluster.provider, depends_on=[cluster.cluster]
        )
        namespace = k8s.core.v1.Namespace.get("engine-cluster-identity", "kube-system", opts=child)
        service = k8s.core.v1.Service.get("engine-api-service", "default/kubernetes", opts=child)
        endpoints = k8s.core.v1.Endpoints.get(
            "engine-api-endpoints", "default/kubernetes", opts=child
        )
        self.uid = namespace.metadata.uid.apply(cluster_uid)
        self.api = pulumi.Output.all(service.spec, endpoints.subsets).apply(
            lambda values: api_peers(
                {
                    "clusterIP": values[0].get("clusterIP") or values[0].get("cluster_ip"),
                    "ports": values[0].get("ports", []),
                },
                values[1] or [],
                settings.network.service_cidr,
            )
        )
        self.register_outputs({"engine_cluster_uid": self.uid, "api": self.api})
