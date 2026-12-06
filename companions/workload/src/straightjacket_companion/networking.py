"""Validation and non-deployable previews for local networking drafts."""

import ipaddress
import re
from typing import Any, Literal, Self

from pydantic import BaseModel, Field, ValidationInfo, field_validator, model_validator

from straightjacket_companion.commands import allowed_domains


def port_list(values: list[str]) -> list[str]:
    for token in values:
        if not re.fullmatch(r"\d{1,5}(?:-\d{1,5})?", token):
            raise ValueError("Ports must be numbers or ranges between 1 and 65535.")
        bounds = [int(part) for part in token.split("-")]
        if any(part < 1 or part > 65535 for part in bounds) or bounds[0] > bounds[-1]:
            raise ValueError("Ports must be numbers or ascending ranges between 1 and 65535.")
    return values


def ip_network(value: str, version: int | None = None) -> str:
    if "%" in value:
        raise ValueError("Scoped IP addresses are not supported; use an address or CIDR.")
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as error:
        raise ValueError(
            f"{value!r} is not an IP address or network CIDR; CIDRs must have no host bits set."
        ) from error
    if version is not None and network.version != version:
        raise ValueError(f"{value!r} must be IPv{version}.")
    return str(network)


def endpoint_labels(value: str) -> dict[str, str]:
    labels: dict[str, str] = {}
    for entry in re.split(r"[,\n]", value):
        key, separator, label = entry.strip().partition("=")
        name = key.removeprefix("k8s:")
        prefix, _, suffix = name.rpartition("/")
        if not suffix:
            suffix = name
        if (
            not separator
            or ("/" in name and not prefix)
            or not re.fullmatch(r"[A-Za-z0-9](?:[-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?", suffix)
            or (
                prefix
                and (
                    len(prefix) > 253
                    or not all(
                        re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", part)
                        for part in prefix.split(".")
                    )
                )
            )
            or not re.fullmatch(r"(?:[A-Za-z0-9](?:[-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?)?", label)
            or key in labels
        ):
            raise ValueError("Endpoint peers need unique key=value labels, such as app=backend.")
        labels[key] = label
    return labels


class PortFilterDraft(BaseModel):
    tcp_ports: list[str] = Field(default_factory=list, max_length=256)
    udp_ports: list[str] = Field(default_factory=list, max_length=256)
    sctp_ports: list[str] = Field(default_factory=list, max_length=256)
    icmp_mode: Literal["allow", "deny"] | None = None
    icmpv6_mode: Literal["allow", "deny"] | None = None
    icmp_types: list[str | int] = Field(default_factory=list)
    icmpv6_types: list[str | int] = Field(default_factory=list)

    @field_validator("tcp_ports", "udp_ports", "sctp_ports")
    @classmethod
    def valid_ports(cls, value: list[str]) -> list[str]:
        return port_list(value)

    @model_validator(mode="after")
    def explicit_icmp_replacement(self) -> Self:
        if (self.icmp_mode and self.icmp_types) or (self.icmpv6_mode and self.icmpv6_types):
            raise ValueError("Clear legacy ICMP type lists when choosing an all-or-nothing mode.")
        return self


class IPFilterDraft(BaseModel):
    ipv4_ingress_allow: list[str] = Field(default_factory=list, max_length=256)
    ipv4_ingress_deny: list[str] = Field(default_factory=list, max_length=256)
    ipv4_egress_allow: list[str] = Field(default_factory=list, max_length=256)
    ipv4_egress_deny: list[str] = Field(default_factory=list, max_length=256)
    ipv6_ingress_allow: list[str] = Field(default_factory=list, max_length=256)
    ipv6_ingress_deny: list[str] = Field(default_factory=list, max_length=256)
    ipv6_egress_allow: list[str] = Field(default_factory=list, max_length=256)
    ipv6_egress_deny: list[str] = Field(default_factory=list, max_length=256)

    @field_validator("*")
    @classmethod
    def valid_networks(cls, value: list[str], info: ValidationInfo) -> list[str]:
        version = 4 if (info.field_name or "").startswith("ipv4") else 6
        for network in value:
            ip_network(network, version)
        return value


class FirewallRule(BaseModel):
    direction: Literal["ingress", "egress"]
    action: Literal["allow", "deny"]
    peer_type: Literal["cidr", "endpoints", "entity", "fqdn"]
    peer: str = Field(min_length=1, max_length=2048)
    protocol: Literal["TCP", "UDP", "SCTP"]
    ports: list[str] = Field(min_length=1, max_length=256)
    description: str = Field(default="", max_length=500)

    @field_validator("ports")
    @classmethod
    def valid_ports(cls, value: list[str]) -> list[str]:
        return port_list(value)

    @model_validator(mode="after")
    def valid_peer(self) -> Self:
        if self.peer_type == "cidr":
            ip_network(self.peer)
        elif self.peer_type == "endpoints":
            endpoint_labels(self.peer)
        elif self.peer_type == "entity":
            if self.peer not in {"world", "cluster", "host", "remote-node", "kube-apiserver"}:
                raise ValueError("Choose a supported Cilium entity.")
        elif self.peer_type == "fqdn":
            allowed_domains([self.peer])
            if self.direction != "egress" or self.action != "allow":
                raise ValueError("Cilium toFQDNs is supported only for egress allow rules.")
        return self


class FirewallDraft(BaseModel):
    rules: list[FirewallRule] = Field(default_factory=list, max_length=100)

    def preview(self) -> dict[str, Any]:
        fragments: dict[str, Any] = {}
        for rule in self.rules:
            section = rule.direction + ("Deny" if rule.action == "deny" else "")
            prefix = "from" if rule.direction == "ingress" else "to"
            peer: dict[str, Any]
            if rule.peer_type == "cidr":
                peer = {prefix + "CIDR": [ip_network(rule.peer)]}
            elif rule.peer_type == "endpoints":
                peer = {prefix + "Endpoints": [{"matchLabels": endpoint_labels(rule.peer)}]}
            elif rule.peer_type == "entity":
                peer = {prefix + "Entities": [rule.peer]}
            else:
                peer = {"toFQDNs": [{"matchName": rule.peer}]}
            ports = []
            for token in rule.ports:
                start, separator, end = token.partition("-")
                port: dict[str, Any] = {"port": str(int(start)), "protocol": rule.protocol}
                if separator:
                    port["endPort"] = int(end)
                ports.append(port)
            fragment = {**peer, "toPorts": [{"ports": ports}]}
            fragments.setdefault(section, []).append(fragment)
        return {"fragments": fragments, "deployable": False, "live": False}


def validate_network_draft(technology_id: str, values: dict[str, Any]) -> None:
    models: dict[str, type[BaseModel]] = {
        "port-filtering": PortFilterDraft,
        "ip-filtering": IPFilterDraft,
        "firewall-rules": FirewallDraft,
    }
    if technology_id in models:
        models[technology_id].model_validate(values)
