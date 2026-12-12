"""Managed certificate intent for reviewed, exact-hostname HTTPS policies."""

import copy
import hashlib
import json
import re
from typing import Any

from straightjacket_profiles import exact_domains

NAMESPACE = "straightjacket-system"
ISSUER = "straightjacket-inspection"
CONFIGURATION = "straightjacket-inspection"
MANAGER = "straightjacket-inspection"
MAX_CERTIFICATES = 100


def certificate_name(domains: list[str]) -> str:
    names = sorted(set(exact_domains(domains)))
    if len(names) > 100:
        raise ValueError("An inspection certificate supports at most 100 exact hostnames.")
    digest = hashlib.sha256(json.dumps(names, separators=(",", ":")).encode()).hexdigest()
    return "sj-inspection-" + digest[:32]


def certificate(domains: list[str]) -> dict[str, Any]:
    name = certificate_name(domains)
    return {
        "apiVersion": "cert-manager.io/v1",
        "kind": "Certificate",
        "metadata": {
            "name": name,
            "namespace": NAMESPACE,
            "labels": {"straightjacket.dev/managed-by": MANAGER},
        },
        "spec": {
            "secretName": name,
            "dnsNames": sorted(set(domains)),
            "issuerRef": {"name": ISSUER, "kind": "Issuer", "group": "cert-manager.io"},
            "duration": "24h",
            "renewBefore": "8h",
            "isCA": False,
            "revisionHistoryLimit": 1,
            "usages": ["digital signature", "server auth"],
            "privateKey": {
                "algorithm": "ECDSA",
                "size": 256,
                "encoding": "PKCS8",
                "rotationPolicy": "Always",
            },
            "secretTemplate": {"labels": {"straightjacket.dev/managed-by": MANAGER}},
        },
    }


def terminating_secret(value: Any, domains: list[str]) -> bool:
    if value == {"secret": {"namespace": NAMESPACE, "name": "lab-proxy-tls"}}:
        return True
    return value == {"secret": {"namespace": NAMESPACE, "name": certificate_name(domains)}}


def compile_policy(document: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Change certificate references only; never create a DNS or network grant."""
    result = copy.deepcopy(document)
    if result.get("kind") not in ("CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"):
        return result, []
    certificates: dict[str, dict[str, Any]] = {}
    for rule in result.get("spec", {}).get("egress", []):
        if not rule.get("toFQDNs"):
            continue
        for port in rule.get("toPorts", []):
            if port.get("ports") != [{"port": "443", "protocol": "TCP"}]:
                continue
            names = exact_domains([entry.get("matchName") for entry in rule["toFQDNs"]])
            if (
                any(set(entry) != {"matchName"} for entry in rule["toFQDNs"])
                or set(port.get("serverNames", [])) != set(names)
                or not terminating_secret(port.get("terminatingTLS"), names)
                or port.get("originatingTLS")
                != {"secret": {"namespace": NAMESPACE, "name": "lab-origin-trust"}}
                or port.get("rules")
                != {"http": [{"host": "^" + re.escape(name) + "(?::443)?$"} for name in names]}
            ):
                raise ValueError(
                    "Managed inspection requires matching exact DNS, SNI and HTTP hosts."
                )
            requested = certificate(names)
            name = requested["metadata"]["name"]
            certificates[name] = requested
            port["terminatingTLS"] = {"secret": {"namespace": NAMESPACE, "name": name}}
    return result, list(certificates.values())
