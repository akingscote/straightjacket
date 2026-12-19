"""Compile the reviewed web grants into exact-host Cilium-managed Envoy listeners."""

import hashlib
import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from straightjacket_profiles import exact_domains
from straightjacket_profiles.egress import isolate_scoped_egress
from straightjacket_profiles.inspection import MAX_CERTIFICATES, compile_policy

from straightjacket.assets import read_yaml
from straightjacket.namespaces import SYSTEM_NAMESPACES, workload_endpoint_selector
from straightjacket.profiles import key

if TYPE_CHECKING:
    from straightjacket.config import Settings


def baseline(settings: "Settings") -> dict:
    allow = read_yaml("policies/workloads/dns-https-allowlist.yaml")
    domains = settings.workload.allowed_domains
    allow["spec"]["endpointSelector"] = workload_endpoint_selector()
    allow["spec"]["endpointSelector"]["matchExpressions"].append(
        {"key": "k8s:straightjacket.dev/body-capture", "operator": "DoesNotExist"}
    )
    dns, https = allow["spec"]["egress"]
    dns["toPorts"][0]["rules"]["dns"] = settings.deployment_profile.dns_rules
    https["toFQDNs"] = [{"matchName": domain} for domain in domains]
    port = https["toPorts"][0]
    port["serverNames"] = domains
    port["rules"]["http"] = [{"host": f"^{re.escape(domain)}(?::443)?$"} for domain in domains]
    return isolate_scoped_egress(allow)


@dataclass(frozen=True)
class Routes:
    policies: dict[str, dict]
    certificates: dict[str, dict]
    envoy: dict
    admission: dict


def listener(name: str, domains: list[str], port: str) -> dict:
    item = read_yaml("inspection/listener.yaml")
    item["name"] = name
    chain = item["filter_chains"][0]
    if port == "443":
        chain["filter_chain_match"]["server_names"] = domains
    else:
        del chain["transport_socket"]
        del item["listener_filters"]
        del chain["filter_chain_match"]
    manager = chain["filters"][0]["typed_config"]
    manager["stat_prefix"] = "sj_" + name
    manager["route_config"]["name"] = name
    host = manager["route_config"]["virtual_hosts"][0]
    host["domains"] = [value for domain in domains for value in (domain, f"{domain}:{port}")]
    host["routes"][0]["route"]["cluster"] = "origin-https" if port == "443" else "origin-http"
    return item


def routes(settings: "Settings") -> Routes:
    policies: dict[str, dict] = {}
    certificates: dict[str, dict] = {}
    listeners: dict[str, dict] = {}
    grants: dict[str, dict[str, str]] = {}
    hosts: dict[str, list[str]] = {}
    envoy = read_yaml("inspection/envoy.yaml")
    base = baseline(settings)
    base["metadata"]["annotations"]["straightjacket.dev/body-capture-contract"] = "commit-v1"
    for original in [base, *settings.deployment_profile.extras("cilium")]:
        policy, requests = compile_policy(original)
        for request in requests:
            certificates[request["metadata"]["name"]] = request
        for rule in policy["spec"].get("egress", []):
            if "toFQDNs" not in rule:
                if rule.get("toEndpoints") == base["spec"]["egress"][0]["toEndpoints"] and all(
                    port.get("rules", {}).get("dns") is not None for port in rule.get("toPorts", [])
                ):
                    continue
                raise ValueError("Strict inspection refuses unsupported peer or unbound egress.")
            domains = exact_domains([entry["matchName"] for entry in rule["toFQDNs"]])
            for port in rule["toPorts"]:
                number = port["ports"][0]["port"]
                if (
                    number not in ("80", "443")
                    or port["ports"] != [{"port": number, "protocol": "TCP"}]
                    or port.get("rules")
                    != {"http": [{"host": f"^{re.escape(d)}(?::{number})?$"} for d in domains]}
                ):
                    raise ValueError("Strict inspection requires exact HTTP/HTTPS authorities.")
                # Cilium forbids listener + L7 rules. The listener enforces the same authorities.
                digest = hashlib.sha256(json.dumps(sorted(domains)).encode()).hexdigest()[:20]
                name = f"web-{number}-{digest}"
                listeners[name] = listener(name, domains, number)
                hosts[name] = domains
                grants[name] = {
                    "port": number,
                    "leaf": port["terminatingTLS"]["secret"]["name"] if number == "443" else "",
                }
                del port["rules"]
                port["listener"] = {
                    "name": name,
                    "envoyConfig": {"kind": envoy["kind"], "name": envoy["metadata"]["name"]},
                }
        policies[key(policy)] = policy
    if len(certificates) > MAX_CERTIFICATES or len(listeners) > 100:
        raise ValueError("Strict inspection route or certificate budget exceeded.")
    envoy["spec"]["resources"].extend(listeners.values())
    admission = read_yaml("inspection/egress-backstop.yaml")
    spec: dict[str, Any] = admission["spec"]
    spec["matchConditions"] = [
        {
            "name": "outside-platform",
            "expression": 'request.kind.kind == "CiliumClusterwideNetworkPolicy" || '
            + f"!(request.namespace in {json.dumps(SYSTEM_NAMESPACES)})",
        }
    ]
    spec["variables"] = [
        {
            "name": "reviewed",
            "expression": 'request.kind.kind + "/" + '
            + '(request.kind.kind == "CiliumClusterwideNetworkPolicy" ? "" : request.namespace)'
            + ' + "/" + object.metadata.name in '
            + json.dumps(sorted(policies)),
        },
        {"name": "listeners", "expression": json.dumps(grants, sort_keys=True)},
        {"name": "hosts", "expression": json.dumps(hosts, sort_keys=True)},
    ]
    return Routes(policies, certificates, envoy, admission)
