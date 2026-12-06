"""Read-only profile rollups, not an effective-policy or live-enforcement evaluator."""

from typing import Any

import yaml
from fastapi import HTTPException
from straightjacket_profiles import declaration
from straightjacket_profiles.analysis import ProcessedProfile, process_profile
from straightjacket_profiles.namespaces import SYSTEM_NAMESPACES
from straightjacket_telemetry.guest_protocol import SYSCALL_NAMES
from straightjacket_telemetry.policy import CapturePolicy

from straightjacket_companion.models import documents
from straightjacket_companion.profiles import PolicyProfiles, policy_key, profile_documents


def selector(value: dict[str, Any], *, empty: str = "All Pods") -> str:
    if value == {
        "matchLabels": {
            "k8s:io.kubernetes.pod.namespace": "kube-system",
            "k8s:k8s-app": "kube-dns",
        }
    }:
        return "Cluster DNS (kube-dns)"
    parts = [f"{key}={item}" for key, item in sorted(value.get("matchLabels", {}).items())]
    expressions = value.get("matchExpressions", [])
    namespace_exists = {"key": "k8s:io.kubernetes.pod.namespace", "operator": "Exists"}
    namespace_exclusion = next(
        (
            item
            for item in expressions
            if item.get("key") == "k8s:io.kubernetes.pod.namespace"
            and item.get("operator") == "NotIn"
            and set(item.get("values", [])) == set(SYSTEM_NAMESPACES)
        ),
        None,
    )
    if namespace_exists in expressions and namespace_exclusion is not None:
        parts.append("All workload namespaces")
        expressions = [
            item for item in expressions if item not in (namespace_exists, namespace_exclusion)
        ]
    for expression in expressions:
        key, operator = expression["key"], expression["operator"]
        values = ", ".join(expression.get("values", []))
        if key == "k8s:straightjacket.dev/body-capture" and operator == "DoesNotExist":
            parts.append("Excludes body-capture Pods")
            continue
        parts.append(
            {
                "In": f"{key} in ({values})",
                "NotIn": f"{key} not in ({values})",
                "Exists": f"{key} present",
                "DoesNotExist": f"{key} absent",
            }.get(operator, f"{key}: {operator} ({values})")
        )
    if set(value) - {"matchLabels", "matchExpressions"}:
        raise ValueError("Unrecognized selector fields.")
    return "; ".join(parts) or empty


def ports(values: list[dict[str, Any]], *, cilium: bool) -> list[str]:
    result = []
    for value in values:
        if set(value) - {"port", "endPort", "protocol"}:
            raise ValueError("Additional port conditions need Advanced view.")
        start = value.get("port")
        if start is None:
            label = "All ports"
        else:
            label = str(start)
            if "endPort" in value:
                label += "-" + str(value["endPort"])
        protocol = value.get("protocol", "TCP")
        if protocol not in ("TCP", "UDP", "SCTP", "ANY") or (not cilium and protocol == "ANY"):
            raise ValueError("Unrecognized transport protocol.")
        result.append(f"{label} / {protocol}")
    return list(dict.fromkeys(result)) or ["All ports"]


def cilium_peers(rule: dict[str, Any], incoming: bool) -> tuple[list[str], list[str], list[str]]:
    prefix = "from" if incoming else "to"
    peers, domains, addresses = [], [], []
    for value in rule.get(prefix + "Endpoints", []):
        peers.append(selector(value))
    for entity in rule.get(prefix + "Entities", []):
        peers.append({"world": "External destinations", "cluster": "Cluster"}.get(entity, entity))
    for address in rule.get(prefix + "CIDR", []):
        peers.append(address)
        addresses.append(address)
    for entry in rule.get(prefix + "CIDRSet", []):
        if set(entry) - {"cidr", "except"} or "cidr" not in entry:
            raise ValueError("Dynamic CIDR groups need Advanced view.")
        address = entry["cidr"]
        if entry.get("except"):
            address += " except " + ", ".join(entry["except"])
        peers.append(address)
        addresses.append(address)
    for entry in rule.get("toFQDNs", []):
        if len(entry) != 1 or not set(entry) <= {"matchName", "matchPattern"}:
            raise ValueError("Unrecognized DNS destination.")
        domain = next(iter(entry.values()))
        domains.append(domain)
        peers.append(domain)
    if not peers:
        peers = ["All peers"]
    return peers, domains, addresses


def kubernetes_peers(rule: dict[str, Any], incoming: bool) -> tuple[list[str], list[str]]:
    peers, addresses = [], []
    for peer in rule.get("from" if incoming else "to", []):
        if set(peer) - {"ipBlock", "podSelector", "namespaceSelector"}:
            raise ValueError("Unrecognized Kubernetes peer.")
        if "ipBlock" in peer:
            if set(peer) != {"ipBlock"} or set(peer["ipBlock"]) - {"cidr", "except"}:
                raise ValueError("Unrecognized IP block conditions.")
            address = peer["ipBlock"]["cidr"]
            if peer["ipBlock"].get("except"):
                address += " except " + ", ".join(peer["ipBlock"]["except"])
            peers.append(address)
            addresses.append(address)
        else:
            scope = (
                "Namespaces: " + selector(peer["namespaceSelector"], empty="All namespaces")
                if "namespaceSelector" in peer
                else "Same namespace"
            )
            peers.append(scope + "; " + selector(peer.get("podSelector", {})))
    return peers or ["All peers"], addresses


def network_rules(
    document: dict[str, Any], *, default_deny: bool
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    rows, lookups, warnings = [], [], []
    kind, metadata = document["kind"], document["metadata"]
    cilium = kind != "NetworkPolicy"
    specs = (
        [(document["spec"], "/spec")]
        if "spec" in document
        else [(spec, f"/specs/{index}") for index, spec in enumerate(document.get("specs", []))]
    )
    if not specs:
        raise ValueError("Missing network-policy specification.")
    for spec, spec_path in specs:
        allowed = (
            {
                "endpointSelector",
                "ingress",
                "egress",
                "ingressDeny",
                "egressDeny",
                "enableDefaultDeny",
                "description",
            }
            if cilium
            else {"podSelector", "ingress", "egress", "policyTypes"}
        )
        if set(spec) - allowed:
            raise ValueError("Additional network-policy conditions need Advanced view.")
        scope = selector(spec.get("endpointSelector" if cilium else "podSelector", {}))
        if namespace := metadata.get("namespace"):
            scope = namespace + ": " + scope
        elif scope == "All Pods":
            scope = "All namespaces; all Pods"
        if default_deny:
            continue
        for direction in ("ingress", "egress", "ingressDeny", "egressDeny"):
            incoming, denied = direction.startswith("ingress"), direction.endswith("Deny")
            for rule_index, rule in enumerate(spec.get(direction, [])):
                try:
                    prefix = "from" if incoming else "to"
                    known = (
                        {prefix + field for field in ("Endpoints", "Entities", "CIDR", "CIDRSet")}
                        | {"toPorts", "toFQDNs"}
                        if cilium
                        else {prefix, "ports"}
                    )
                    if set(rule) - known:
                        raise ValueError("Additional traffic conditions need Advanced view.")
                    if cilium:
                        peers, names, ips = cilium_peers(rule, incoming)
                        groups = rule.get("toPorts", []) or [{}]
                    else:
                        peers, ips = kubernetes_peers(rule, incoming)
                        names, groups = [], [{"ports": rule.get("ports", [])}]
                    for group_index, group in enumerate(groups):
                        if set(group) - {
                            "ports",
                            "rules",
                            "serverNames",
                            "terminatingTLS",
                            "originatingTLS",
                        }:
                            raise ValueError("Additional L7 conditions need Advanced view.")
                        checks = []
                        queries = []
                        l7 = group.get("rules", {})
                        if set(l7) - {"dns", "http"}:
                            raise ValueError("Additional L7 protocols need Advanced view.")
                        if l7.get("dns"):
                            for item in l7["dns"]:
                                if len(item) != 1 or not set(item) <= {"matchName", "matchPattern"}:
                                    raise ValueError("Unrecognized DNS lookup rule.")
                            if not denied:
                                queries = [next(iter(item.values())) for item in l7["dns"]]
                                lookups.extend(queries)
                            checks.append("DNS names restricted")
                        if "http" in l7:
                            checks.append("HTTP rules apply")
                        terminating, originating = (
                            bool(group.get("terminatingTLS")),
                            bool(group.get("originatingTLS")),
                        )
                        if terminating and originating:
                            checks.append("TLS inspection + upstream TLS")
                        elif terminating or originating:
                            checks.append("Partial TLS configuration; review Advanced")
                        if group.get("serverNames"):
                            checks.append("TLS server names: " + ", ".join(group["serverNames"]))
                        rows.append(
                            {
                                "policy": metadata["name"],
                                "key": policy_key(document),
                                "scope": scope,
                                "direction": "Ingress" if incoming else "Egress",
                                "action": "Deny" if denied else "Allow",
                                "peers": peers,
                                "ports": ports(group.get("ports", []), cilium=cilium),
                                "domains": names,
                                "ips": ips,
                                "checks": checks,
                                "dns_queries": queries,
                                "tls_inspection": terminating and originating,
                                "rule_id": policy_key(document)
                                + "#"
                                + (
                                    f"{spec_path}/{direction}/{rule_index}"
                                    + (
                                        f"/toPorts/{group_index}"
                                        if cilium and rule.get("toPorts")
                                        else ""
                                    )
                                ),
                            }
                        )
                except (KeyError, TypeError, ValueError) as error:
                    warnings.append(f"{metadata['name']}: {error}")
    return rows, sorted(set(lookups)), warnings


def analyze_saved_profile(
    profiles: PolicyProfiles, identifier: str, revision: int
) -> tuple[dict[str, Any], ProcessedProfile]:
    profile = profiles.get(identifier)
    if profile["revision"] != revision:
        raise HTTPException(409, "Profile changed. Refresh its summary.")
    native = profile_documents(profile["policies"])
    platform = {key: documents(text)[0] for key, text in profiles.platform.items()}
    processed = process_profile(
        native,
        platform=platform,
        observations=profiles.observations,
        dns_rules=profile.get("dns_rules"),
    )
    processed.report.update(profile_id=profile["id"], profile_revision=profile["revision"])
    return profile, processed


def summarize(profiles: PolicyProfiles, identifier: str, revision: int) -> dict[str, Any]:
    profile, processed = analyze_saved_profile(profiles, identifier, revision)
    native = profile_documents(profile["policies"])
    matched = processed.platform_keys
    evaluated = {rule["id"]: rule["outcome"] for rule in processed.report["rules"]}
    traffic: list[dict[str, Any]] = []
    dns: list[str] = []
    warnings: list[str] = []
    for document in processed.documents:
        if document["kind"] not in (
            "CiliumNetworkPolicy",
            "CiliumClusterwideNetworkPolicy",
            "NetworkPolicy",
        ):
            if (
                document["kind"] not in ("TracingPolicy", "TracingPolicyNamespaced")
                and policy_key(document) not in matched
            ):
                warnings.append(
                    f"{document['metadata']['name']}: Custom safeguard; review Advanced."
                )
            continue
        try:
            rows, names, limitations = network_rules(
                document,
                default_deny=document["metadata"]["name"] == "non-system-default-deny"
                and policy_key(document) in matched,
            )
            traffic.extend(
                {**row, "outcome": evaluated.get(row["rule_id"], "not-analyzed")} for row in rows
            )
            dns.extend(names)
            warnings.extend(limitations)
        except (KeyError, TypeError, ValueError) as error:
            warnings.append(f"{document['metadata']['name']}: {error}")
    safeguards = []
    for title, required in (
        ("Default-deny networking", {"non-system-default-deny"}),
        (
            "gVisor sandbox",
            {
                "gvisor",
                "default-workload-gvisor",
                "require-workload-gvisor",
                "straightjacket-gvisor-backstop",
            },
        ),
        (
            "Restricted namespaces",
            {"secure-non-system-namespaces", "straightjacket-namespace-security"},
        ),
        (
            "Workload CA trust",
            {"distribute-workload-trust", "inject-workload-trust", "straightjacket-workload-trust"},
        ),
    ):
        required_keys = {key for key in profiles.platform if key.rsplit("/", 1)[-1] in required}
        present = required_keys & matched
        safeguards.append(
            {
                "name": title,
                "state": "Included"
                if present and present == required_keys
                else "Partial"
                if present
                else "Not included",
            }
        )
    capture = CapturePolicy(
        yaml.safe_load(
            (profiles.store.repository / "assets/runtime/telemetry-policy.yaml").read_text()
        )
    )
    points = capture.document["trace_session"]["points"]
    syscalls = sorted({int(point["name"].split("/")[2]) for point in points})
    stages = sorted({point["name"].split("/")[3] for point in points})
    host = []
    for document in native:
        if document["kind"] not in ("TracingPolicy", "TracingPolicyNamespaced"):
            continue
        spec = document["spec"]
        if set(spec) - {"kprobes", "podSelector", "containerSelector", "options"}:
            warnings.append(
                f"{document['metadata']['name']}: Additional host probes; review Advanced."
            )
        hooks = [probe["call"] for probe in spec.get("kprobes", [])]
        actions = sorted(
            {
                action["action"]
                for probe in spec.get("kprobes", [])
                for selection in probe.get("selectors", [])
                for action in selection.get("matchActions", [])
            }
        )
        host.append(
            {
                "name": document["metadata"]["name"],
                "scope": document["metadata"].get("namespace") or "Cluster-wide",
                "hooks": hooks,
                "actions": actions,
                "development_observation": document["metadata"]["name"] in profiles.observations
                and declaration(document)
                == declaration(profiles.observations[document["metadata"]["name"]]),
            }
        )
    return {
        "id": profile["id"],
        "revision": profile["revision"],
        "dns": sorted(set(dns)),
        "traffic": traffic,
        "warnings": sorted(set(warnings)),
        "safeguards": safeguards,
        "host_monitoring": host,
        "analysis": processed.report,
        "syscalls": {
            "names": [SYSCALL_NAMES.get(number, f"syscall {number}") for number in syscalls],
            "stages": stages,
            "points": len(points),
            "profile": capture.profile,
            "policy": capture.name,
            "revision": capture.revision,
            "context_fields": sorted(
                {field for point in points for field in point["context_fields"]}
            ),
            "basis": (
                "Repository capture policy; separate from this profile. Not a live inspection."
            ),
        },
    }
