"""Bounded offline profile checks. Symbolic overlap is not live enforcement proof."""

import copy
import hashlib
import ipaddress
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from straightjacket_profiles import EDITABLE, NativePolicies, declaration
from straightjacket_profiles.egress import isolate_scoped_egress
from straightjacket_profiles.namespaces import (
    SYSTEM_NAMESPACES,
    historical_admission_types,
    historical_namespace_scope,
)
from straightjacket_profiles.policies import key

DNS_KEY = "CiliumClusterwideNetworkPolicy//non-system-dns-https-allowlist"
DENY_KEY = "CiliumClusterwideNetworkPolicy//non-system-default-deny"
NAMESPACE = "k8s:io.kubernetes.pod.namespace"
DNS_SELECTOR = {"matchLabels": {NAMESPACE: "kube-system", "k8s:k8s-app": "kube-dns"}}
MAX_RULES = 256
MAX_FINDINGS = 128
NETWORK_KINDS = {"CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy", "NetworkPolicy"}
Relation = bool | None


class Unsupported(ValueError):
    """Valid-looking input whose meaning this processor cannot establish."""


def compile_dns_policy(document: dict[str, Any], rules: list[dict[str, str]]) -> dict[str, Any]:
    value = copy.deepcopy(document)
    try:
        value["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"] = copy.deepcopy(rules)
    except (KeyError, TypeError, IndexError) as error:
        raise ValueError("The fixed platform DNS policy has an unexpected shape.") from error
    return value


@dataclass(frozen=True)
class Constraint:
    allowed: frozenset[str] | None = None
    excluded: frozenset[str] = frozenset()
    absent: bool = True

    def intersect(self, other: "Constraint") -> "Constraint":
        allowed = (
            other.allowed
            if self.allowed is None
            else self.allowed
            if other.allowed is None
            else self.allowed & other.allowed
        )
        excluded = self.excluded | other.excluded
        return Constraint(
            None if allowed is None else allowed - excluded, excluded, self.absent and other.absent
        )

    def covers(self, other: "Constraint") -> bool:
        if other.absent and not self.absent:
            return False
        if other.allowed is not None:
            values = other.allowed - other.excluded
            return not values & self.excluded and (self.allowed is None or values <= self.allowed)
        return self.allowed is None and self.excluded <= other.excluded


def selector_constraints(value: dict[str, Any], namespace: str = "") -> dict[str, Constraint]:
    if not isinstance(value, dict) or set(value) - {"matchLabels", "matchExpressions"}:
        raise Unsupported("Unsupported selector fields.")
    result: dict[str, Constraint] = {}
    expressions = list(value.get("matchExpressions", []))
    expressions += [
        {"key": name, "operator": "In", "values": [item]}
        for name, item in value.get("matchLabels", {}).items()
    ]
    if namespace:
        expressions.append({"key": NAMESPACE, "operator": "In", "values": [namespace]})
    if len(expressions) > 64:
        raise Unsupported("Selector exceeds the 64-condition analysis bound.")
    for expression in expressions:
        if set(expression) - {"key", "operator", "values"}:
            raise Unsupported("Unsupported selector expression.")
        name, operator = expression["key"], expression["operator"]
        values = expression.get("values", [])
        if not isinstance(name, str) or not name or not isinstance(values, list):
            raise ValueError("Malformed selector.")
        if ":" in name and name not in (
            NAMESPACE,
            "k8s:k8s-app",
            "k8s:straightjacket.dev/body-capture",
            "k8s:straightjacket.dev/egress-scope",
        ):
            raise Unsupported("Label-source aliases require native selector evaluation.")
        if len(values) > 256 or any(not isinstance(item, str) for item in values):
            raise ValueError("Invalid selector values.")
        if operator in ("In", "NotIn"):
            if not values:
                raise ValueError("In/NotIn selectors require values.")
            condition = (
                Constraint(frozenset(values), absent=False)
                if operator == "In"
                else Constraint(excluded=frozenset(values))
            )
        elif operator in ("Exists", "DoesNotExist") and not values:
            condition = (
                Constraint(absent=False) if operator == "Exists" else Constraint(frozenset())
            )
        else:
            raise Unsupported("Unsupported selector operator or values.")
        result[name] = result.get(name, Constraint()).intersect(condition)
    return result


def scope_overlap(left: dict[str, Constraint], right: dict[str, Constraint]) -> bool:
    for name in left.keys() | right.keys():
        combined = left.get(name, Constraint()).intersect(right.get(name, Constraint()))
        if combined.allowed == frozenset() and not combined.absent:
            return False
    return True


def scope_covers(broad: dict[str, Constraint], narrow: dict[str, Constraint]) -> bool:
    return all(value.covers(narrow.get(name, Constraint())) for name, value in broad.items())


@dataclass(frozen=True)
class Port:
    protocol: str
    first: int = 1
    last: int = 65535
    name: str = ""

    def overlap(self, other: "Port") -> Relation:
        if self.protocol != other.protocol and "ANY" not in (self.protocol, other.protocol):
            return False
        if self.name or other.name:
            return None
        return max(self.first, other.first) <= min(self.last, other.last)

    def covers(self, other: "Port") -> bool:
        return (
            not self.name
            and not other.name
            and (self.protocol == "ANY" or self.protocol == other.protocol)
            and self.first <= other.first <= other.last <= self.last
        )


def parse_ports(values: list[dict[str, Any]]) -> tuple[Port, ...]:
    if len(values) > 64:
        raise Unsupported("More than 64 port entries in one rule.")
    if not values:
        return (Port("ANY"),)
    result = []
    for value in values:
        if set(value) - {"port", "endPort", "protocol"}:
            raise Unsupported("Unsupported port fields.")
        protocol = value.get("protocol", "TCP")
        if protocol not in ("TCP", "UDP", "SCTP", "ANY"):
            raise ValueError("Unknown port protocol.")
        raw = value.get("port")
        if raw is None:
            result.append(Port(protocol))
        elif isinstance(raw, (str, int)) and not isinstance(raw, bool) and str(raw).isdigit():
            first = int(raw)
            last = value.get("endPort", first)
            if type(last) is not int or not 1 <= first <= last <= 65535:
                raise ValueError("Invalid numeric port range.")
            result.append(Port(protocol, first, last))
        elif isinstance(raw, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,14}", raw):
            if "endPort" in value:
                raise ValueError("Named ports cannot have numeric ranges.")
            result.append(Port(protocol, name=raw))
        else:
            raise ValueError("Invalid port.")
    return tuple(result)


@dataclass(frozen=True)
class Peer:
    kind: str
    value: Any = None


def cidr_peer(cidr: str, exceptions: list[str]) -> Peer:
    if len(exceptions) > 64:
        raise Unsupported("More than 64 exclusions in one CIDR.")
    network = ipaddress.ip_network(cidr, strict=True)
    start, end = int(network.network_address), int(network.broadcast_address)
    remaining = [(start, end)]
    for excluded in exceptions:
        child = ipaddress.ip_network(excluded, strict=True)
        first, last = int(child.network_address), int(child.broadcast_address)
        if child.version != network.version or not start <= first <= last <= end:
            raise ValueError("CIDR exceptions must be contained in their network.")
        next_ranges = []
        for low, high in remaining:
            if last < low or first > high:
                next_ranges.append((low, high))
                continue
            if low < first:
                next_ranges.append((low, first - 1))
            if last < high:
                next_ranges.append((last + 1, high))
        remaining = next_ranges
        if len(remaining) > 256:
            raise Unsupported("CIDR exclusions exceed the analysis bound.")
    return Peer("cidr", tuple((network.version, low, high) for low, high in remaining))


def parse_peers(
    rule: dict[str, Any], incoming: bool, namespace: str, cilium: bool
) -> tuple[Peer, ...]:
    prefix = "from" if incoming else "to"
    if cilium:
        result = []
        for value in rule.get(prefix + "Endpoints", []):
            explicit = NAMESPACE in value.get("matchLabels", {}) or any(
                item.get("key") == NAMESPACE for item in value.get("matchExpressions", [])
            )
            result.append(Peer("pod", selector_constraints(value, "" if explicit else namespace)))
        result += [Peer("entity", value) for value in rule.get(prefix + "Entities", [])]
        result += [cidr_peer(value, []) for value in rule.get(prefix + "CIDR", [])]
        for value in rule.get(prefix + "CIDRSet", []):
            if set(value) - {"cidr", "except"} or "cidr" not in value:
                raise Unsupported("Dynamic CIDR groups need cluster state.")
            result.append(cidr_peer(value["cidr"], value.get("except", [])))
        for value in rule.get("toFQDNs", []):
            if set(value) == {"matchName"}:
                result.append(Peer("fqdn", value["matchName"]))
            else:
                raise Unsupported("Wildcard connection destinations are not evaluated.")
    else:
        result = []
        for value in rule.get(prefix, []):
            if set(value) == {"ipBlock"}:
                result.append(
                    cidr_peer(value["ipBlock"]["cidr"], value["ipBlock"].get("except", []))
                )
            elif set(value) <= {"podSelector", "namespaceSelector"}:
                if "namespaceSelector" in value:
                    raise Unsupported("Namespace-label peer matching requires namespace inventory.")
                result.append(
                    Peer("pod", selector_constraints(value.get("podSelector", {}), namespace))
                )
            else:
                raise Unsupported("Unsupported Kubernetes peer fields.")
    if len(result) > 64:
        raise Unsupported("More than 64 peers in one rule.")
    return tuple(result) or (Peer("any"),)


def peer_overlap(left: Peer, right: Peer) -> Relation:
    if "any" in (left.kind, right.kind):
        return True
    if left.kind == right.kind == "pod":
        return scope_overlap(left.value, right.value)
    if left.kind == right.kind == "cidr":
        return any(
            a[0] == b[0] and max(a[1], b[1]) <= min(a[2], b[2])
            for a in left.value
            for b in right.value
        )
    if left.kind == right.kind == "fqdn":
        return True if left.value == right.value else None
    if left.kind == right.kind == "entity":
        return True if left.value == right.value else None
    if left.kind == "entity" and left.value == "world" and right.kind == "pod":
        return False
    if right.kind == "entity" and right.value == "world" and left.kind == "pod":
        return False
    return None


def peer_covers(broad: Peer, narrow: Peer) -> bool:
    if broad.kind == "any":
        return True
    if broad.kind != narrow.kind:
        return False
    if broad.kind == "pod":
        return scope_covers(broad.value, narrow.value)
    if broad.kind == "cidr":
        return all(
            any(
                child[0] == parent[0] and parent[1] <= child[1] <= child[2] <= parent[2]
                for parent in broad.value
            )
            for child in narrow.value
        )
    return broad.value == narrow.value


def any_relation(values: Iterable[Relation]) -> Relation:
    unknown = False
    for value in values:
        if value is True:
            return True
        unknown |= value is None
    return None if unknown else False


@dataclass
class Rule:
    reference: str
    policy: str
    path: str
    direction: str
    deny: bool
    subject: dict[str, Constraint]
    peers: tuple[Peer, ...]
    ports: tuple[Port, ...]
    group: dict[str, Any]
    outcome: str = "declared"

    def overlaps(self, other: "Rule") -> Relation:
        if self.direction != other.direction or not scope_overlap(self.subject, other.subject):
            return False
        port = any_relation(left.overlap(right) for left in self.ports for right in other.ports)
        if port is False:
            return False
        peer = any_relation(
            peer_overlap(left, right) for left in self.peers for right in other.peers
        )
        return False if peer is False else True if port is True and peer is True else None

    def covers(self, other: "Rule") -> bool:
        return (
            scope_covers(self.subject, other.subject)
            and all(any(port.covers(value) for port in self.ports) for value in other.ports)
            and all(any(peer_covers(peer, value) for peer in self.peers) for value in other.peers)
        )

    @property
    def inspected(self) -> bool:
        return bool(self.group.get("terminatingTLS") and self.group.get("originatingTLS"))

    @property
    def dns(self) -> list[dict[str, str]]:
        return self.group.get("rules", {}).get("dns", [])


@dataclass
class ProcessedProfile:
    documents: list[dict[str, Any]]
    platform_keys: set[str]
    report: dict[str, Any]


@dataclass
class Processor:
    findings: list[dict[str, Any]] = field(default_factory=list)
    limited: bool = False

    def finding(self, code: str, severity: str, message: str, *references: str) -> None:
        item = {"code": code, "severity": severity, "message": message, "rules": list(references)}
        if item in self.findings:
            return
        if len(self.findings) < MAX_FINDINGS:
            self.findings.append(item)
        else:
            self.limited = True

    def compile_network(self, document: dict[str, Any], default_deny: bool) -> list[Rule]:
        identifier = key(document)
        cilium = document["kind"] != "NetworkPolicy"
        namespace = document["metadata"].get("namespace", "")
        if document["kind"] != "CiliumClusterwideNetworkPolicy":
            namespace = namespace or "default"
        if "spec" in document and "specs" in document:
            raise Unsupported("Simultaneous spec and specs are not evaluated.")
        specs = (
            [(document["spec"], "/spec")]
            if "spec" in document
            else [(spec, f"/specs/{index}") for index, spec in enumerate(document.get("specs", []))]
        )
        if not specs:
            raise ValueError("Missing policy specification.")
        result = []
        for spec, path in specs:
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
                raise Unsupported("Unrecognized network-policy fields.")
            subject = selector_constraints(
                spec.get("endpointSelector" if cilium else "podSelector", {}), namespace
            )
            if not scope_overlap(subject, subject):
                self.finding(
                    "empty-selector",
                    "conflict",
                    "This policy selects no possible workload.",
                    identifier,
                )
            if default_deny:
                continue
            for direction in ("ingress", "egress", "ingressDeny", "egressDeny"):
                incoming = direction.startswith("ingress")
                prefix = "from" if incoming else "to"
                for index, rule in enumerate(spec.get(direction, [])):
                    rule_path = f"{path}/{direction}/{index}"
                    known = (
                        {prefix + suffix for suffix in ("Endpoints", "Entities", "CIDR", "CIDRSet")}
                        | {"toPorts", "toFQDNs"}
                        if cilium
                        else {prefix, "ports"}
                    )
                    if set(rule) - known:
                        self.finding(
                            "unsupported-rule",
                            "unknown",
                            "Additional traffic conditions need native review.",
                            identifier + "#" + rule_path,
                        )
                        continue
                    peers = parse_peers(rule, incoming, namespace, cilium)
                    groups = (
                        rule.get("toPorts", []) or [{}]
                        if cilium
                        else [{"ports": rule.get("ports", [])}]
                    )
                    for group_index, group in enumerate(groups):
                        group_path = rule_path + (
                            f"/toPorts/{group_index}" if cilium and rule.get("toPorts") else ""
                        )
                        reference = identifier + "#" + group_path
                        if set(group) - {
                            "ports",
                            "rules",
                            "serverNames",
                            "terminatingTLS",
                            "originatingTLS",
                        }:
                            self.finding(
                                "unsupported-l7",
                                "unknown",
                                "Additional L7 configuration needs native review.",
                                reference,
                            )
                            continue
                        if set(group.get("rules", {})) - {"dns", "http"}:
                            self.finding(
                                "unsupported-l7",
                                "unknown",
                                "Only reviewed HTTP/DNS conditions are analyzed.",
                                reference,
                            )
                            continue
                        if len(group.get("rules", {}).get("dns", [])) > 1024:
                            raise Unsupported("DNS matching exceeds the 1024-name analysis bound.")
                        result.append(
                            Rule(
                                reference,
                                identifier,
                                group_path,
                                "ingress" if incoming else "egress",
                                direction.endswith("Deny"),
                                subject,
                                peers,
                                parse_ports(group.get("ports", [])),
                                group,
                            )
                        )
                        if len(result) > MAX_RULES:
                            raise Unsupported("Profile exceeds the 256-rule analysis bound.")
        return result


def dns_matches(rule: dict[str, str], domain: str) -> Relation:
    if set(rule) == {"matchName"}:
        return rule["matchName"].lower().rstrip(".") == domain.lower().rstrip(".")
    if set(rule) != {"matchPattern"}:
        return None
    pattern = rule["matchPattern"].lower().rstrip(".")
    domain = domain.lower().rstrip(".")
    if pattern == "*":
        return True
    if pattern.startswith("**.") and "*" not in pattern[3:]:
        return domain.endswith("." + pattern[3:])
    if pattern.startswith("*.") and "*" not in pattern[2:]:
        return domain.endswith("." + pattern[2:]) and domain.count(".") == pattern.count(".")
    return None


def is_cluster_dns(rule: Rule) -> bool:
    expected = Peer("pod", selector_constraints(DNS_SELECTOR))
    return (
        rule.direction == "egress"
        and not rule.deny
        and bool(rule.dns)
        and len(rule.peers) == 1
        and peer_covers(expected, rule.peers[0])
        and all(
            value.first == value.last == 53 and value.protocol in ("TCP", "UDP")
            for value in rule.ports
        )
    )


def reviewed_web(rule: Rule) -> bool:
    from straightjacket_profiles.inspection import terminating_secret

    if rule.deny or rule.direction != "egress" or any(peer.kind != "fqdn" for peer in rule.peers):
        return False
    names = [peer.value for peer in rule.peers]
    if any(not isinstance(name, str) or not re.fullmatch(r"[a-z0-9.-]+", name) for name in names):
        return False
    if len(rule.ports) != 1:
        return False
    port = rule.ports[0]
    if (
        port.name
        or port.protocol != "TCP"
        or port.first != port.last
        or port.first not in (80, 443)
    ):
        return False
    expected = [{"host": "^" + re.escape(name) + f"(?::{port.first})?$"} for name in names]
    if rule.group.get("rules") != {"http": expected}:
        return False
    if port.first == 443:
        return (
            set(rule.group.get("serverNames", [])) == set(names)
            and terminating_secret(rule.group.get("terminatingTLS"), names)
            and rule.group.get("originatingTLS")
            == {"secret": {"namespace": "straightjacket-system", "name": "lab-origin-trust"}}
        )
    return not rule.inspected


def process_profile(
    documents: list[dict[str, Any]],
    *,
    platform: dict[str, dict[str, Any]],
    observations: dict[str, dict[str, Any]],
    dns_rules: list[dict[str, str]] | None = None,
) -> ProcessedProfile:
    """Analyze the supported saved-profile subset; never query or modify a cluster."""
    processor = Processor()
    if len(documents) > 100 or len(json.dumps(documents)) > 1_048_576:
        raise ValueError("Profile analysis accepts at most 100 documents / 1 MiB.")
    effective = copy.deepcopy(documents)
    trusted: set[str] = set()
    rules: list[Rule] = []
    seen = set()
    validator = NativePolicies(frozenset(SYSTEM_NAMESPACES), observations=observations)
    for position, document in enumerate(effective):
        try:
            identifier = key(document)
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            processor.finding("malformed-policy", "invalid", str(error), f"document/{position}")
            continue
        if identifier in seen:
            processor.finding(
                "duplicate-policy", "invalid", "Duplicate policy identity.", identifier
            )
        seen.add(identifier)
        expected = platform.get(identifier)
        if expected is not None:
            variants = [expected, historical_namespace_scope(expected)]
            variants += [historical_admission_types(value) for value in tuple(variants)]
            if (
                document.get("apiVersion") == expected.get("apiVersion")
                and document["metadata"] == expected["metadata"]
                and any(declaration(document) == declaration(value) for value in variants)
            ):
                trusted.add(identifier)
            else:
                processor.finding(
                    "platform-changed",
                    "invalid",
                    "A mandatory platform declaration was changed.",
                    identifier,
                )
        elif document["kind"] in EDITABLE:
            try:
                validator.validate(document)
            except ValueError as error:
                processor.finding("native-validation", "invalid", str(error), identifier)
        else:
            processor.finding(
                "unsupported-policy",
                "unknown",
                "This policy kind requires native validation.",
                identifier,
            )
        if identifier == DNS_KEY and dns_rules is not None:
            try:
                document = compile_dns_policy(document, dns_rules)
                effective[position] = document
            except ValueError as error:
                processor.finding("dns-compilation", "invalid", str(error), identifier)
        if document["kind"] in NETWORK_KINDS:
            document = isolate_scoped_egress(document)
            effective[position] = document
            try:
                rules.extend(
                    processor.compile_network(
                        document, identifier == DENY_KEY and identifier in trusted
                    )
                )
            except Unsupported as error:
                processor.finding("unsupported-rule", "unknown", str(error), identifier)
            except (ValueError, KeyError, TypeError, AttributeError) as error:
                processor.finding(
                    "malformed-network", "invalid", f"Malformed network rule: {error}", identifier
                )
        elif document["kind"] == "ValidatingPolicy" and identifier not in trusted:
            processor.finding(
                "custom-cel",
                "unknown",
                "Custom CEL semantics are not evaluated offline.",
                identifier,
            )
    for identifier in platform.keys() - seen:
        processor.finding(
            "platform-missing",
            "invalid",
            "A mandatory platform declaration is missing.",
            identifier,
        )
    if len(rules) > MAX_RULES:
        processor.finding(
            "analysis-limit", "unknown", "Profile exceeds the 256-rule analysis bound."
        )
        rules = rules[:MAX_RULES]
    cost = sum(
        len(rule.ports)
        * sum(max(1, len(peer.value)) if peer.kind in ("pod", "cidr") else 1 for peer in rule.peers)
        for rule in rules
    )
    if cost > 2048:
        processor.finding(
            "analysis-limit",
            "unknown",
            "The combined selector/peer/port complexity exceeds the offline analysis bound.",
        )
        rules = []
    allows, denies = (
        [rule for rule in rules if not rule.deny],
        [rule for rule in rules if rule.deny],
    )
    for allow in allows:
        for deny in denies:
            overlap = allow.overlaps(deny)
            if overlap is False:
                continue
            if overlap is None:
                processor.finding(
                    "possible-deny-overlap",
                    "unknown",
                    "A deny may overlap this allow; DNS/endpoint resolution is required.",
                    allow.reference,
                    deny.reference,
                )
                if allow.outcome == "declared":
                    allow.outcome = "unresolved"
            else:
                covered = deny.covers(allow)
                processor.finding(
                    "allow-deny-overlap",
                    "conflict",
                    "The deny covers this allow."
                    if covered
                    else "The deny blocks part of this allow's matching traffic.",
                    allow.reference,
                    deny.reference,
                )
                if allow.outcome != "denied":
                    allow.outcome = "denied" if covered else "partially-denied"
        if any(port.name for port in allow.ports):
            processor.finding(
                "named-port",
                "unknown",
                "Named ports require the selected workload's port mapping.",
                allow.reference,
            )
            if allow.outcome == "declared":
                allow.outcome = "unresolved"
    for allow in allows:
        for other in allows:
            if not allow.inspected or other.inspected or allow is other:
                continue
            overlap = allow.overlaps(other)
            if overlap is not False:
                processor.finding(
                    "tls-overlap",
                    "conflict" if overlap is True else "unknown",
                    "Another matching allow lacks TLS inspection; native policy merging "
                    "needs review.",
                    allow.reference,
                    other.reference,
                )
                if allow.outcome == "declared":
                    allow.outcome = "unresolved"
        for peer in allow.peers:
            if peer.kind != "fqdn":
                continue
            matches = []
            candidates = []
            for dns in allows:
                if not is_cluster_dns(dns) or not scope_overlap(allow.subject, dns.subject):
                    continue
                candidate = any_relation(dns_matches(rule, peer.value) for rule in dns.dns)
                if candidate is not False:
                    candidates.append(dns)
                if (
                    candidate is True
                    and scope_covers(dns.subject, allow.subject)
                    and dns.outcome == "declared"
                ):
                    matches.append(dns)
            if not matches:
                processor.finding(
                    "dns-scope-unresolved" if candidates else "missing-dns-grant",
                    "unknown" if candidates else "conflict",
                    "DNS grants do not provably cover the same workloads."
                    if candidates
                    else f"No matching cluster-DNS grant for {peer.value} in this profile.",
                    allow.reference,
                    *(item.reference for item in candidates),
                )
                if allow.outcome == "declared":
                    allow.outcome = "unresolved"
            if not reviewed_web(allow):
                processor.finding(
                    "http-tls-conditions",
                    "unknown",
                    "HTTP/TLS conditions differ from the reviewed exact-host form; "
                    "native evaluation is required.",
                    allow.reference,
                )
                if allow.outcome == "declared":
                    allow.outcome = "unresolved"
    if processor.limited:
        processor.findings.append(
            {
                "code": "finding-limit",
                "severity": "unknown",
                "message": "More findings exist than the 128-entry report bound.",
                "rules": [],
            }
        )
    severities = {item["severity"] for item in processor.findings}
    state = next(
        (
            name
            for severity, name in (
                ("invalid", "invalid"),
                ("conflict", "conflicting"),
                ("unknown", "indeterminate"),
            )
            if severity in severities
        ),
        "supported",
    )
    outbound = [rule for rule in allows if rule.direction == "egress"]
    web = [rule for rule in outbound if reviewed_web(rule)]
    restricted_web = (
        state == "supported"
        and DENY_KEY in trusted
        and bool(web)
        and all(reviewed_web(rule) or is_cluster_dns(rule) for rule in outbound)
    )
    report = {
        "version": 1,
        "state": state,
        "scope": "saved-profile-only",
        "live_verified": False,
        "input_digest": hashlib.sha256(json.dumps(effective, sort_keys=True).encode()).hexdigest(),
        "findings": processor.findings,
        "rules": [
            {
                "id": rule.reference,
                "policy": rule.policy,
                "path": rule.path,
                "outcome": "deny" if rule.deny else rule.outcome,
            }
            for rule in rules
        ],
        "restricted_web": {
            "confirmed": restricted_web,
            "domains": sorted({peer.value for rule in web for peer in rule.peers})
            if restricted_web
            else [],
            "services": sorted(
                {
                    "HTTP (TCP 80)" if rule.ports[0].first == 80 else "Inspected HTTPS (TCP 443)"
                    for rule in web
                }
            )
            if restricted_web
            else [],
        },
        "limitations": [
            "Only supplied profile rules are analyzed; other cluster policies are excluded.",
            "Selectors are compared symbolically, not matched against live Pods/namespaces.",
            "DNS/IP resolution, named ports and arbitrary HTTP/CEL expressions may remain unknown.",
            "Native server-side validation and live enforcement checks are still required.",
        ],
    }
    return ProcessedProfile(effective, trusted, report)
