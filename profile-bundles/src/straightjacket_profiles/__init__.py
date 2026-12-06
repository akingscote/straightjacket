"""Service-specific native policy validators; no policy execution or DSL."""

import copy
import re
from typing import Any

APIS = {
    "CiliumNetworkPolicy": ("cilium.io/v2", "ciliumnetworkpolicies"),
    "CiliumClusterwideNetworkPolicy": ("cilium.io/v2", "ciliumclusterwidenetworkpolicies"),
    "TracingPolicyNamespaced": ("cilium.io/v1alpha1", "tracingpoliciesnamespaced"),
    "TracingPolicy": ("cilium.io/v1alpha1", "tracingpolicies"),
    "MutatingPolicy": ("policies.kyverno.io/v1", "mutatingpolicies"),
    "ValidatingPolicy": ("policies.kyverno.io/v1", "validatingpolicies"),
    "GeneratingPolicy": ("policies.kyverno.io/v1", "generatingpolicies"),
    "ValidatingAdmissionPolicy": ("admissionregistration.k8s.io/v1", "validatingadmissionpolicies"),
    "ValidatingAdmissionPolicyBinding": (
        "admissionregistration.k8s.io/v1",
        "validatingadmissionpolicybindings",
    ),
    "RuntimeClass": ("node.k8s.io/v1", "runtimeclasses"),
}
EDITABLE = {
    "CiliumNetworkPolicy",
    "CiliumClusterwideNetworkPolicy",
    "ValidatingPolicy",
    "TracingPolicyNamespaced",
    "TracingPolicy",
}


def identity(document: dict[str, Any]) -> tuple[str, str, str]:
    return (
        document["kind"],
        document["metadata"].get("namespace", ""),
        document["metadata"]["name"],
    )


def exact_domains(value: Any) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ValueError(
            "The selected profile needs a non-empty allowed_domains list in DNS settings."
        )
    for domain in value:
        if (
            not isinstance(domain, str)
            or len(domain) > 253
            or (not re.fullmatch("(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}", domain))
        ):
            raise ValueError(
                "DNS settings must use exact lowercase domains, not URLs or wildcards."
            )
    return value


def declaration(document: dict[str, Any]) -> dict[str, Any]:

    def normalize(value: Any, key: str = "") -> Any:
        if isinstance(value, dict):
            return {name: normalize(item, name) for name, item in value.items()}
        if isinstance(value, list):
            return [normalize(item) for item in value]
        if key == "expression" and isinstance(value, str):
            return re.findall(
                "\"(?:\\\\.|[^\"\\\\])*\"|'(?:\\\\.|[^'\\\\])*'|[a-zA-Z_][a-zA-Z_0-9]*|[0-9]+|\\S",
                value,
            )
        return value

    body = copy.deepcopy(
        {
            key: value
            for key, value in document.items()
            if key not in ("metadata", "status", "apiVersion", "kind")
        }
    )
    spec = body.get("spec")
    if isinstance(spec, dict):
        if document.get("kind") in ("TracingPolicy", "TracingPolicyNamespaced"):
            for probe in spec.get("kprobes", []):
                probe.setdefault("return", False)
                for argument in probe.get("args", []):
                    argument.setdefault("maxData", False)
                    argument.setdefault("resolve", "")
                    argument.setdefault("returnCopy", False)
        if document.get("kind") in ("MutatingPolicy", "GeneratingPolicy"):
            evaluation = spec.setdefault("evaluation", {})
            if isinstance(evaluation, dict):
                evaluation.setdefault("skipBackgroundRequests", True)
        if document.get("kind") == "ValidatingAdmissionPolicy":
            constraints = spec.setdefault("matchConstraints", {})
            if isinstance(constraints, dict):
                constraints.setdefault("matchPolicy", "Equivalent")
                constraints.setdefault("objectSelector", {})
                constraints.setdefault("namespaceSelector", {})
                for rule in constraints.get("resourceRules", []):
                    rule.setdefault("scope", "*")
    return normalize(body)


class NativePolicies:
    def __init__(
        self, system: frozenset[str], *, observations: dict[str, dict[str, Any]] | None = None
    ) -> None:
        self.system = system
        self.observations = copy.deepcopy(observations or {})

    def namespace(self, name: str) -> None:
        if not name or name in self.system:
            raise ValueError("Profile policies must target explicit workload namespaces.")

    def peer(self, selector: dict[str, Any], namespace: str) -> None:
        labels = selector.get("matchLabels", {})
        if (
            set(selector) != {"matchLabels"}
            or not labels
            or (
                not all(
                    (
                        isinstance(key, str) and isinstance(value, str)
                        for key, value in labels.items()
                    )
                )
            )
        ):
            raise ValueError("Policy peers need explicit application-label selectors.")
        target = labels.get("k8s:io.kubernetes.pod.namespace", namespace)
        self.namespace(target)
        if any(
            key != "k8s:io.kubernetes.pod.namespace"
            and (
                key.startswith(("reserved:", "io.cilium.", "io.kubernetes.", "any:"))
                or "straightjacket.dev/" in key
                or "io.kubernetes." in key
            )
            for key in labels
        ):
            raise ValueError("Use application labels, not reserved namespace or identity labels.")
        if not any(
            key not in ("k8s:io.kubernetes.pod.namespace", "io.kubernetes.pod.namespace")
            and (not key.startswith(("reserved:", "k8s:straightjacket.dev/", "io.cilium.")))
            for key in labels
        ):
            raise ValueError("Select application labels, not every Pod in a namespace.")

    def validate_network(self, document: dict[str, Any]) -> None:
        spec, namespace = (document["spec"], document["metadata"].get("namespace", ""))
        selector = spec.get("endpointSelector", {})
        expressions = selector.get("matchExpressions", [])
        namespace_key = "k8s:io.kubernetes.pod.namespace"
        workload_wide = (
            set(selector) == {"matchExpressions"}
            and len(expressions) in (2, 3, 4)
            and {"key": namespace_key, "operator": "Exists"} in expressions
            and any(
                set(entry) == {"key", "operator", "values"}
                and entry["key"] == namespace_key
                and entry["operator"] == "NotIn"
                and set(entry["values"]) == self.system
                and len(entry["values"]) == len(self.system)
                for entry in expressions
            )
            and all(
                entry
                in (
                    {"key": namespace_key, "operator": "Exists"},
                    {
                        "key": "k8s:straightjacket.dev/body-capture",
                        "operator": "DoesNotExist",
                    },
                    {
                        "key": "k8s:straightjacket.dev/egress-scope",
                        "operator": "DoesNotExist",
                    },
                )
                or (entry.get("key") == namespace_key and entry.get("operator") == "NotIn")
                for entry in expressions
            )
        )
        if document["kind"] == "CiliumClusterwideNetworkPolicy":
            if workload_wide:
                if set(spec) - {"endpointSelector", "egress", "egressDeny", "description"}:
                    raise ValueError("Workload-wide profile policies support external egress only.")
            elif (
                set(selector) != {"matchExpressions", "matchLabels"}
                or len(expressions) != 1
                or (
                    not all(
                        entry.get("key") == "k8s:io.kubernetes.pod.namespace"
                        and entry.get("operator") == "In"
                        and entry.get("values")
                        and (not set(entry["values"]) & self.system)
                        for entry in expressions
                    )
                )
            ):
                raise ValueError(
                    "Custom clusterwide policies need explicit workload namespace In selectors."
                )
            else:
                namespace = next(
                    entry["values"][0]
                    for entry in expressions
                    if entry.get("key") == namespace_key and entry.get("operator") == "In"
                )
                self.peer({"matchLabels": selector.get("matchLabels", {})}, namespace)
        else:
            self.namespace(namespace)
            self.peer(selector, namespace)
            if (
                selector["matchLabels"].get("k8s:io.kubernetes.pod.namespace", namespace)
                != namespace
            ):
                raise ValueError("The endpoint selector conflicts with the policy namespace.")
        if set(spec) - {
            "endpointSelector",
            "ingress",
            "egress",
            "ingressDeny",
            "egressDeny",
            "enableDefaultDeny",
            "description",
        }:
            raise ValueError("Unsupported Cilium policy fields; use explicit workload peers.")
        for direction in ("ingress", "egress", "ingressDeny", "egressDeny"):
            for rule in spec.get(direction, []):
                if not rule:
                    if direction == "egress" or workload_wide:
                        raise ValueError(
                            "Outbound allows need explicit workload peers or inspected HTTP/HTTPS, "
                            "not an unrestricted egress rule."
                        )
                    continue
                incoming = direction.startswith("ingress")
                peer_field = "fromEndpoints" if incoming else "toEndpoints"
                if direction == "egressDeny" and rule.get("toEntities") == ["world"]:
                    ports = rule.get("toPorts", [])
                    if (
                        set(rule) != {"toEntities", "toPorts"}
                        or not ports
                        or any(
                            set(entry) != {"ports"}
                            or not entry["ports"]
                            or any(
                                set(port) - {"port", "endPort", "protocol"}
                                or not isinstance(port.get("port"), str)
                                or not port["port"].isdigit()
                                or not 1 <= int(port["port"]) <= 65535
                                or port.get("protocol") not in ("TCP", "UDP", "SCTP")
                                or type(port.get("endPort", int(port["port"]))) is not int
                                or not int(port["port"])
                                <= port.get("endPort", int(port["port"]))
                                <= 65535
                                for port in entry["ports"]
                            )
                            for entry in ports
                        )
                    ):
                        raise ValueError("External deny rules need explicit transport port ranges.")
                    continue
                if workload_wide and (direction != "egress" or not rule.get("toFQDNs")):
                    raise ValueError(
                        "Workload-wide allows require exact external DNS destinations."
                    )
                if set(rule) - {peer_field, "toFQDNs", "toPorts"}:
                    raise ValueError(
                        "Broad entities, CIDRs and unreviewed peers are not supported."
                    )
                dns = not incoming and rule.get(peer_field) == [
                    {
                        "matchLabels": {
                            "k8s:io.kubernetes.pod.namespace": "kube-system",
                            "k8s:k8s-app": "kube-dns",
                        }
                    }
                ]
                if dns:
                    ports = rule.get("toPorts", [])
                    if (
                        set(rule) != {"toEndpoints", "toPorts"}
                        or not ports
                        or any(
                            set(entry) != {"ports", "rules"}
                            or {
                                (port.get("port"), port.get("protocol"))
                                for port in entry.get("ports", [])
                            }
                            != {("53", "UDP"), ("53", "TCP")}
                            or set(entry.get("rules", {})) != {"dns"}
                            or (not entry["rules"]["dns"])
                            or any(set(item) != {"matchName"} for item in entry["rules"]["dns"])
                            for entry in ports
                        )
                    ):
                        raise ValueError("DNS exceptions require exact names and TCP/UDP 53.")
                    for entry in ports:
                        exact_domains([item["matchName"] for item in entry["rules"]["dns"]])
                    continue
                if rule.get("toFQDNs"):
                    if direction != "egress" or peer_field in rule:
                        raise ValueError("External egress cannot be combined with workload peers.")
                    names = exact_domains([item.get("matchName") for item in rule["toFQDNs"]])
                    if any(set(item) != {"matchName"} for item in rule["toFQDNs"]):
                        raise ValueError("Only exact external DNS names are supported.")
                    ports = rule.get("toPorts", [])
                    if ports and all(
                        set(entry) == {"ports", "rules"}
                        and entry["ports"] == [{"port": "80", "protocol": "TCP"}]
                        and entry["rules"]
                        == {
                            "http": [
                                {"host": "^" + re.escape(name) + "(?::80)?$"} for name in names
                            ]
                        }
                        for entry in ports
                    ):
                        continue
                    if not ports or any(
                        set(entry)
                        != {"ports", "serverNames", "terminatingTLS", "originatingTLS", "rules"}
                        or entry.get("ports") != [{"port": "443", "protocol": "TCP"}]
                        or set(entry.get("serverNames", [])) != set(names)
                        or (
                            entry.get("terminatingTLS")
                            != {
                                "secret": {
                                    "namespace": "straightjacket-system",
                                    "name": "lab-proxy-tls",
                                }
                            }
                        )
                        or (
                            entry.get("originatingTLS")
                            != {
                                "secret": {
                                    "namespace": "straightjacket-system",
                                    "name": "lab-origin-trust",
                                }
                            }
                        )
                        or (
                            entry.get("rules")
                            != {
                                "http": [
                                    {"host": "^" + re.escape(name) + "(?::443)?$"} for name in names
                                ]
                            }
                        )
                        for entry in ports
                    ):
                        raise ValueError(
                            "External egress needs exact inspected HTTP/80 or verified HTTPS/443."
                        )
                else:
                    if "toFQDNs" in rule:
                        raise ValueError("Empty or ingress DNS destination rules are unsupported.")
                    if not rule.get(peer_field):
                        raise ValueError("Allow rules require explicit workload peers.")
                    for peer in rule[peer_field]:
                        if document["kind"] == "CiliumClusterwideNetworkPolicy" and (
                            not peer.get("matchLabels", {}).get("k8s:io.kubernetes.pod.namespace")
                        ):
                            raise ValueError(
                                "Clusterwide peers need an explicit workload namespace."
                            )
                        self.peer(peer, namespace)
                    for entry in rule.get("toPorts", []):
                        if (
                            set(entry) != {"ports"}
                            or not entry["ports"]
                            or any(
                                set(port) != {"port", "protocol"}
                                or not isinstance(port["port"], str)
                                or (not port["port"].isdigit())
                                or (not 1 <= int(port["port"]) <= 65535)
                                or (port["protocol"] not in ("TCP", "UDP", "SCTP"))
                                for port in entry["ports"]
                            )
                        ):
                            raise ValueError(
                                "Internal peers support explicit TCP/UDP/SCTP ports only."
                            )

    def validate(self, document: dict[str, Any]) -> None:
        try:
            self.validate_policy(document)
        except (KeyError, TypeError, AttributeError) as error:
            raise ValueError("Malformed policy fields. Review the policy structure.") from error

    def validate_policy(self, document: dict[str, Any]) -> None:
        kind, namespace, name = identity(document)
        if kind not in EDITABLE or document["apiVersion"] != APIS[kind][0]:
            raise ValueError(f"{kind} is platform-managed or not supported for profile writes.")
        if not name.startswith("sj-profile-"):
            raise ValueError("Custom policy names must start with sj-profile-.")
        if set(document) != {"apiVersion", "kind", "metadata", "spec"} or set(
            document["metadata"]
        ) - {"name", "namespace", "labels", "annotations"}:
            raise ValueError("Profiles accept policy spec, names, labels and annotations only.")
        if any(
            key.startswith("straightjacket.dev/") for key in document["metadata"].get("labels", {})
        ):
            raise ValueError("Profile ownership labels are assigned by the companion.")
        if kind.startswith("Cilium"):
            self.validate_network(document)
        elif kind == "ValidatingPolicy":
            spec = document["spec"]
            constraints = spec.get("matchConstraints", {})
            expressions = constraints.get("namespaceSelector", {}).get("matchExpressions", [])
            scoped = [
                value
                for entry in expressions
                if entry.get("key") == "kubernetes.io/metadata.name"
                and entry.get("operator") == "In"
                for value in entry.get("values", [])
            ]
            rules = constraints.get("resourceRules", [])
            if (
                not scoped
                or set(scoped) & self.system
                or (not rules)
                or any(
                    set(rule.get("resources", []))
                    - {
                        "pods",
                        "deployments",
                        "statefulsets",
                        "daemonsets",
                        "replicasets",
                        "replicationcontrollers",
                        "jobs",
                        "cronjobs",
                    }
                    or not rule.get("resources")
                    or rule.get("scope") != "Namespaced"
                    for rule in rules
                )
                or (spec.get("failurePolicy") != "Fail")
                or (spec.get("validationActions") != ["Deny"])
                or (not spec.get("validations"))
                or set(spec)
                - {
                    "failurePolicy",
                    "validationActions",
                    "evaluation",
                    "webhookConfiguration",
                    "matchConstraints",
                    "validations",
                }
            ):
                raise ValueError(
                    "Custom Kyverno policies must add fail-closed validation "
                    "only to named workload namespaces."
                )
            for validation in spec["validations"]:
                if set(validation) - {"expression", "message", "reason"}:
                    raise ValueError("Custom validation supports expression, message and reason.")
                tokens = declaration({"spec": validation})["spec"].get("expression", [])
                if not tokens or any(
                    token
                    in {
                        "resource",
                        "http",
                        "generator",
                        "authorizer",
                        "globalContext",
                        "image",
                        "user",
                        "params",
                    }
                    for token in tokens
                ):
                    raise ValueError(
                        "Custom validation uses native object CEL only, without external lookups."
                    )
        elif kind == "TracingPolicy":
            expected = self.observations.get(name)
            if namespace or expected is None or declaration(document) != declaration(expected):
                raise ValueError(
                    "Cluster-wide Tetragon profiles permit only the bundled, observe-only "
                    "node policy. Arbitrary probes and enforcement actions are not supported."
                )
        else:
            self.namespace(namespace)
            spec = document["spec"]
            if (
                set(spec) - {"podSelector", "kprobes"}
                or not spec.get("podSelector", {}).get("matchLabels")
                or (not spec.get("kprobes"))
            ):
                raise ValueError(
                    "Tetragon profiles support namespaced, app-selected file observation only."
                )
            self.peer(spec["podSelector"], namespace)
            for probe in spec["kprobes"]:
                if (
                    set(probe) - {"call", "syscall", "args", "selectors"}
                    or probe.get("call")
                    not in {
                        "security_file_permission",
                        "security_mmap_file",
                        "security_path_truncate",
                    }
                    or probe.get("syscall") is not False
                    or any(
                        set(selector) - {"matchArgs", "matchActions"}
                        for selector in probe.get("selectors", [])
                    )
                    or any(
                        set(action) != {"action"} or action.get("action") not in ("Post", "NoPost")
                        for selector in probe.get("selectors", [])
                        for action in selector.get("matchActions", [])
                    )
                    or any(
                        set(argument) != {"index", "type"}
                        or argument["type"] != "file"
                        or type(argument["index"]) is not int
                        or (not 0 <= argument["index"] <= 5)
                        for argument in probe.get("args", [])
                    )
                ):
                    raise ValueError(
                        "Tetragon profiles cannot install signals, overrides "
                        "or host-mutating actions."
                    )
