"""Exact platform namespace scopes and read-only compatibility for frozen policies."""

import copy
import json
from typing import Any

PROCESSING_NAMESPACE = "straightjacket-processing"
PRE_PROCESSING_SYSTEM_NAMESPACES = (
    "kube-system",
    "kube-public",
    "kube-node-lease",
    "cilium-secrets",
    "kyverno",
    "straightjacket-system",
    "straightjacket-runtime",
)
SYSTEM_NAMESPACES = (*PRE_PROCESSING_SYSTEM_NAMESPACES, PROCESSING_NAMESPACE)


def historical_admission_types(document: dict[str, Any]) -> dict[str, Any]:
    """Derive the exact prior nodeName check from a trusted current backstop."""
    candidate = copy.deepcopy(document)
    if (
        candidate.get("kind") == "ValidatingAdmissionPolicy"
        and candidate.get("metadata", {}).get("name") == "straightjacket-gvisor-backstop"
    ):
        for rule in candidate.get("spec", {}).get("validations", []):
            if isinstance(rule.get("expression"), str):
                rule["expression"] = rule["expression"].replace("dyn(oldObject)", "oldObject")
    return candidate


def historical_namespace_scope(value: Any) -> Any:
    """Derive only the historical namespace scope from a trusted current policy."""
    if isinstance(value, dict):
        return {key: historical_namespace_scope(item) for key, item in value.items()}
    if isinstance(value, list):
        if value == list(SYSTEM_NAMESPACES):
            return list(PRE_PROCESSING_SYSTEM_NAMESPACES)
        return [historical_namespace_scope(item) for item in value]
    if isinstance(value, str):
        return value.replace(
            json.dumps(SYSTEM_NAMESPACES), json.dumps(PRE_PROCESSING_SYSTEM_NAMESPACES)
        )
    return value


def workload_exclusions(document: dict[str, Any]) -> frozenset[str] | None:
    if document.get("kind") != "CiliumClusterwideNetworkPolicy":
        return None
    spec = document.get("spec")
    selector = spec.get("endpointSelector") if isinstance(spec, dict) else None
    expressions = selector.get("matchExpressions") if isinstance(selector, dict) else None
    if not isinstance(expressions, list):
        return None
    for expression in expressions:
        if not isinstance(expression, dict):
            continue
        values = expression.get("values")
        if (
            expression.get("key") == "k8s:io.kubernetes.pod.namespace"
            and expression.get("operator") == "NotIn"
            and isinstance(values, list)
            and all(isinstance(value, str) for value in values)
            and len(set(values)) == len(values)
        ):
            return frozenset(values)
    return None


def validation_policy(document: dict[str, Any], *, processing_enabled: bool) -> dict[str, Any]:
    """Validate frozen legacy egress scopes without rewriting their deployed snapshots."""
    candidate = copy.deepcopy(document)
    if workload_exclusions(candidate) == frozenset(PRE_PROCESSING_SYSTEM_NAMESPACES):
        if processing_enabled:
            raise ValueError(
                f"Processing requires profile network policies to exclude "
                f"{PROCESSING_NAMESPACE}; publish/select a processing-compatible version."
            )
        for expression in candidate["spec"]["endpointSelector"]["matchExpressions"]:
            if (
                isinstance(expression, dict)
                and expression.get("key") == "k8s:io.kubernetes.pod.namespace"
                and expression.get("operator") == "NotIn"
            ):
                expression["values"] = list(SYSTEM_NAMESPACES)
    return candidate
