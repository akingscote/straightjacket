"""Strict compatibility contract for narrower inspected workload egress."""

import copy
import re
from typing import Any

from straightjacket_telemetry.processes import OperationError
from straightjacket_telemetry.validation import allowed_domains

EGRESS_SCOPE = "straightjacket.dev/egress-scope"
CAPTURE_LABEL = "straightjacket.dev/body-capture"
SCOPE_EXCLUSION = {"key": "k8s:" + EGRESS_SCOPE, "operator": "DoesNotExist"}


def scoped_policy_domains(policy: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    """Accept exact-host policies retaining the platform's verified TLS contexts."""
    try:
        spec = policy["spec"]
        selector = spec["endpointSelector"]
        labels = selector["matchLabels"]
        domains = allowed_domains(spec["egress"][1]["toPorts"][0]["serverNames"])
        if (
            policy.get("kind") != "CiliumNetworkPolicy"
            or policy.get("apiVersion") != "cilium.io/v2"
            or policy["metadata"].get("deletionTimestamp")
            or "specs" in policy
            or policy["metadata"].get("annotations", {}).get(EGRESS_SCOPE) != "v1"
            or set(spec) != {"endpointSelector", "egress"}
            or set(selector) != {"matchLabels", "matchExpressions"}
            or selector["matchExpressions"]
            != [{"key": "k8s:" + CAPTURE_LABEL, "operator": "DoesNotExist"}]
            or not labels.get("k8s:" + EGRESS_SCOPE)
            or any(
                not key.startswith("k8s:")
                or key.removeprefix("k8s:") == CAPTURE_LABEL
                or not isinstance(value, str)
                for key, value in labels.items()
            )
        ):
            raise ValueError("Unsupported scoped selector or domains")
        expected = copy.deepcopy(baseline["spec"]["egress"])
        expected[0]["toPorts"][0]["rules"]["dns"] = [{"matchName": name} for name in domains]
        expected[1]["toFQDNs"] = [{"matchName": name} for name in domains]
        port = expected[1]["toPorts"][0]
        port["serverNames"] = domains
        port["rules"]["http"] = [{"host": f"^{re.escape(name)}(?::443)?$"} for name in domains]
        if spec["egress"] != expected:
            raise ValueError("Scoped policy must retain the exact baseline TLS restrictions")
        return domains
    except (KeyError, IndexError, TypeError, AttributeError, ValueError) as error:
        raise OperationError(
            "Scoped egress requires exact HTTPS names, matching DNS, "
            "verified TLS and the capture exclusion; no capture was created.",
            409,
        ) from error


def select_scoped_policy(
    pod: dict[str, Any], policies: list[dict[str, Any]]
) -> dict[str, Any] | None:
    labels = pod["metadata"].get("labels", {})
    if EGRESS_SCOPE not in labels:
        return None
    matches = [
        policy
        for policy in policies
        if all(
            labels.get(key.removeprefix("k8s:")) == value
            for key, value in policy["spec"]["endpointSelector"]["matchLabels"].items()
        )
    ]
    if len(matches) != 1:
        raise OperationError(
            "Scoped workload needs exactly one matching inspected egress policy.", 409
        )
    return matches[0]
