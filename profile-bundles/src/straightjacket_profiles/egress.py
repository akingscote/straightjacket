"""Render scoped-workload exclusions without rewriting immutable profile snapshots."""

import copy
from typing import Any

EGRESS_SCOPE = "straightjacket.dev/egress-scope"


def isolate_scoped_egress(document: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(document)
    if result.get("kind") == "CiliumClusterwideNetworkPolicy" and result["metadata"]["name"] in (
        "non-system-dns-https-allowlist",
        "sj-profile-external-http",
    ):
        expressions = result["spec"]["endpointSelector"]["matchExpressions"]
        exclusion = {"key": "k8s:" + EGRESS_SCOPE, "operator": "DoesNotExist"}
        if exclusion not in expressions:
            expressions.append(exclusion)
    return result
