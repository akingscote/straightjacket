"""Read-only controller readiness; never an attestation of network enforcement."""

import asyncio
from collections.abc import Awaitable, Callable
from ipaddress import ip_address
from typing import Any

from .processes import OperationError

CALICO_CONTROLLERS = (
    ("calico-system", "daemonsets", "calico-node", "DaemonSet"),
    ("calico-system", "deployments", "calico-typha", "Deployment"),
    ("calico-system", "deployments", "calico-kube-controllers", "Deployment"),
    ("tigera-operator", "deployments", "tigera-operator", "Deployment"),
)


def controller_counts(document: dict[str, Any]) -> dict[str, Any]:
    metadata, spec, status = document["metadata"], document["spec"], document.get("status", {})
    daemon = document["kind"] == "DaemonSet"
    if document["kind"] not in ("DaemonSet", "Deployment"):
        raise ValueError("Unsupported readiness controller kind.")
    counts = {
        "generation": metadata["generation"],
        "observed": status.get("observedGeneration", 0),
        "desired": status.get("desiredNumberScheduled", 0) if daemon else spec.get("replicas", 1),
        "ready": status.get("numberReady", 0) if daemon else status.get("readyReplicas", 0),
        "available": status.get("numberAvailable", 0)
        if daemon
        else status.get("availableReplicas", 0),
        "updated": status.get("updatedNumberScheduled", 0)
        if daemon
        else status.get("updatedReplicas", 0),
    }
    if any(type(value) is not int or value < 0 for value in counts.values()):
        raise ValueError("Invalid controller readiness counts.")
    ready = (
        not metadata.get("deletionTimestamp")
        and counts["generation"] > 0
        and counts["observed"] >= counts["generation"]
        and counts["desired"] > 0
        and all(counts[key] == counts["desired"] for key in ("ready", "available", "updated"))
    )
    return {**counts, "state": "ready" if ready else "degraded"}


async def calico_readiness(
    read: Callable[[str], Awaitable[dict[str, Any]]],
    *,
    api_policy: tuple[str, str] | None = None,
) -> dict[str, Any]:
    async def inspect(namespace: str, resource: str, name: str, kind: str) -> dict[str, Any]:
        identity = {"namespace": namespace, "name": name, "kind": kind}
        try:
            document = await read(f"/apis/apps/v1/namespaces/{namespace}/{resource}/{name}")
            metadata = document["metadata"]
            if (
                metadata["name"] != name
                or metadata["namespace"] != namespace
                or document["kind"] != kind
            ):
                raise ValueError("Unexpected controller identity.")
            return {**identity, **controller_counts(document)}
        except OperationError as error:
            return {
                **identity,
                "state": "missing" if error.status == 404 else "unknown",
                "error": error.detail,
            }
        except (RuntimeError, ValueError, KeyError, TypeError) as error:
            return {**identity, "state": "unknown", "error": str(error)}

    controllers = await asyncio.gather(*(inspect(*value) for value in CALICO_CONTROLLERS))
    state = (
        "ready"
        if all(item["state"] == "ready" for item in controllers)
        else "unknown"
        if any(item["state"] == "unknown" for item in controllers)
        else "degraded"
    )
    result: dict[str, Any] = {
        "state": state,
        "controllers": controllers,
        "enforcement_verified": False,
    }
    if api_policy is not None:
        api = await api_egress_readiness(read, *api_policy)
        result["api_egress"] = api
        if api["state"] != "ready":
            result["state"] = api["state"]
    return result


async def api_egress_readiness(
    read: Callable[[str], Awaitable[dict[str, Any]]], namespace: str, policy: str
) -> dict[str, Any]:
    try:
        service, endpoints, rule = await asyncio.gather(
            read("/api/v1/namespaces/default/services/kubernetes"),
            read("/api/v1/namespaces/default/endpoints/kubernetes"),
            read(f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies/{policy}"),
        )
        addresses = {str(ip_address(service["spec"]["clusterIP"]))}
        peers: set[str] = set()
        for subset in endpoints["subsets"]:
            if not any(
                port["port"] == 443 and port.get("protocol", "TCP") == "TCP"
                for port in subset["ports"]
            ):
                raise ValueError("Kubernetes API endpoint has an unexpected port.")
            peers.update(str(ip_address(address["ip"])) for address in subset["addresses"])
        if not peers:
            raise ValueError("Kubernetes API has no ready endpoint addresses.")
        expected = sorted(
            f"{address}/{ip_address(address).max_prefixlen}" for address in addresses | peers
        )
        egress = rule["spec"]["egress"]
        allowed = sorted(peer["ipBlock"]["cidr"] for peer in egress[0]["to"])
        valid = (
            len(egress) == 1
            and egress[0].get("ports") == [{"port": 443, "protocol": "TCP"}]
            and all(
                set(peer) == {"ipBlock"} and set(peer["ipBlock"]) == {"cidr"}
                for peer in egress[0]["to"]
            )
            and allowed == expected
        )
        return {
            "state": "ready" if valid else "degraded",
            "configured_cidrs": allowed,
            "required_cidrs": expected,
            "detail": "API-server egress matches current exact addresses."
            if valid
            else (
                "API-server egress does not match the exact current endpoints; "
                "review the private release before collecting."
            ),
        }
    except (OperationError, RuntimeError, ValueError, KeyError, TypeError, IndexError) as error:
        return {"state": "unknown", "detail": "Cannot verify API-server egress: " + str(error)}


def require_calico_ready(health: dict[str, Any]) -> None:
    if health["state"] != "ready":
        failures = ", ".join(
            item["namespace"] + "/" + item["name"] + ": " + item["state"]
            for item in health["controllers"]
            if item["state"] != "ready"
        )
        detail = health.get("api_egress", {})
        if detail.get("state") not in (None, "ready"):
            failures += "; " + detail["detail"]
        raise RuntimeError("Processing network platform is not ready: " + failures)
