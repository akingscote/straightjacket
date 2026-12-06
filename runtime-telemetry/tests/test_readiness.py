import asyncio
from copy import deepcopy

import pytest

from straightjacket_telemetry.processes import OperationError
from straightjacket_telemetry.readiness import (
    api_egress_readiness,
    calico_readiness,
    controller_counts,
    require_calico_ready,
)


def controller(kind="DaemonSet"):
    return {
        "kind": kind,
        "metadata": {"name": "calico-node", "namespace": "calico-system", "generation": 2},
        "spec": {"replicas": 3},
        "status": {
            "observedGeneration": 2,
            "desiredNumberScheduled": 3,
            "numberReady": 3,
            "numberAvailable": 3,
            "updatedNumberScheduled": 3,
            "readyReplicas": 3,
            "availableReplicas": 3,
            "updatedReplicas": 3,
        },
    }


@pytest.mark.parametrize("kind", ["DaemonSet", "Deployment"])
@pytest.mark.parametrize("fault", ["absent-status", "stale", "partial", "zero", "deleting"])
def test_readiness_does_not_accept_missing_stale_or_partial_controller_status(kind, fault):
    value = controller(kind)
    assert controller_counts(value)["state"] == "ready"
    if fault == "absent-status":
        value.pop("status")
    elif fault == "stale":
        value["status"]["observedGeneration"] = 1
    elif fault == "partial":
        value["status"]["numberReady"] = value["status"]["readyReplicas"] = 2
    elif fault == "zero":
        value["spec"]["replicas"] = 0
        value["status"]["desiredNumberScheduled"] = 0
    else:
        value["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z"
    assert controller_counts(value)["state"] == "degraded"


@pytest.mark.parametrize("failure", [None, "missing", "forbidden", "malformed"])
def test_all_calico_components_are_required_and_unavailable_reads_are_visible(failure):
    calls = []

    async def read(path):
        calls.append(path)
        if path.endswith("/calico-node") and failure:
            if failure == "malformed":
                return {"metadata": {}}
            raise OperationError("Controller lookup failed", 404 if failure == "missing" else 403)
        namespace, resource, name = path.split("/")[-3:]
        value = deepcopy(controller("DaemonSet" if resource == "daemonsets" else "Deployment"))
        value["metadata"].update(name=name, namespace=namespace)
        return value

    health = asyncio.run(calico_readiness(read))
    assert len(calls) == 4 and len(health["controllers"]) == 4
    assert health["enforcement_verified"] is False
    if failure:
        assert health["state"] != "ready"
        with pytest.raises(RuntimeError, match="calico-system/calico-node"):
            require_calico_ready(health)
    else:
        require_calico_ready(health)


@pytest.mark.parametrize(
    "configured",
    [
        ["10.105.0.1/32", "192.0.2.1/32"],
        ["10.105.0.1/32", "192.0.2.2/32"],
        ["0.0.0.0/0"],
    ],
)
def test_api_policy_uses_current_exact_endpoints_not_stale_or_broad_allowances(configured):
    async def read(path):
        if path.endswith("/services/kubernetes"):
            return {"spec": {"clusterIP": "10.105.0.1"}}
        if path.endswith("/endpoints/kubernetes"):
            return {
                "subsets": [
                    {
                        "addresses": [{"ip": "192.0.2.1"}],
                        "ports": [{"port": 443, "protocol": "TCP"}],
                    }
                ]
            }
        return {
            "spec": {
                "egress": [
                    {
                        "ports": [{"port": 443, "protocol": "TCP"}],
                        "to": [{"ipBlock": {"cidr": value}} for value in configured],
                    }
                ]
            }
        }

    result = asyncio.run(api_egress_readiness(read, "fixture", "api-only"))
    assert result["required_cidrs"] == ["10.105.0.1/32", "192.0.2.1/32"]
    assert (result["state"] == "ready") == (configured == result["required_cidrs"])
