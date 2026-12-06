import pytest

from straightjacket.assets import read_yaml
from straightjacket.config import WorkloadConfig
from straightjacket.namespaces import (
    SYSTEM_NAMESPACES,
    workload_endpoint_selector,
    workload_namespace_selector,
)


@pytest.mark.parametrize(
    "name", ["default", "payments", "team-a", "kube-application", "kyverno-app"]
)
def test_workload_names_are_flexible_and_prefixes_do_not_grant_exemptions(name: str) -> None:
    assert WorkloadConfig(namespace=name).namespace == name
    exclusions = workload_namespace_selector()["matchExpressions"][0]["values"]
    assert name not in exclusions


def test_deployable_policy_assets_use_the_same_explicit_system_exemptions() -> None:
    for name in ("default-gvisor", "require-gvisor", "gvisor-backstop"):
        policy = read_yaml(f"policies/kyverno/{name}.yaml")
        assert (
            policy["spec"]["matchConstraints"]["namespaceSelector"] == workload_namespace_selector()
        )
    for name in ("default-deny", "dns-https-allowlist"):
        policy = read_yaml(f"policies/workloads/{name}.yaml")
        assert policy["kind"] == "CiliumClusterwideNetworkPolicy"
        assert "namespace" not in policy["metadata"]
        selectors = policy["spec"]["endpointSelector"]["matchExpressions"]
        assert selectors[:2] == workload_endpoint_selector()["matchExpressions"]
        if name == "default-deny":
            assert len(selectors) == 2
        else:
            assert selectors[2:] == [
                {"key": "k8s:straightjacket.dev/body-capture", "operator": "DoesNotExist"}
            ]
    assert "cilium-secrets" in SYSTEM_NAMESPACES
