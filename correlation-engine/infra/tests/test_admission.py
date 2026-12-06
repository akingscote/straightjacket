import subprocess
from copy import deepcopy
from pathlib import Path

import pytest
import yaml

from straightjacket_engine_infra.components.security import manifest


def pod() -> dict:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "engine-query",
            "namespace": "straightjacket-processing",
            "labels": {"app": "engine-query"},
        },
        "spec": {
            "serviceAccountName": "engine-query",
            "nodeSelector": {"agentpool": "processing"},
            "tolerations": [
                {
                    "key": "straightjacket.dev/processing",
                    "operator": "Equal",
                    "value": "true",
                    "effect": "NoSchedule",
                }
            ],
            "containers": [{"name": "query", "image": "example.invalid/fixture:never-pulled"}],
        },
    }


def evaluate(tmp_path: Path, document: dict, resource: dict, permitted: bool) -> None:
    policy_path, resource_path, values_path = (
        tmp_path / name for name in ("policy.yaml", "resource.yaml", "values.yaml")
    )
    policy_path.write_text(yaml.safe_dump(document))
    resource_path.write_text(yaml.safe_dump(resource))
    namespace = resource["metadata"].get("namespace", "default")
    values_path.write_text(
        yaml.safe_dump(
            {
                "apiVersion": "cli.kyverno.io/v1alpha1",
                "kind": "Values",
                "namespaceSelector": [
                    {
                        "name": namespace,
                        "labels": {
                            "kubernetes.io/metadata.name": namespace,
                            "pod-security.kubernetes.io/enforce": "restricted",
                        },
                    }
                ],
            }
        )
    )
    result = subprocess.run(
        ["kyverno", "apply", str(policy_path), "-r", str(resource_path), "-f", str(values_path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    output = result.stdout + result.stderr
    assert "error: 0" in output and "skip: 0" in output, output
    assert result.returncode == (0 if permitted else 1), output


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"serviceAccountName": "default"},
        {"nodeSelector": {"agentpool": "system"}},
        {"nodeName": "system-0"},
        {"tolerations": [{"operator": "Exists"}]},
        {"hostNetwork": True},
        {"runtimeClassName": "gvisor"},
        {"volumes": [{"name": "host", "hostPath": {"path": "/"}}]},
    ],
)
def test_native_placement_rejects_runtime_identity_and_host_bypasses(
    tmp_path: Path, changes: dict
) -> None:
    resource = pod()
    resource["spec"].update(deepcopy(changes))
    evaluate(tmp_path, manifest("placement-guard"), resource, permitted=not changes)


@pytest.mark.parametrize("kind", ["Deployment", "CronJob"])
@pytest.mark.parametrize(
    "namespace",
    [
        "straightjacket-processing",
        "default",
        "kube-lookalike",
        "calico-system-extra",
        "tigera-operator-extra",
    ],
)
def test_controller_paths_and_namespace_lookalikes_are_not_exempt(
    tmp_path: Path, kind: str, namespace: str
) -> None:
    resource = pod()
    template = {"metadata": {"labels": resource["metadata"]["labels"]}, "spec": resource["spec"]}
    resource.update(kind=kind, apiVersion="apps/v1" if kind == "Deployment" else "batch/v1")
    resource["metadata"]["namespace"] = namespace
    resource["spec"] = (
        {"template": template, "selector": {"matchLabels": template["metadata"]["labels"]}}
        if kind == "Deployment"
        else {"schedule": "* * * * *", "jobTemplate": {"spec": {"template": template}}}
    )
    evaluate(
        tmp_path, manifest("placement-guard"), resource, namespace == "straightjacket-processing"
    )


@pytest.mark.parametrize("namespace", ["calico-system", "tigera-operator"])
@pytest.mark.parametrize("kind", ["Pod", "Deployment", "DaemonSet"])
def test_managed_networking_can_recreate_its_platform_pods(
    tmp_path: Path, namespace: str, kind: str
) -> None:
    resource = pod()
    resource["metadata"]["namespace"] = namespace
    resource["spec"] = {
        "hostNetwork": True,
        "nodeSelector": {"kubernetes.io/os": "linux"},
        "containers": resource["spec"]["containers"],
    }
    if kind != "Pod":
        resource.update(kind=kind, apiVersion="apps/v1")
        resource["spec"] = {
            "selector": {"matchLabels": {"app": "fixture"}},
            "template": {"metadata": {"labels": {"app": "fixture"}}, "spec": resource["spec"]},
        }
    evaluate(tmp_path, manifest("placement-guard"), resource, permitted=True)


def test_platform_like_labels_do_not_exempt_an_application_namespace(tmp_path: Path) -> None:
    resource = pod()
    resource["metadata"]["namespace"] = "workload"
    resource["metadata"]["labels"].update(
        {"control-plane": "true", "app.kubernetes.io/managed-by": "Eno"}
    )
    evaluate(tmp_path, manifest("placement-guard"), resource, permitted=False)


@pytest.mark.parametrize("enforce", ["restricted", "baseline", "privileged"])
def test_namespace_cannot_downgrade_pod_security(tmp_path: Path, enforce: str) -> None:
    resource = {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": "straightjacket-processing",
            "labels": {
                "pod-security.kubernetes.io/enforce": enforce,
                "pod-security.kubernetes.io/enforce-version": "latest",
            },
        },
    }
    evaluate(tmp_path, manifest("namespace-guard"), resource, enforce == "restricted")
