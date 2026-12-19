import subprocess
from copy import deepcopy
from pathlib import Path

import pytest
import yaml

from straightjacket.assets import read_yaml
from straightjacket.components.processing import admission_policy
from straightjacket.namespaces import workload_namespace_selector


def processing_pod() -> dict:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "engine-ingress",
            "namespace": "straightjacket-processing",
            "labels": {"app": "engine-ingress"},
        },
        "spec": {
            "serviceAccountName": "engine-ingress",
            "nodeSelector": {"agentpool": "processing"},
            "tolerations": [
                {
                    "key": "straightjacket.dev/processing",
                    "operator": "Equal",
                    "value": "true",
                    "effect": "NoSchedule",
                }
            ],
            "containers": [{"name": "engine-ingress", "image": "example.invalid/engine:test"}],
        },
    }


def evaluate(
    tmp_path: Path,
    policy: dict,
    resource: dict,
    *,
    permitted: bool,
    operation: str = "CREATE",
    cleanup_skip: bool = False,
    crd: Path | None = None,
) -> None:
    if operation != "CREATE":
        # The CLI's native VAP runner hardcodes CREATE; its Kyverno CEL runner
        # supports request.operation and evaluates these same declarations on UPDATE.
        policy = deepcopy(policy)
        policy["apiVersion"] = "policies.kyverno.io/v1"
        policy["kind"] = "ValidatingPolicy"
        policy["spec"]["validationActions"] = ["Deny"]
    policy_file = tmp_path / "policy.yaml"
    resource_file = tmp_path / "resource.yaml"
    values_file = tmp_path / "values.yaml"
    policy_file.write_text(yaml.safe_dump(policy))
    resource_file.write_text(yaml.safe_dump(resource))
    namespace = resource["metadata"].get("namespace", "default")
    values_file.write_text(
        yaml.safe_dump(
            {
                "apiVersion": "cli.kyverno.io/v1alpha1",
                "kind": "Values",
                "globalValues": {"request.operation": operation},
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
        [
            "kyverno",
            "apply",
            str(policy_file),
            "--resource",
            str(resource_file),
            "--values-file",
            str(values_file),
            *(["--crd-paths", str(crd)] if crd else []),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    output = result.stdout + result.stderr
    assert "error: 0" in output, output
    assert f"skip: {int(cleanup_skip)}" in output, output
    assert result.returncode == (0 if permitted else 1), output


@pytest.mark.parametrize(
    ("changes", "permitted"),
    [
        ({}, True),
        ({"serviceAccountName": "default"}, False),
        ({"nodeSelector": {"agentpool": "workloads"}}, False),
        ({"tolerations": [{"operator": "Exists"}]}, False),
        ({"nodeName": "processing-0"}, False),
        ({"runtimeClassName": "gvisor"}, False),
        ({"hostNetwork": True}, False),
        ({"volumes": [{"name": "host", "hostPath": {"path": "/"}}]}, False),
    ],
)
def test_native_processing_policy_rejects_identity_and_placement_bypasses(
    tmp_path: Path, changes: dict, permitted: bool
) -> None:
    pod = processing_pod()
    pod["spec"].update(deepcopy(changes))
    evaluate(tmp_path, admission_policy("pod-backstop", enabled=True), pod, permitted=permitted)


@pytest.mark.parametrize("kind", ["Deployment", "CronJob"])
@pytest.mark.parametrize("service_account", ["engine-bootstrap", "unreviewed-engine"])
def test_native_processing_guard_checks_controller_template_identity(
    tmp_path: Path, kind: str, service_account: str
) -> None:
    pod = processing_pod()
    pod["spec"]["serviceAccountName"] = service_account
    pod["metadata"]["labels"]["app"] = service_account
    template = {"metadata": {"labels": pod["metadata"]["labels"]}, "spec": pod["spec"]}
    resource = {
        "apiVersion": "apps/v1" if kind == "Deployment" else "batch/v1",
        "kind": kind,
        "metadata": {"name": "engine-bootstrap", "namespace": "straightjacket-processing"},
        "spec": (
            {"selector": {"matchLabels": template["metadata"]["labels"]}, "template": template}
            if kind == "Deployment"
            else {"schedule": "* * * * *", "jobTemplate": {"spec": {"template": template}}}
        ),
    }
    evaluate(
        tmp_path,
        admission_policy("pod-backstop", enabled=True),
        resource,
        permitted=service_account == "engine-bootstrap",
    )


@pytest.mark.parametrize(
    ("tolerations", "permitted"),
    [
        ([], True),
        ([{"key": "node.kubernetes.io/not-ready", "operator": "Exists"}], True),
        ([{"operator": "Exists"}], False),
        ([{"key": "", "operator": "Exists"}], False),
        ([{"key": "straightjacket.dev/processing", "operator": "Exists"}], False),
        (
            [
                {
                    "key": "straightjacket.dev/processing",
                    "operator": "Equal",
                    "value": "true",
                    "effect": "NoSchedule",
                }
            ],
            False,
        ),
    ],
)
def test_ordinary_workloads_cannot_opt_onto_processing_with_tolerations(
    tmp_path: Path, tolerations: list[dict], permitted: bool
) -> None:
    pod = processing_pod()
    pod["metadata"]["namespace"] = "kube-application"
    pod["spec"]["nodeSelector"] = {"agentpool": "workloads"}
    pod["spec"]["tolerations"] = tolerations
    policy = read_yaml("processing/workload-placement-backstop.yaml")
    policy["spec"]["matchConstraints"]["namespaceSelector"] = workload_namespace_selector()
    evaluate(tmp_path, policy, pod, permitted=permitted)


@pytest.mark.parametrize("enforcement", ["restricted", "baseline", "privileged", None])
def test_reserved_namespace_cannot_weaken_restricted_security(
    tmp_path: Path, enforcement: str | None
) -> None:
    labels = {"pod-security.kubernetes.io/enforce-version": "latest"}
    if enforcement is not None:
        labels["pod-security.kubernetes.io/enforce"] = enforcement
    resource = {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": "straightjacket-processing", "labels": labels},
    }
    evaluate(
        tmp_path,
        admission_policy("namespace-backstop", enabled=True),
        resource,
        permitted=enforcement == "restricted",
    )


def test_processing_identity_requires_matching_exact_application_label(tmp_path: Path) -> None:
    pod = processing_pod()
    pod["metadata"]["labels"]["app"] = "engine-operator"
    evaluate(tmp_path, admission_policy("pod-backstop", enabled=True), pod, permitted=False)


@pytest.mark.parametrize("kind", ["Pod", "Deployment", "CronJob"])
@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"nodeName": "system-0"},
        {
            "nodeSelector": {},
            "tolerations": [{"operator": "Exists"}],
            "affinity": {
                "nodeAffinity": {
                    "requiredDuringSchedulingIgnoredDuringExecution": {
                        "nodeSelectorTerms": [
                            {"matchExpressions": [{"key": "agentpool", "operator": "Exists"}]}
                        ]
                    }
                }
            },
        },
        {
            "hostNetwork": True,
            "hostPID": True,
            "hostIPC": True,
            "volumes": [{"name": "host", "hostPath": {"path": "/"}}],
        },
    ],
)
def test_disabled_processing_denies_valid_and_hostile_pods_and_controller_templates(
    tmp_path: Path, kind: str, changes: dict
) -> None:
    resource = processing_pod()
    resource["spec"].update(deepcopy(changes))
    if kind != "Pod":
        template = {
            "metadata": {"labels": resource["metadata"]["labels"]},
            "spec": resource["spec"],
        }
        resource.update(kind=kind, apiVersion="apps/v1" if kind == "Deployment" else "batch/v1")
        resource["spec"] = (
            {"selector": {"matchLabels": template["metadata"]["labels"]}, "template": template}
            if kind == "Deployment"
            else {"schedule": "* * * * *", "jobTemplate": {"spec": {"template": template}}}
        )
    evaluate(tmp_path, admission_policy("pod-backstop", enabled=False), resource, permitted=False)


@pytest.mark.parametrize("enabled", [False, True])
def test_processing_namespace_creation_requires_explicit_mode_not_labels(
    tmp_path: Path, enabled: bool
) -> None:
    resource = {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": "straightjacket-processing",
            "labels": {
                "pod-security.kubernetes.io/enforce": "restricted",
                "pod-security.kubernetes.io/enforce-version": "latest",
                "straightjacket.dev/processing-enabled": "true",
            },
        },
    }
    evaluate(
        tmp_path,
        admission_policy("namespace-backstop", enabled=enabled),
        resource,
        permitted=enabled,
    )


def test_existing_reserved_namespace_can_be_hardened_during_disable(tmp_path: Path) -> None:
    namespace = {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": "straightjacket-processing",
            "labels": {
                "pod-security.kubernetes.io/enforce": "restricted",
                "pod-security.kubernetes.io/enforce-version": "latest",
            },
        },
    }
    evaluate(
        tmp_path,
        admission_policy("namespace-backstop", enabled=False),
        namespace,
        permitted=True,
        operation="UPDATE",
    )


def test_disabled_mode_allows_only_existing_terminating_object_cleanup(tmp_path: Path) -> None:
    pod = processing_pod()
    pod["metadata"].update(
        deletionTimestamp="2026-11-23T00:00:00Z",
        finalizers=["batch.kubernetes.io/job-tracking"],
    )
    policy = admission_policy("pod-backstop", enabled=False)
    evaluate(tmp_path, policy, pod, permitted=False)
    evaluate(tmp_path, policy, pod, permitted=True, operation="UPDATE", cleanup_skip=True)
    evaluate(
        tmp_path,
        admission_policy("pod-backstop", enabled=False),
        processing_pod(),
        permitted=False,
        operation="UPDATE",
    )
