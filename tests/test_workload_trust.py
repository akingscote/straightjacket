import json
import subprocess
from pathlib import Path

import pulumi
import pytest
import yaml
from conftest import LabMocks

from straightjacket.assets import read_yaml
from straightjacket.config import Settings
from straightjacket.lab import Lab
from straightjacket.namespaces import SYSTEM_NAMESPACES, workload_namespace_selector
from straightjacket.pki import generate, public_trust_bundle

ASSETS = Path(__file__).resolve().parents[1] / "assets/policies/kyverno"
MUTATION = ASSETS / "workload-trust-mutation.yaml"
BACKSTOP = ASSETS / "workload-trust-backstop.yaml"
SECURITY = ASSETS / "default-security.yaml"
REQUIRE_SECURITY = ASSETS / "require-security.yaml"


def pod(namespace: str = "workloads") -> dict:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "sample", "namespace": namespace},
        "spec": {
            "containers": [{"name": "main", "image": "example.invalid/scratch:fixture"}],
            "initContainers": [{"name": "prepare", "image": "example.invalid/ubuntu:fixture"}],
        },
    }


def evaluate(
    tmp_path: Path, policy: Path, resources: list[dict], operation: str = "CREATE"
) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
    source, output, values = (
        tmp_path / name for name in ("input.yaml", "output.yaml", "values.yaml")
    )
    source.write_text(yaml.safe_dump_all(resources))
    values.write_text(
        yaml.safe_dump(
            {
                "apiVersion": "cli.kyverno.io/v1alpha1",
                "kind": "Values",
                "globalValues": {"request.operation": operation},
                "namespaceSelector": [
                    {
                        "name": namespace,
                        "labels": {"kubernetes.io/metadata.name": namespace},
                    }
                    for namespace in {item["metadata"]["namespace"] for item in resources}
                ],
            }
        )
    )
    output.unlink(missing_ok=True)
    result = subprocess.run(
        [
            "kyverno",
            "apply",
            str(policy),
            "-r",
            str(source),
            "-f",
            str(values),
            "--output-file",
            str(output),
            "--remove-color",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    return result, (
        [value for value in yaml.safe_load_all(output.read_text()) if value]
        if output.exists()
        else []
    )


def test_real_cel_mutates_pods_and_controller_templates_idempotently(tmp_path: Path) -> None:
    resources = [pod(namespace) for namespace in ("default", "workloads", "kube-lookalike")]
    for kind, version in (
        ("Deployment", "apps/v1"),
        ("StatefulSet", "apps/v1"),
        ("DaemonSet", "apps/v1"),
        ("ReplicaSet", "apps/v1"),
        ("ReplicationController", "v1"),
        ("Job", "batch/v1"),
        ("CronJob", "batch/v1"),
    ):
        value = pod()
        template = {"metadata": {"labels": {"app": "sample"}}, "spec": value["spec"]}
        value.update(kind=kind, apiVersion=version)
        value["metadata"]["name"] = kind.lower()
        value["spec"] = (
            {"schedule": "* * * * *", "jobTemplate": {"spec": {"template": template}}}
            if kind == "CronJob"
            else {"template": template}
        )
        resources.append(value)
    result, mutated = evaluate(tmp_path, MUTATION, resources)
    assert result.returncode == 0, result.stdout + result.stderr
    assert len(mutated) == len(resources), result.stdout
    for value in mutated:
        spec = (
            value["spec"]
            if value["kind"] == "Pod"
            else value["spec"]["jobTemplate"]["spec"]["template"]["spec"]
            if value["kind"] == "CronJob"
            else value["spec"]["template"]["spec"]
        )
        assert spec["volumes"][0]["configMap"]["name"] == "straightjacket-workload-trust"
        for container in spec["containers"] + spec["initContainers"]:
            assert len(container["volumeMounts"]) == 6
            assert all(mount["readOnly"] for mount in container["volumeMounts"])
        assert "command" not in spec["containers"][0] and "env" not in spec["containers"][0]
    again, twice = evaluate(tmp_path, MUTATION, mutated)
    assert again.returncode == 0, again.stdout + again.stderr
    assert twice == mutated
    checked, _ = evaluate(tmp_path, BACKSTOP, mutated)
    assert checked.returncode == 0, checked.stdout + checked.stderr


def test_real_cel_rejects_missing_trust_and_conflicts_but_excludes_systems(tmp_path: Path) -> None:
    result, _ = evaluate(tmp_path, BACKSTOP, [pod()])
    assert result.returncode != 0
    for mount in ("/etc/ssl", "/etc/ssl/", "/etc/ssl/certs/ca-certificates.crt", "/"):
        value = pod()
        value["spec"]["volumes"] = [{"name": "custom", "emptyDir": {}}]
        value["spec"]["containers"][0]["volumeMounts"] = [{"name": "custom", "mountPath": mount}]
        result, mutated = evaluate(tmp_path, MUTATION, [value])
        assert result.returncode == 0, result.stdout + result.stderr
        denied, _ = evaluate(tmp_path, BACKSTOP, mutated)
        assert denied.returncode != 0, denied.stdout
        assert "overlap" in denied.stdout or "Conflicting" in denied.stdout
    for namespace in SYSTEM_NAMESPACES:
        result, output = evaluate(tmp_path, MUTATION, [pod(namespace)])
        assert result.returncode == 0, result.stdout + result.stderr
        assert not output or output == [pod(namespace)]


def test_workload_security_defaults_are_mutated_and_insecure_values_are_rejected(
    tmp_path: Path,
) -> None:
    value = pod()
    value["spec"]["runtimeClassName"] = "gvisor"
    value["spec"]["nodeSelector"] = {"agentpool": "workloads"}
    value["spec"]["securityContext"] = {"runAsUser": 1000}
    value["spec"]["containers"][0]["securityContext"] = {"readOnlyRootFilesystem": True}
    value["spec"]["ephemeralContainers"] = [
        {
            "name": "debug",
            "image": "example.invalid/debug:fixture",
            "targetContainerName": "main",
        }
    ]
    result, mutated = evaluate(tmp_path, SECURITY, [value])
    assert result.returncode == 0, result.stdout + result.stderr
    spec = mutated[0]["spec"]
    assert spec["automountServiceAccountToken"] is False
    assert spec["securityContext"] == {
        "runAsUser": 1000,
        "runAsNonRoot": True,
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    for container in spec["containers"] + spec["initContainers"] + spec["ephemeralContainers"]:
        assert container["securityContext"]["runAsNonRoot"] is True
        assert container["securityContext"]["allowPrivilegeEscalation"] is False
        assert container["securityContext"]["capabilities"]["drop"] == ["ALL"]
    assert spec["containers"][0]["securityContext"]["readOnlyRootFilesystem"] is True
    validated, _ = evaluate(tmp_path, REQUIRE_SECURITY, mutated)
    assert validated.returncode == 0, validated.stdout + validated.stderr

    insecure = value
    insecure["spec"]["containers"][0]["securityContext"] = {
        "runAsNonRoot": False,
        "allowPrivilegeEscalation": True,
        "capabilities": {"drop": ["NET_RAW"]},
    }
    denied_mutation, denied_value = evaluate(tmp_path, SECURITY, [insecure])
    assert denied_mutation.returncode == 0, denied_mutation.stdout + denied_mutation.stderr
    denied, _ = evaluate(tmp_path, REQUIRE_SECURITY, denied_value)
    assert denied.returncode != 0
    assert "drop privileges" in denied.stdout

    api_workload = pod()
    api_workload["spec"]["automountServiceAccountToken"] = True
    explicit, opted_in = evaluate(tmp_path, SECURITY, [api_workload])
    assert explicit.returncode == 0, explicit.stdout + explicit.stderr
    assert opted_in[0]["spec"]["automountServiceAccountToken"] is True

    again, twice = evaluate(tmp_path, SECURITY, mutated)
    assert again.returncode == 0, again.stdout + again.stderr
    assert twice == mutated


def test_public_bundle_never_accepts_proxy_or_private_material(tmp_path: Path) -> None:
    generate(tmp_path, ["test.example"], 1)
    certificate = (tmp_path / "ca.pem").read_text()
    bundle = public_trust_bundle(tmp_path)
    assert certificate.strip() in bundle and bundle.count("BEGIN CERTIFICATE") > 10
    (tmp_path / "ca.pem").write_text((tmp_path / "proxy.pem").read_text())
    with pytest.raises(ValueError, match="CA certificate"):
        public_trust_bundle(tmp_path)
    (tmp_path / "ca.pem").write_text(certificate + (tmp_path / "ca-key.pem").read_text())
    with pytest.raises(ValueError, match="exactly one public certificate"):
        public_trust_bundle(tmp_path)


@pulumi.runtime.test
def test_trust_graph_uses_public_configmaps_and_explicit_system_exclusions(
    mocks: LabMocks,
) -> pulumi.Output[None]:
    lab = Lab(Settings("test", "subscription", "tenant"))

    def check(_values: list[object]) -> None:
        source = mocks.resources["certificates-workload-trust"].inputs
        assert "PRIVATE KEY" not in json.dumps(source)
        assert source["metadata"]["namespace"] == "straightjacket-system"
        assert list(source["data"]) == ["ca-bundle.crt"]
        generation = mocks.resources["workload-trust-generation"].inputs["spec"]
        assert generation["evaluation"]["generateExisting"]["enabled"]
        assert generation["evaluation"]["synchronize"]["enabled"]
        for namespace in SYSTEM_NAMESPACES:
            assert namespace in generation["matchConditions"][0]["expression"]
            assert namespace in generation["generate"][0]["expression"]
        assert 'resource.Get("v1", "configmaps"' in next(
            v["expression"] for v in generation["variables"] if v["name"] == "source"
        )
        for name in ("workload-trust-mutation", "workload-trust-backstop"):
            spec = mocks.resources[name].inputs["spec"]
            assert spec["matchConstraints"]["namespaceSelector"] == workload_namespace_selector()
        extra = mocks.resources["sandbox-kyverno"].inputs["values"]["backgroundController"]["rbac"][
            "clusterRole"
        ]["extraResources"]
        assert not any("secrets" in item["resources"] for item in extra)
        mutation = read_yaml("policies/kyverno/workload-trust-mutation.yaml")["spec"]
        validation = read_yaml("policies/kyverno/workload-trust-backstop.yaml")["spec"]
        assert mutation["matchConstraints"] == validation["matchConstraints"]
        assert next(v for v in mutation["variables"] if v["name"] == "paths") == next(
            v for v in validation["variables"] if v["name"] == "paths"
        )
        assert not mutation["evaluation"]["mutateExisting"]["enabled"]

    return pulumi.Output.all(
        lab.certificates.workload_trust.id, *(p.id for p in lab.sandbox.trust_policies)
    ).apply(check)
