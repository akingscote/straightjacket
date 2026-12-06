import json
from pathlib import Path

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from straightjacket_engine.config import Producer
from straightjacket_engine.deployment import (
    NAMESPACE,
    bootstrap_objects,
    certificate_bundle,
    render,
)

IMAGE = "example.invalid/engine@sha256:" + "a" * 64


def configuration() -> dict:
    return json.loads((Path(__file__).parents[1] / "deploy/config.example.json").read_text())


def test_release_is_private_restricted_and_digest_pinned() -> None:
    resources = render(IMAGE, IMAGE, configuration())
    pods = [
        item["spec"]["template"]
        for item in resources
        if item["kind"] in ("Deployment", "StatefulSet", "Job")
    ]
    assert len(pods) == 13
    for template in pods:
        spec = template["spec"]
        assert spec["nodeSelector"]["agentpool"] == "processing"
        assert template["metadata"]["labels"]["app"] == spec["serviceAccountName"]
        assert spec["securityContext"]["runAsNonRoot"] is True
        assert spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
        assert not spec.get("hostNetwork")
        for container in spec["containers"]:
            assert "@sha256:" in container["image"]
            assert container["securityContext"]["capabilities"]["drop"] == ["ALL"]
            assert container["securityContext"]["allowPrivilegeEscalation"] is False
        assert all("hostPath" not in v for v in spec["volumes"])
    assert all(r["spec"]["type"] == "ClusterIP" for r in resources if r["kind"] == "Service")
    ports = {
        r["metadata"]["name"]: {port["port"] for port in r["spec"]["ports"]}
        for r in resources
        if r["kind"] == "Service"
    }
    assert ports["kafka"] == {9093, 9094}
    assert ports["flink-jobmanager"] == {6123, 6124}
    assert not any(r["kind"] in ("Ingress", "Gateway", "HTTPRoute", "Secret") for r in resources)
    assert not any(
        r["kind"] == "Role" and r["metadata"].get("namespace") != NAMESPACE for r in resources
    )
    with pytest.raises(ValueError, match="immutable"):
        render("example.invalid/engine:latest", IMAGE, configuration())


def test_live_control_creation_is_only_namespaced_explicit_enrollment() -> None:
    config = configuration() | {
        "control_enabled": True,
        "placement": "colocated",
        "engine_cluster_uid": configuration()["cluster_uid"],
        "control_actor": f"system:serviceaccount:{NAMESPACE}:engine-coordinator",
        "targets": [{"namespace": "owned-test", "pod_uid": "exact-uid", "pod_name": "demo"}],
    }
    resources = render(IMAGE, IMAGE, config)
    role = next(
        r for r in resources if r["kind"] == "Role" and r["metadata"]["namespace"] == "owned-test"
    )
    assert role["rules"] == [
        {
            "apiGroups": ["sandbox.straightjacket.dev"],
            "resources": ["sandboxoperations"],
            "verbs": ["create"],
        }
    ]
    for role in (r for r in resources if r["kind"] == "ClusterRole"):
        assert not any(
            "sandboxoperations" in rule["resources"] and "create" in rule["verbs"]
            for rule in role["rules"]
        )


def test_anonymous_grafana_is_explicit_viewer_only_and_does_not_change_other_services() -> None:
    default = render(IMAGE, IMAGE, configuration())
    anonymous = render(IMAGE, IMAGE, configuration(), grafana_anonymous=True)
    for before, after in zip(default, anonymous, strict=True):
        if before["kind"] == "StatefulSet" and before["metadata"]["name"] == "grafana":
            before_env = {
                e["name"]: e["value"]
                for e in before["spec"]["template"]["spec"]["containers"][0]["env"]
            }
            after_env = {
                e["name"]: e["value"]
                for e in after["spec"]["template"]["spec"]["containers"][0]["env"]
            }
            assert before_env["GF_AUTH_ANONYMOUS_ENABLED"] == "false"
            assert after_env["GF_AUTH_ANONYMOUS_ENABLED"] == "true"
            assert after_env["GF_AUTH_ANONYMOUS_ORG_ROLE"] == "Viewer"
            assert after_env["GF_SERVER_PROTOCOL"] == "https"
            assert after_env["GF_USERS_ALLOW_SIGN_UP"] == "false"
        else:
            assert before == after


def test_image_upgrades_get_a_new_initializer_without_replacing_completed_jobs() -> None:
    initial = next(r for r in render(IMAGE, IMAGE, configuration()) if r["kind"] == "Job")
    repeated = next(r for r in render(IMAGE, IMAGE, configuration()) if r["kind"] == "Job")
    upgraded = next(
        r
        for r in render("example.invalid/engine@sha256:" + "b" * 64, IMAGE, configuration())
        if r["kind"] == "Job"
    )
    assert initial == repeated
    assert initial["metadata"]["name"] != upgraded["metadata"]["name"]


def test_flink_has_persistent_recovery_but_no_workload_write_authority() -> None:
    resources = render(IMAGE, IMAGE, configuration())
    job = next(
        r
        for r in resources
        if r["metadata"]["name"] == "flink-jobmanager" and r["kind"] == "Deployment"
    )
    spec = job["spec"]["template"]["spec"]
    environment = {entry["name"]: entry["value"] for entry in spec["containers"][0]["env"]}
    assert environment["SJ_KAFKA_SECURITY_PROTOCOL"] == "SASL_SSL"
    assert "high-availability.type: kubernetes" in environment["FLINK_PROPERTIES"]
    assert environment["SJ_FLINK_CHECKPOINT_STORAGE_DURABLE"] == "true"
    assert "env.java.opts.all" not in environment["FLINK_PROPERTIES"]
    assert any(
        v.get("persistentVolumeClaim", {}).get("claimName") == "engine-checkpoints"
        for v in spec["volumes"]
    )
    role = next(
        r
        for r in resources
        if r["kind"] == "Role" and r["metadata"]["name"] == "engine-flink-recovery"
    )
    assert role["rules"][0]["resources"] == ["configmaps"]
    policy = next(r for r in resources if r["kind"] == "ValidatingAdmissionPolicy")
    assert "sj-engine-detector-" in policy["spec"]["validations"][0]["expression"]


def test_shared_storage_preserves_nonroot_ownership_and_evidence_subdirectory() -> None:
    resources = render(IMAGE, IMAGE, configuration())
    storage = next(r for r in resources if r["kind"] == "StorageClass")
    assert {"uid=10001", "gid=10001", "file_mode=0600", "dir_mode=0700"} <= set(
        storage["mountOptions"]
    )
    assert storage["reclaimPolicy"] == "Retain"
    for r in resources:
        if r["kind"] == "PersistentVolumeClaim" and r["metadata"]["name"] in (
            "engine-evidence",
            "engine-checkpoints",
        ):
            assert r["spec"]["storageClassName"] == "engine-private-files"
        if r["kind"] == "Deployment" and r["metadata"]["name"] == "engine-ingress":
            env = {
                e["name"]: e["value"] for e in r["spec"]["template"]["spec"]["containers"][0]["env"]
            }
            assert env["ENGINE_EVIDENCE_DIRECTORY"] == "/evidence/objects"


def test_existing_volume_class_can_be_retained_without_mutating_claims() -> None:
    resources = render(IMAGE, IMAGE, configuration(), shared_storage_class="azurefile-csi")
    assert not any(r["kind"] == "StorageClass" for r in resources)
    shared = [
        r
        for r in resources
        if r["kind"] == "PersistentVolumeClaim" and r["spec"]["accessModes"] == ["ReadWriteMany"]
    ]
    assert all(r["spec"]["storageClassName"] == "azurefile-csi" for r in shared)


def test_certificate_bootstrap_never_returns_root_signing_key() -> None:
    ca, leaves = certificate_bundle()
    root = x509.load_pem_x509_certificate(ca.encode())
    assert "PRIVATE KEY" not in ca
    for name, bundle in leaves.items():
        leaf = x509.load_pem_x509_certificate(bundle["tls.crt"].encode())
        leaf.verify_directly_issued_by(root)
        sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert name in sans.get_values_for_type(x509.DNSName)
        key = serialization.load_pem_private_key(bundle["tls.key"].encode(), password=None)
        assert key.public_key().public_numbers() != root.public_key().public_numbers()


def test_bootstrap_supplies_all_referenced_secret_names_and_no_anonymous_kafka() -> None:
    objects = bootstrap_objects()
    secrets = {r["metadata"]["name"]: r["stringData"] for r in objects if r["kind"] == "Secret"}
    for item in render(IMAGE, IMAGE, configuration()):
        if item["kind"] not in ("Deployment", "StatefulSet", "Job"):
            continue
        spec = item["spec"]["template"]["spec"]
        for container in spec["containers"]:
            for env in container.get("envFrom", []):
                assert env["secretRef"]["name"] in secrets
        for volume in spec["volumes"]:
            if "secret" in volume:
                assert volume["secret"]["secretName"] in secrets
    properties = secrets["engine-kafka-config"]["server.properties"]
    assert "allow.everyone.if.no.acl.found=false" in properties
    assert "SASL_SSL" in properties
    assert "ANONYMOUS" not in properties
    assert secrets["engine-credentials-grafana"]["GF_SECURITY_ADMIN_PASSWORD"] != "admin"
    assert "SJ_KAFKA_SASL_JAAS_CONFIG" in secrets["engine-credentials-flink"]
    datasource = yaml.safe_load(secrets["engine-grafana-config"]["datasource.yaml"])["datasources"][
        0
    ]
    assert datasource["jsonData"]["sslmode"] == "verify-full"
    assert datasource["jsonData"]["tlsConfigurationMethod"] == "file-path"
    assert datasource["jsonData"]["sslRootCertFile"] == "/ca/ca.crt"


def test_standalone_target_credentials_are_confined_to_control_adapter() -> None:
    config = configuration() | {
        "control_enabled": True,
        "control_actor": "system:serviceaccount:independent-consumers:processor",
        "target_api_cidrs": ["192.0.2.20/32"],
        "targets": [{"namespace": "owned-test", "pod_uid": "exact-uid", "pod_name": "demo"}],
    }
    resources = render(IMAGE, IMAGE, config)
    assert not any(r["metadata"]["name"] == "straightjacket-engine-controls" for r in resources)
    assert not any(
        r["kind"] == "Role" and r["metadata"]["namespace"] == "owned-test" for r in resources
    )
    for item in resources:
        if item["kind"] not in ("Deployment", "StatefulSet", "Job"):
            continue
        spec = item["spec"]["template"]["spec"]
        mounted = any(
            v.get("secret", {}).get("secretName") == "engine-target-access" for v in spec["volumes"]
        )
        assert mounted == (item["metadata"]["name"] == "engine-actions")
    assert not any(r["kind"] == "CiliumNetworkPolicy" for r in resources)


def test_replay_service_account_cannot_be_enrolled_with_live_authority() -> None:
    with pytest.raises(ValueError, match="live/replay authority"):
        Producer(
            producer_id="bad-enrollment",
            cluster_uid="cluster-test",
            broker_id="broker-test",
            actor=f"system:serviceaccount:{NAMESPACE}:engine-replay",
            mode="live",
        )
