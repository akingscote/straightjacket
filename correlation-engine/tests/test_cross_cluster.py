from pathlib import Path

import pytest

from straightjacket_engine.access import render_access
from straightjacket_engine.auth import Kubernetes, TokenReview
from straightjacket_engine.config import Settings, Target


class API(Kubernetes):
    def __init__(self, uid: str) -> None:
        self.uid = uid
        self.calls: list[str] = []

    def request(self, method, path, value=None):
        self.calls.append(path)
        if path == "/api/v1/namespaces/kube-system":
            return {"metadata": {"uid": self.uid}}
        return {
            "status": {
                "authenticated": True,
                "audiences": ["straightjacket-engine"],
                "user": {
                    "username": "system:serviceaccount:straightjacket-processing:engine-reader"
                },
            }
        }


def test_operator_authentication_uses_engine_not_workload_cluster() -> None:
    engine = API("engine-uid")
    auth = TokenReview(engine, "straightjacket-engine", "straightjacket-processing")
    auth.verify_engine("engine-uid")
    assert auth.authenticate("test-token").permissions == frozenset({"read"})
    assert engine.calls == [
        "/api/v1/namespaces/kube-system",
        "/apis/authentication.k8s.io/v1/tokenreviews",
    ]
    with pytest.raises(PermissionError, match="different engine"):
        auth.verify_engine("workload-uid")


def test_registration_has_no_engine_namespace_or_node_pool_dependency() -> None:
    target = Target(namespace="sample", pod_name="demo", pod_uid="exact-pod")
    objects = render_access("integration-clients", "processor-b", [target])
    assert objects[0]["metadata"]["name"] == "integration-clients"
    assert not any(item["kind"] in ("Deployment", "DaemonSet", "Pod", "Secret") for item in objects)
    encoded = str(objects)
    assert "agentpool" not in encoded
    assert "system:serviceaccount:integration-clients:processor-b" in encoded
    for item in objects:
        if item["kind"] in ("Role", "ClusterRole"):
            assert not any("secrets" in rule["resources"] for rule in item["rules"])
            assert not any(
                "sandboxcontrols" in rule["resources"] and "create" in rule["verbs"]
                for rule in item["rules"]
            )
    guard = next(item for item in objects if item["kind"] == "ValidatingAdmissionPolicy")
    assert "exact-pod" in guard["spec"]["validations"][0]["expression"]


def test_standalone_configuration_cannot_silently_reuse_target_cluster(tmp_path: Path) -> None:
    config = {
        "cluster_uid": "same",
        "engine_cluster_uid": "same",
        "producers": [],
        "engine_api_cidrs": ["192.0.2.1/32"],
    }
    with pytest.raises(ValueError, match="co-location"):
        Settings.from_mapping(config, database_url="unused", evidence_directory=tmp_path)
    config["engine_cluster_uid"] = "engine"
    config["engine_api_cidrs"] = ["0.0.0.0/0"]
    with pytest.raises(ValueError, match="broad egress"):
        Settings.from_mapping(config, database_url="unused", evidence_directory=tmp_path)


def test_consumers_with_same_account_name_in_different_namespaces_do_not_collide() -> None:
    target = Target(namespace="sample", pod_name="demo", pod_uid="exact-pod")
    first = render_access("integration-a", "processor", [target])
    second = render_access("integration-b", "processor", [target])
    first_names = {r["metadata"]["name"] for r in first if r["kind"] == "ClusterRoleBinding"}
    second_names = {r["metadata"]["name"] for r in second if r["kind"] == "ClusterRoleBinding"}
    assert first_names.isdisjoint(second_names)
