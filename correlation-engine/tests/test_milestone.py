import pytest

from straightjacket_engine.milestone import manifests

IMAGE = "owned.example/ubuntu@sha256:" + "a" * 64
RUN = "26cf9d5a-43a8-449e-87c6-df90ed14c93d"


def test_peer_rules_cannot_allow_external_or_inspected_ports() -> None:
    namespace, pod, egress, ingress, dns = manifests("sj-milestone-test", IMAGE, RUN)
    assert namespace["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"
    assert pod["spec"]["runtimeClassName"] == "gvisor"
    assert pod["spec"]["automountServiceAccountToken"] is False
    for policy, direction, field, target in (
        (egress, "egress", "to", "peer"),
        (ingress, "ingress", "from", "client"),
    ):
        rule = policy["spec"][direction][0]
        assert rule["ports"] == [{"port": 8080, "protocol": "TCP"}]
        assert rule[field] == [
            {
                "podSelector": {
                    "matchLabels": {
                        "straightjacket.dev/milestone": RUN,
                        "app": "milestone-" + target,
                    }
                }
            }
        ]
    assert dns["metadata"]["namespace"] == namespace["metadata"]["name"]
    assert dns["spec"]["endpointSelector"]["matchLabels"] == {
        "k8s:straightjacket.dev/milestone": RUN,
        "k8s:app": "milestone-client",
    }
    (rule,) = dns["spec"]["egress"]
    assert rule["toEndpoints"] == [
        {
            "matchLabels": {
                "k8s:io.kubernetes.pod.namespace": "kube-system",
                "k8s:k8s-app": "kube-dns",
            }
        }
    ]
    assert rule["toPorts"] == [
        {
            "ports": [{"port": "53", "protocol": "UDP"}, {"port": "53", "protocol": "TCP"}],
            "rules": {"dns": [{"matchName": "akingscote.co.uk"}]},
        }
    ]


def test_client_waits_for_explicit_trigger_and_finishes_before_collectors() -> None:
    (client,) = manifests("sj-milestone-test", IMAGE, RUN, peer_ip="10.100.1.2")
    args = client["spec"]["containers"][0]["args"]
    assert args == ["client", "--run-id", RUN, "--peer-ip", "10.100.1.2", "--duration", "840"]
    with pytest.raises(ValueError):
        manifests("default", IMAGE, RUN)
    with pytest.raises(ValueError):
        manifests("sj-milestone-test", "ubuntu:latest", RUN)
    with pytest.raises(ValueError):
        manifests("sj-milestone-test", IMAGE, RUN, peer_ip="169.254.169.254")
