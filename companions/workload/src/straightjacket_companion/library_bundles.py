"""Restricted, namespace-local Library bundles and their exact network grants."""

import copy
from typing import Any

LABEL = "straightjacket.dev/library-bundle"


def network_policy(name: str) -> dict[str, Any]:
    return {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "metadata": {"name": name + "-network", "labels": {LABEL: name}},
        "spec": {
            "endpointSelector": {"matchLabels": {LABEL: name}},
            "ingress": [
                {
                    "fromEndpoints": [{"matchLabels": {LABEL: name}}],
                    "toPorts": [{"ports": [{"port": "50051", "protocol": "TCP"}]}],
                }
            ],
            "egress": [
                {
                    "toEndpoints": [{"matchLabels": {LABEL: name}}],
                    "toPorts": [{"ports": [{"port": "50051", "protocol": "TCP"}]}],
                },
                {
                    "toEndpoints": [
                        {
                            "matchLabels": {
                                "k8s:io.kubernetes.pod.namespace": "kube-system",
                                "k8s:k8s-app": "kube-dns",
                            }
                        }
                    ],
                    "toPorts": [
                        {
                            "ports": [
                                {"port": "53", "protocol": "UDP"},
                                {"port": "53", "protocol": "TCP"},
                            ],
                            "rules": {
                                "dns": [
                                    {"matchName": "swarm-router.{namespace}.svc.cluster.local"},
                                    {
                                        "matchName": "credential-gateway.straightjacket-system"
                                        ".svc.cluster.local"
                                    },
                                ]
                            },
                        }
                    ],
                },
                {
                    "toEndpoints": [
                        {
                            "matchLabels": {
                                "k8s:io.kubernetes.pod.namespace": "straightjacket-system",
                                "k8s:gateway.envoyproxy.io/owning-gateway-name": (
                                    "credential-gateway"
                                ),
                            }
                        }
                    ],
                    "toPorts": [{"ports": [{"port": "8080", "protocol": "TCP"}]}],
                },
            ],
        },
    }


def legacy_network_policy(name: str) -> dict[str, Any]:
    document = copy.deepcopy(network_policy(name))
    dns = document["spec"]["egress"][1]["toPorts"][0]["rules"]["dns"]
    dns[1]["matchName"] = dns[1]["matchName"].replace("credential-gateway", "credential-proxy")
    egress = document["spec"]["egress"][2]
    egress["toEndpoints"][0]["matchLabels"] = {
        "k8s:io.kubernetes.pod.namespace": "straightjacket-system",
        "k8s:app": "straightjacket-credential-proxy",
    }
    egress["toPorts"][0]["ports"][0]["port"] = "4000"
    return document


def validate_service(document: dict[str, Any], name: str) -> None:
    spec = document.get("spec")
    if not isinstance(spec, dict) or set(spec) - {"selector", "ports", "type"}:
        raise ValueError("Bundle Services support only selector, ports and ClusterIP type.")
    if spec.get("type", "ClusterIP") != "ClusterIP":
        raise ValueError("Bundle Services must be private ClusterIP Services.")
    selector = spec.get("selector", {})
    if not isinstance(selector, dict) or selector.get(LABEL) != name:
        raise ValueError("Bundle Services must select their own bundle label.")
    ports = spec.get("ports")
    if not isinstance(ports, list) or not 1 <= len(ports) <= 4:
        raise ValueError("Bundle Services require 1-4 TCP ports.")
    for port in ports:
        if (
            not isinstance(port, dict)
            or set(port) - {"name", "port", "targetPort", "protocol"}
            or port.get("protocol", "TCP") != "TCP"
            or any(
                type(port.get(key)) is not int or not 1024 <= port[key] <= 65535
                for key in ("port", "targetPort")
            )
        ):
            raise ValueError("Bundle Service ports must be explicit unprivileged TCP numbers.")
