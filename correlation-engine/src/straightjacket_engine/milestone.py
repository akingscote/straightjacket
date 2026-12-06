"""Render owned restricted Ubuntu Pods, a private peer rule and exact origin DNS."""

import argparse
import re
import uuid
from typing import Any

import yaml

from .traffic import ORIGIN, private_peer


def manifests(
    namespace: str,
    image: str,
    run_id: str,
    *,
    peer_ip: str | None = None,
) -> list[dict[str, Any]]:
    if not re.fullmatch(r"sj-milestone-[a-z0-9-]{1,40}", namespace):
        raise ValueError("Use a unique sj-milestone-* namespace.")
    if not re.fullmatch(r"[a-zA-Z0-9._:/-]+@sha256:[a-f0-9]{64}", image):
        raise ValueError("Use the operator-built Ubuntu image's immutable digest.")
    run_id = str(uuid.UUID(run_id))
    role = "client" if peer_ip is not None else "peer"
    labels = {"straightjacket.dev/milestone": run_id, "app": "milestone-" + role}
    args = [role, "--run-id", run_id]
    if peer_ip is not None:
        args += ["--peer-ip", private_peer(peer_ip), "--duration", "840"]
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"namespace": namespace, "name": "ubuntu-" + role, "labels": labels},
        "spec": {
            "runtimeClassName": "gvisor",
            "nodeSelector": {"agentpool": "workloads"},
            "automountServiceAccountToken": False,
            "restartPolicy": "Never",
            "activeDeadlineSeconds": 1500,
            "dnsConfig": {"options": [{"name": "ndots", "value": "1"}]},
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 10000,
                "runAsGroup": 10000,
                "fsGroup": 10000,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "ubuntu",
                    "image": image,
                    "args": args,
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                    "resources": {
                        "requests": {"cpu": "50m", "memory": "128Mi"},
                        "limits": {"cpu": "500m", "memory": "256Mi"},
                    },
                    "volumeMounts": [{"name": "temporary", "mountPath": "/tmp"}],
                }
            ],
            "volumes": [{"name": "temporary", "emptyDir": {"sizeLimit": "32Mi"}}],
        },
    }
    if peer_ip is not None:
        return [pod]
    documents: list[dict[str, Any]] = [
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": namespace,
                "labels": {
                    "straightjacket.dev/milestone": run_id,
                    "pod-security.kubernetes.io/enforce": "restricted",
                },
            },
        },
        pod,
    ]
    for own, direction, other, field in (
        ("client", "egress", "peer", "to"),
        ("peer", "ingress", "client", "from"),
    ):
        documents.append(
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {
                    "namespace": namespace,
                    "name": "milestone-" + direction,
                    "labels": {"straightjacket.dev/milestone": run_id},
                },
                "spec": {
                    "podSelector": {
                        "matchLabels": {
                            "straightjacket.dev/milestone": run_id,
                            "app": "milestone-" + own,
                        }
                    },
                    "policyTypes": [direction.capitalize()],
                    direction: [
                        {
                            field: [
                                {
                                    "podSelector": {
                                        "matchLabels": {
                                            "straightjacket.dev/milestone": run_id,
                                            "app": "milestone-" + other,
                                        }
                                    }
                                }
                            ],
                            "ports": [{"port": 8080, "protocol": "TCP"}],
                        }
                    ],
                },
            }
        )
    documents.append(
        {
            "apiVersion": "cilium.io/v2",
            "kind": "CiliumNetworkPolicy",
            "metadata": {
                "namespace": namespace,
                "name": "milestone-origin-dns",
                "labels": {"straightjacket.dev/milestone": run_id},
            },
            "spec": {
                "endpointSelector": {
                    "matchLabels": {
                        "k8s:straightjacket.dev/milestone": run_id,
                        "k8s:app": "milestone-client",
                    }
                },
                "egress": [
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
                                "rules": {"dns": [{"matchName": ORIGIN}]},
                            }
                        ],
                    }
                ],
            },
        }
    )
    return documents


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--peer-ip")
    args = parser.parse_args()
    print(
        yaml.safe_dump_all(
            manifests(
                args.namespace,
                args.image,
                args.run_id,
                peer_ip=args.peer_ip,
            )
        )
    )


if __name__ == "__main__":
    main()
