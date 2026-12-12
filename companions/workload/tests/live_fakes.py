import asyncio
import base64
import copy
import json
import secrets
import struct
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import yaml
from conftest import REPOSITORY
from straightjacket_profiles.namespaces import historical_namespace_scope
from straightjacket_telemetry.guest_protocol import Syscall
from straightjacket_telemetry.policy import CapturePolicy

from straightjacket_companion.live import Live
from straightjacket_companion.namespace_scope import SCOPE_APIS, reservation_documents
from straightjacket_companion.processes import OperationError, Processes
from straightjacket_companion.profile_loader import APIS, RECORD_NAME, RECORD_PATH
from straightjacket_companion.redaction import CONFIG, DAEMONSET
from straightjacket_companion.tools import BINARIES, Tools

SUBSCRIPTIONS = ("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222")
RESOURCE_PREFIX = f"/subscriptions/{SUBSCRIPTIONS[0]}/resourceGroups/lab-rg/providers"
AKS_ID = RESOURCE_PREFIX + "/Microsoft.ContainerService/managedClusters/demo"
WORKSPACE_ID = RESOURCE_PREFIX + "/Microsoft.OperationalInsights/workspaces/test-monitoring"
DCR_ID = RESOURCE_PREFIX + "/Microsoft.Insights/dataCollectionRules/runtime"


def installed_namespace_scope(mode: str = "disabled") -> dict[str, list[dict[str, Any]]]:
    result: dict[str, list[dict[str, Any]]] = {
        f"/apis/{version}/{resource}": [] for version, resource in SCOPE_APIS.values()
    }
    documents = [
        yaml.safe_load((REPOSITORY / f"assets/policies/kyverno/{name}.yaml").read_text())
        for name in ("gvisor-backstop", "gvisor-backstop-binding")
    ]
    if mode == "legacy":
        documents = [historical_namespace_scope(document) for document in documents]
    else:
        documents.extend(reservation_documents(REPOSITORY, enabled=mode == "enabled"))
    for document in documents:
        document["metadata"].update(
            uid=document["metadata"]["name"] + "-scope-uid", resourceVersion="10"
        )
        version, resource = SCOPE_APIS[document["kind"]]
        result[f"/apis/{version}/{resource}"].append(document)
    return result


def node_value(name: str, pool: str) -> dict[str, Any]:
    return {
        "kind": "Node",
        "metadata": {
            "name": name,
            "uid": name + "-uid",
            "resourceVersion": "10",
            "labels": {
                "agentpool": pool,
                "node.kubernetes.io/instance-type": "Standard_D2s_v4",
                **(
                    {"straightjacket.dev.node-restriction.kubernetes.io/gvisor-ready": "true"}
                    if pool == "workloads"
                    else {}
                ),
            },
        },
        "status": {
            "conditions": [{"type": "Ready", "status": "True"}],
            "allocatable": {"cpu": "2", "memory": "6Gi"},
        },
    }


def pod_value(name: str, container: str, namespace: str = "workloads") -> dict[str, Any]:
    return {
        "kind": "Pod",
        "metadata": {
            "name": name,
            "uid": name + "-uid",
            "namespace": namespace,
            "resourceVersion": "10",
        },
        "spec": {
            "containers": [
                {
                    "name": container,
                    "image": "example.invalid/app@sha256:fixture",
                    "env": [{"name": "TOKEN", "value": "fixture-sensitive-env"}],
                }
            ],
            "initContainers": [{"name": "prepare", "image": "example.invalid/init:fixture"}],
            "runtimeClassName": "gvisor",
            "nodeName": "workload-one",
        },
        "status": {
            "phase": "Running",
            "containerStatuses": [
                {
                    "name": container,
                    "restartCount": 0,
                    "ready": True,
                    "state": {"running": {}},
                    "containerID": "containerd://" + "a" * 64,
                }
            ],
            "initContainerStatuses": [
                {
                    "name": "prepare",
                    "ready": False,
                    "restartCount": 1,
                    "state": {"terminated": {"exitCode": 0, "reason": "Completed"}},
                }
            ],
        },
    }


class FakeProcesses(Processes):
    def __init__(self, directory: Path) -> None:
        super().__init__()
        self.directory = directory
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.following: set[str] = set()
        self.closed: list[str] = []
        self.cluster_uid = "synthetic-cluster-uid"
        self.server = "https://synthetic-cluster.invalid"
        self.aks_fqdn: str | None = "synthetic-cluster.invalid"
        self.aks_private_fqdn: str | None = None
        self.watch_expired = False
        self.fail_subscription = False
        self.empty_subscriptions: set[str] = set()
        self.cluster_names = dict.fromkeys(SUBSCRIPTIONS, "demo")
        self.aks_power_state: str | None = "Running"
        self.aks_provisioning_state: str | None = "Succeeded"
        self.fail_rollout = False
        self.fail_daemon_patch = False
        self.fail_import = False
        self.fail_context_names = False
        self.monitoring_mode = "off"
        self.certificate_vault_id: str | None = None
        self.identity_delay = 0.0
        self.identity_active = False
        self.connection_failure = False
        self.azure_status_delay = 0.0
        self.discovery_delay = 0.0
        self.azure_status_active = False
        self.network_policies: list[dict[str, Any]] = []
        self.profile_policies: dict[str, list[dict[str, Any]]] | None = None
        self.scope_policies = installed_namespace_scope()
        self.profile_read_failure = ""
        self.profile_dry_run_failure = False
        self.profile_fail_after: int | None = None
        self.profile_writes = 0
        self.profile_record: dict[str, Any] | None = None
        self.inspection_configuration: dict[str, Any] | None = None
        self.inspection_issuer: dict[str, Any] | None = None
        self.inspection_certificates: list[dict[str, Any]] = []
        self.inspection_fail_creation = False
        self.inspection_drift_after_create = False
        self.profile_events: list[str] = []
        self.profile_record_failure = False
        self.policy_dry_runs = 0
        self.toolbox_dry_runs = 0
        self.toolbox_failure = False
        self.empty_workloads = False
        self.namespace_names = ["workloads", "kube-system", "kyverno"]
        self.namespace_dry_runs = 0
        self.namespace_failure = False
        self.namespace_downgrade = False
        self.created_namespaces: dict[str, dict[str, Any]] = {}
        self.namespace_uid = "workload-namespace-uid"
        self.created_pods: dict[tuple[str, str], dict[str, Any]] = {}
        self.created_bundle_resources: list[dict[str, Any]] = []
        self.bundle_fail_after: int | None = None
        self.credential_resources: dict[str, dict[str, Any]] = {}
        self.credential_fail_after: int | None = None
        self.credential_gateway_ready = True
        self.snapshot_blobs: list[dict[str, Any]] = []
        self.snapshot_page_size = 200
        self.guest_profile = "detailed"
        self.telemetry_policy = CapturePolicy(
            yaml.safe_load((REPOSITORY / "assets/runtime/telemetry-policy.yaml").read_text())
        )
        self.guest_dropped = 0
        self.telemetry_sessions: dict[tuple[str, str], dict[str, Any]] = {}
        self.telemetry_members: dict[str, dict[str, Any]] = {}
        self.telemetry_records: dict[str, list[dict[str, Any]]] = {}
        self.config = {
            "metadata": {"uid": "config-uid", "resourceVersion": "10"},
            "data": {"hubble-redact-enabled": "false", "unrelated-setting": "preserve"},
        }
        self.daemon = {
            "metadata": {"uid": "daemon-uid", "resourceVersion": "20", "generation": 1},
            "spec": {"template": {"metadata": {"annotations": {"unrelated": "preserve"}}}},
            "status": {
                "observedGeneration": 1,
                "desiredNumberScheduled": 2,
                "updatedNumberScheduled": 2,
                "numberReady": 2,
                "numberAvailable": 2,
            },
        }
        self.sandbox_daemon = {
            "metadata": {
                "uid": "sandbox-daemon-uid",
                "resourceVersion": "4",
                "generation": 1,
            },
            "spec": {
                "template": {
                    "spec": {
                        "containers": [
                            {
                                "name": "controller",
                                "env": [
                                    {
                                        "name": "SNAPSHOT_STORAGE_ENDPOINT",
                                        "value": "https://ownedstorage.blob.core.windows.net",
                                    },
                                    {
                                        "name": "SNAPSHOT_STORAGE_CONTAINER",
                                        "value": "sandbox-snapshots",
                                    },
                                    {
                                        "name": "SNAPSHOT_STORAGE_SUBSCRIPTION",
                                        "value": SUBSCRIPTIONS[0],
                                    },
                                ],
                            }
                        ]
                    }
                }
            },
            "status": {
                "observedGeneration": 1,
                "desiredNumberScheduled": 1,
                "updatedNumberScheduled": 1,
                "numberReady": 1,
                "numberAvailable": 1,
            },
        }
        self.sandbox_operations: list[dict[str, Any]] = []
        self.snapshot_read_failure = False

    @staticmethod
    def page(items: list[dict[str, Any]]) -> dict[str, Any]:
        return {"items": items, "metadata": {"resourceVersion": "10"}}

    def resource(self, raw: str) -> dict[str, Any]:
        path, query = urlsplit(raw).path, parse_qs(urlsplit(raw).query)
        if path == CONFIG:
            return copy.deepcopy(self.config)
        if path == DAEMONSET:
            return copy.deepcopy(self.daemon)
        if path == RECORD_PATH:
            items = [item for item in (self.profile_record, self.inspection_configuration) if item]
            selector = query.get("fieldSelector", [])
            if selector:
                items = [
                    item
                    for item in items
                    if selector == ["metadata.name=" + item["metadata"]["name"]]
                ]
            return self.page(copy.deepcopy(items))
        if (
            path == "/apis/cert-manager.io/v1/namespaces/straightjacket-system/issuers/"
            "straightjacket-inspection"
        ):
            if self.inspection_issuer is None:
                raise OperationError("Synthetic inspection issuer not found.", 404)
            return copy.deepcopy(self.inspection_issuer)
        if path == "/apis/cert-manager.io/v1/namespaces/straightjacket-system/certificates":
            return self.page(copy.deepcopy(self.inspection_certificates))
        if self.profile_policies is not None and path in self.profile_policies:
            if self.profile_read_failure and self.profile_read_failure in path:
                raise OperationError("Synthetic policy inventory permission denied.")
            return self.page(copy.deepcopy(self.profile_policies[path]))
        if path in self.scope_policies:
            return self.page(copy.deepcopy(self.scope_policies[path]))
        if path == "/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/gvisor-installer":
            return {"metadata": {"uid": "installer-daemon-uid"}}
        if path == (
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/"
            "sandboxoperations.sandbox.straightjacket.dev"
        ):
            return {"metadata": {"uid": "sandbox-crd-uid", "resourceVersion": "3"}}
        if path == "/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/sandbox-controller":
            return copy.deepcopy(self.sandbox_daemon)
        if path == ("/apis/apps/v1/namespaces/straightjacket-system/deployments/envoy-gateway"):
            if not self.credential_gateway_ready:
                raise OperationError("Synthetic Envoy Gateway is unavailable.", 404)
            return {
                "metadata": {"uid": "envoy-gateway-deployment", "resourceVersion": "10"},
                "status": {"readyReplicas": 1, "unavailableReplicas": 0},
            }
        if path == (
            "/apis/gateway.networking.k8s.io/v1/namespaces/straightjacket-system/"
            "gateways/credential-gateway"
        ):
            if not self.credential_gateway_ready:
                raise OperationError("Synthetic Gateway is unavailable.", 404)
            return {
                "metadata": {
                    "uid": "credential-gateway-uid",
                    "resourceVersion": "10",
                    "name": "credential-gateway",
                },
                "status": {
                    "conditions": [
                        {"type": "Accepted", "status": "True"},
                        {"type": "Programmed", "status": "True"},
                    ]
                },
            }
        if path == "/api/v1/namespaces/straightjacket-system/services/credential-gateway":
            if not self.credential_gateway_ready:
                raise OperationError("Synthetic alias Service is unavailable.", 404)
            return {
                "metadata": {
                    "uid": "credential-gateway-service",
                    "resourceVersion": "10",
                }
            }
        if path in self.credential_resources:
            return copy.deepcopy(self.credential_resources[path])
        if (
            "/apis/gateway.envoyproxy.io/v1alpha1/" in path
            or path.startswith(
                "/apis/gateway.networking.k8s.io/v1/namespaces/straightjacket-system/httproutes/"
            )
            or path.startswith(
                "/apis/cilium.io/v2/namespaces/straightjacket-system/ciliumnetworkpolicies/"
            )
            or path.startswith("/apis/cilium.io/v2/namespaces/swarm-example/ciliumnetworkpolicies/")
        ):
            raise OperationError("Synthetic credential route resource is absent.", 404)
        if path == "/api/v1/namespaces/kube-system":
            return {"metadata": {"uid": self.cluster_uid}}
        if path.startswith("/api/v1/namespaces/") and path.count("/") == 4:
            if name := path.rsplit("/", 1)[-1]:
                if name in self.created_namespaces:
                    return copy.deepcopy(self.created_namespaces[name])
            return {
                "metadata": {
                    "name": path.rsplit("/", 1)[-1],
                    "uid": self.namespace_uid,
                    "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
                }
            }
        if path == "/apis/cilium.io/v2/ciliumnetworkpolicies":
            return self.page(
                copy.deepcopy(
                    self.network_policies
                    + [
                        item
                        for item in self.credential_resources.values()
                        if item["kind"] == "CiliumNetworkPolicy"
                    ]
                )
            )
        if path == "/api/v1/nodes":
            return self.page(
                [node_value("system-one", "system"), node_value("workload-one", "workloads")]
            )
        if path == "/api/v1/namespaces":
            return self.page(
                [
                    {
                        "metadata": {
                            "name": name,
                            "uid": name + "-namespace-uid",
                            "resourceVersion": "10",
                            "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
                        }
                    }
                    for name in self.namespace_names
                ]
            )
        if path == (
            "/apis/secrets-store.csi.x-k8s.io/v1/namespaces/straightjacket-system/"
            "secretproviderclasses/proxy-pki"
        ):
            return {
                "spec": {
                    "provider": "azure",
                    "parameters": {"keyvaultName": "lab-vault"},
                    "secretObjects": [
                        {"secretName": "lab-root-ca"},
                        {"secretName": "lab-proxy-tls"},
                    ],
                }
            }
        if path == "/apis/apps/v1/namespaces/kube-system/daemonsets":
            return self.page(
                [
                    {
                        "metadata": {"name": "ama-logs"},
                        "status": {"desiredNumberScheduled": 2, "numberReady": 2},
                    }
                ]
                if self.monitoring_mode == "runtime"
                else []
            )
        if path.endswith("/pods"):
            if "sandbox-controller" in str(query):
                pod = pod_value("sandbox-controller-one", "controller", "straightjacket-runtime")
                pod["metadata"]["ownerReferences"] = [{"uid": "sandbox-daemon-uid"}]
                pod["status"]["conditions"] = [{"type": "Ready", "status": "True"}]
                return self.page([pod])
            if "gvisor-installer" in str(query):
                pod = pod_value("gvisor-installer-one", "installer", "straightjacket-runtime")
                pod["metadata"]["ownerReferences"] = [
                    {"uid": "installer-daemon-uid", "kind": "DaemonSet"}
                ]
                return self.page([pod])
            if "tetragon" in str(query):
                return self.page([pod_value("tetragon-one", "export-stdout", "kube-system")])
            if "admission-controller" in str(query):
                return self.page([pod_value("admission-one", "kyverno", "kyverno")])
            namespace = path.split("/")[4] if path != "/api/v1/pods" else "workloads"
            pods = (
                [] if self.empty_workloads else [pod_value("demo-pod", "app", namespace)]
            ) + list(self.created_pods.values())
            if path != "/api/v1/pods":
                pods = [pod for pod in pods if pod["metadata"]["namespace"] == path.split("/")[4]]
            if "fieldSelector" in query:
                name = query["fieldSelector"][0].removeprefix("metadata.name=")
                pods = [pod for pod in pods if pod["metadata"]["name"] == name]
            return self.page(copy.deepcopy(pods))
        if path.endswith("/sandboxoperations"):
            namespace = path.split("/")[5] if "/namespaces/" in path else None
            return self.page(
                [
                    copy.deepcopy(value)
                    for value in self.sandbox_operations
                    if namespace is None or value["metadata"]["namespace"] == namespace
                ]
            )
        if "/sandboxoperations/" in path:
            name = path.rsplit("/", 1)[-1]
            operation = next(
                (item for item in self.sandbox_operations if item["metadata"]["name"] == name),
                None,
            )
            if operation is None:
                raise OperationError("Synthetic sandbox operation not found.", 404)
            return copy.deepcopy(operation)
        if "/pods/" in path:
            if value := self.created_pods.get((path.split("/")[4], path.rsplit("/", 1)[-1])):
                return copy.deepcopy(value)
            return pod_value(path.rsplit("/", 1)[-1], "app", path.split("/")[4])
        if "policies" in path or "policybindings" in path:
            kind = {
                "mutatingpolicies": "MutatingPolicy",
                "validatingpolicies": "ValidatingPolicy",
                "generatingpolicies": "GeneratingPolicy",
                "validatingadmissionpolicies": "ValidatingAdmissionPolicy",
                "validatingadmissionpolicybindings": "ValidatingAdmissionPolicyBinding",
            }.get(path.rsplit("/", 1)[-1])
            if kind is None:
                raise OperationError("Synthetic policy API resource is unavailable.", 404)
            page = self.page(
                [
                    {
                        "metadata": {
                            "name": path.rsplit("/", 1)[-1],
                            "uid": path,
                            "resourceVersion": "10",
                            "generation": 1,
                        },
                        "spec": {"validationActions": ["Deny"]},
                        "status": {"conditions": [{"type": "Ready", "status": "True"}]},
                    }
                ]
            )
            return {**page, "kind": kind + "List"}
        if path.endswith("/events"):
            return self.page(
                [
                    {
                        "metadata": {
                            "namespace": "workloads",
                            "name": "event-one",
                            "resourceVersion": "10",
                        },
                        "reason": "Started",
                        "type": "Normal",
                        "message": "Synthetic container started",
                        "count": 1,
                        "involvedObject": {"kind": "Pod", "name": "demo-pod"},
                    }
                ]
            )
        if path == "/apis/metrics.k8s.io/v1beta1/nodes":
            return self.page(
                [
                    {
                        "metadata": {"name": "workload-one"},
                        "timestamp": "2026-01-01T00:00:00Z",
                        "window": "30s",
                        "usage": {"cpu": "25m", "memory": "100Mi"},
                    }
                ]
            )
        if path in {f"/apis/{version}/{resource}" for version, resource in APIS.values()}:
            raise OperationError("Synthetic policy API resource is unavailable.", 404)
        raise AssertionError("Unexpected test API path: " + raw)

    async def capture(self, argv: list[str], **kwargs: Any) -> bytes:
        self.calls.append((argv, kwargs))
        if "/installer/telemetry_client.py" in argv:
            return self.telemetry_control(json.loads(argv[-1]))
        if Path(argv[0]).name == "az":
            if argv[1:3] == ["storage", "blob"]:
                if "list" in argv:
                    if self.snapshot_read_failure:
                        raise OperationError("Synthetic Blob list denied.", 403)
                    prefix = argv[argv.index("--prefix") + 1]
                    offset = next(
                        (
                            int(arg.removeprefix("--marker=next-"))
                            for arg in argv
                            if arg.startswith("--marker=next-")
                        ),
                        0,
                    )
                    blobs = [
                        blob for blob in self.snapshot_blobs if blob["name"].startswith(prefix)
                    ]
                    page = blobs[offset : offset + self.snapshot_page_size]
                    if offset + len(page) < len(blobs):
                        page = [*page, {"nextMarker": f"next-{offset + len(page)}"}]
                    return json.dumps(page).encode()
                if "show" in argv:
                    if self.snapshot_read_failure:
                        raise OperationError("Synthetic Blob read denied.", 403)
                    return b""
                assert "generate-sas" in argv
                assert argv[argv.index("--permissions") + 1] == "r"
                assert "--as-user" in argv
                return b"sv=synthetic&sig=signed"
            if argv[1] == "rest":
                url = argv[argv.index("--url") + 1]
                if self.monitoring_mode == "unknown":
                    raise OperationError("Synthetic monitoring read denied.")
                if "diagnosticSettings" in url:
                    return json.dumps(
                        {
                            "value": [
                                {
                                    "properties": {
                                        "logs": [{"enabled": True, "category": "AuditEvent"}],
                                        "workspaceId": WORKSPACE_ID,
                                    }
                                }
                            ]
                            if self.monitoring_mode == "platform"
                            else []
                        }
                    ).encode()
                if "dataCollectionRuleAssociations" in url:
                    return json.dumps(
                        {
                            "value": [{"properties": {"dataCollectionRuleId": DCR_ID}}]
                            if self.monitoring_mode == "runtime"
                            else []
                        }
                    ).encode()
                if "dataCollectionRules/runtime" in url:
                    return json.dumps(
                        {
                            "properties": {
                                "destinations": {
                                    "logAnalytics": [
                                        {"name": "workspace", "workspaceResourceId": WORKSPACE_ID}
                                    ]
                                },
                                "dataSources": {
                                    "extensions": [
                                        {
                                            "extensionName": "ContainerInsights",
                                            "streams": ["Microsoft-ContainerLogV2"],
                                        }
                                    ]
                                },
                                "dataFlows": [
                                    {
                                        "streams": ["Microsoft-ContainerLogV2"],
                                        "destinations": ["workspace"],
                                    }
                                ],
                            }
                        }
                    ).encode()
                if "onboardingStates" in url:
                    return b'{"value":[{"name":"default"}]}'
                raise AssertionError(url)
            if argv[1:3] == ["resource", "list"]:
                return b"[]"
            if argv[1:3] == ["keyvault", "show"]:
                subscription = argv[argv.index("--subscription") + 1]
                group = argv[argv.index("--resource-group") + 1]
                name = argv[argv.index("--name") + 1]
                return json.dumps(
                    {
                        "name": name,
                        "id": self.certificate_vault_id
                        or f"/subscriptions/{subscription}/resourceGroups/{group}/providers/"
                        f"Microsoft.KeyVault/vaults/{name}",
                    }
                ).encode()
            if argv[1:3] == ["account", "list"]:
                await asyncio.sleep(self.discovery_delay)
                return json.dumps(
                    [
                        {"id": value, "name": f"Test subscription {i}"}
                        for i, value in enumerate(SUBSCRIPTIONS)
                    ]
                ).encode()
            if argv[1:3] == ["aks", "list"]:
                subscription = argv[argv.index("--subscription") + 1]
                name = self.cluster_names[subscription]
                if self.fail_subscription and subscription == SUBSCRIPTIONS[1]:
                    raise OperationError("Synthetic subscription permission denied.")
                if subscription in self.empty_subscriptions:
                    return b"[]"
                return json.dumps(
                    [
                        {
                            "id": f"/subscriptions/{subscription}/resourceGroups/lab-rg/"
                            f"providers/Microsoft.ContainerService/managedClusters/{name}",
                            "name": name,
                            "resource_group": "lab-rg",
                            "location": "uksouth",
                            "provisioning_state": self.aks_provisioning_state,
                            "power_state": self.aks_power_state,
                            "kubernetes_version": "1.36",
                        }
                    ]
                ).encode()
            if argv[1:3] == ["aks", "get-credentials"]:
                path = Path(argv[argv.index("--file") + 1])
                assert path.is_relative_to(self.directory)
                path.write_text(
                    yaml.safe_dump(
                        {
                            "apiVersion": "v1",
                            "kind": "Config",
                            "clusters": [
                                {
                                    "cluster": {
                                        "server": "https://"
                                        + str(self.aks_private_fqdn or self.aks_fqdn)
                                    }
                                }
                            ],
                        }
                    )
                )
                if self.fail_import:
                    raise OperationError("Synthetic credential import failure.")
                return b""
            if argv[1:3] == ["aks", "show"]:
                if "pools:" in argv[argv.index("--query") + 1]:
                    self.azure_status_active = True
                    try:
                        await asyncio.sleep(self.azure_status_delay)
                    finally:
                        self.azure_status_active = False
                return json.dumps(
                    {
                        "id": f"/subscriptions/{argv[argv.index('--subscription') + 1]}"
                        "/resourceGroups/lab-rg/providers/Microsoft.ContainerService/managedClusters/"
                        + argv[argv.index("--name") + 1],
                        "addons": {"omsagent": {"enabled": self.monitoring_mode == "runtime"}},
                        "monitoring": {},
                        "provisioning_state": self.aks_provisioning_state,
                        "power_state": self.aks_power_state,
                        "fqdn": self.aks_fqdn,
                        "private_fqdn": self.aks_private_fqdn,
                        "pools": [
                            {
                                "name": "workloads",
                                "count": 1,
                                "min": 1,
                                "max": 2,
                                "autoscaling": True,
                                "vm_size": "Standard_D2s_v4",
                                "mode": "User",
                                "state": "Succeeded",
                            }
                        ],
                    }
                ).encode()
            raise AssertionError(argv)
        if argv[1:4] == ["config", "get-contexts", "-o"]:
            if self.fail_context_names:
                raise OperationError("Synthetic unreadable default kubeconfig.")
            return b"straightjacket-dev\nother-local-context\n"
        if "config" in argv and "view" in argv:
            kubeconfig = kwargs.get("env", {}).get("KUBECONFIG")
            server = (
                yaml.safe_load(Path(kubeconfig).read_text())["clusters"][0]["cluster"]["server"]
                if kubeconfig
                else self.server
            )
            return (server + "\nfalse").encode()
        if "secret" in argv:
            assert argv[-1] == "jsonpath={.metadata.uid}"
            return b"public-metadata-only"
        if "-f" in argv and ("create" in argv or "replace" in argv):
            document = json.loads(Path(argv[argv.index("-f") + 1]).read_text())
            labels = document.get("metadata", {}).get("labels", {})
            if (
                labels.get("straightjacket.dev/managed-by") == "companion"
                and labels.get("straightjacket.dev/credential-route") == "default"
            ):
                if "--dry-run=server" in argv:
                    return json.dumps(document).encode()
                if self.credential_fail_after == len(self.credential_resources):
                    raise OperationError("Synthetic credential route write failed.", 409)
                path = {
                    "Backend": "/apis/gateway.envoyproxy.io/v1alpha1",
                    "HTTPRouteFilter": "/apis/gateway.envoyproxy.io/v1alpha1",
                    "HTTPRoute": "/apis/gateway.networking.k8s.io/v1",
                    "CiliumNetworkPolicy": "/apis/cilium.io/v2",
                }[document["kind"]]
                resource = {
                    "Backend": "backends",
                    "HTTPRouteFilter": "httproutefilters",
                    "HTTPRoute": "httproutes",
                    "CiliumNetworkPolicy": "ciliumnetworkpolicies",
                }[document["kind"]]
                key = (
                    f"{path}/namespaces/{document['metadata']['namespace']}/{resource}/"
                    + document["metadata"]["name"]
                )
                metadata = document["metadata"]
                metadata["uid"] = metadata.get("uid", metadata["name"] + "-uid")
                metadata["resourceVersion"] = str(int(metadata.get("resourceVersion", "0")) + 1)
                self.credential_resources[key] = document
                return json.dumps(document).encode()
            if document["kind"] in (
                "Service",
                "CiliumNetworkPolicy",
            ) and "straightjacket.dev/library-bundle" in document.get("metadata", {}).get(
                "labels", {}
            ):
                if "--dry-run=server" in argv:
                    return json.dumps(document).encode()
                if self.bundle_fail_after == len(self.created_bundle_resources):
                    raise OperationError("Synthetic bundle resource failure.", 409)
                document["metadata"]["uid"] = document["metadata"]["name"] + "-uid"
                self.created_bundle_resources.append(document)
                return json.dumps(document).encode()
            if document["kind"] == "SandboxOperation":
                if "--dry-run=server" in argv:
                    document["metadata"]["uid"] = "dry-run-operation-uid"
                    return json.dumps(document).encode()
                metadata = document["metadata"]
                metadata["uid"] = metadata["name"] + "-uid"
                metadata["resourceVersion"] = "1"
                now = datetime.now(UTC)
                metadata["creationTimestamp"] = now.isoformat()
                action = document["spec"]["action"]
                result: dict[str, Any] = {}
                if action == "snapshot":
                    self.snapshot_blobs.append(
                        {
                            "name": "/".join(
                                [
                                    self.cluster_uid,
                                    metadata["namespace"],
                                    document["spec"]["podUID"],
                                    metadata["uid"],
                                    "manifest.json",
                                ]
                            ),
                            "properties": {"lastModified": now.isoformat()},
                        }
                    )
                    result = {
                        "snapshot": {
                            "artifact": {
                                "endpoint": "https://ownedstorage.blob.core.windows.net",
                                "container": "sandbox-snapshots",
                                "prefix": "/".join(
                                    [
                                        self.cluster_uid,
                                        metadata["namespace"],
                                        document["spec"]["podUID"],
                                        metadata["uid"],
                                    ]
                                ),
                                "files": [
                                    {"name": "checkpoint.img"},
                                    {"name": "pages.img"},
                                    {"name": "pages_meta.img"},
                                ],
                            }
                        }
                    }
                document["status"] = {
                    "phase": "Succeeded",
                    "completedAt": "2026-11-20T17:00:01Z",
                    "result": result,
                    "nodeName": "workload-one",
                    "sandboxID": "b" * 64,
                    "runtime": {
                        "podUID": document["spec"]["podUID"],
                        "nodeName": "workload-one",
                        "sandboxID": "b" * 64,
                        "state": "paused" if action == "pause" else "running",
                        "observedAt": now.isoformat(),
                    },
                }
                self.sandbox_operations.append(document)
                return json.dumps(document).encode()
            if document["kind"] == "Certificate":
                if "--dry-run=server" in argv:
                    return json.dumps(document).encode()
                if self.inspection_fail_creation:
                    raise OperationError("Synthetic certificate creation failure.", 409)
                document["metadata"].update(
                    uid=document["metadata"]["name"] + "-uid", resourceVersion="1", generation=1
                )
                document["status"] = {
                    "conditions": [{"type": "Ready", "status": "True", "observedGeneration": 1}],
                    "notAfter": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
                }
                self.inspection_certificates.append(document)
                self.profile_events.append("certificate")
                if self.inspection_drift_after_create and self.profile_policies:
                    first = next(values[0] for values in self.profile_policies.values() if values)
                    first["metadata"]["resourceVersion"] = "changed-during-issuance"
                return json.dumps(document).encode()
            if document["kind"] == "ConfigMap" and document["metadata"]["name"] == RECORD_NAME:
                if "--dry-run=server" in argv:
                    return json.dumps(document).encode()
                if self.profile_record_failure:
                    raise OperationError("Synthetic profile record write failure.", 409)
                metadata = document["metadata"]
                if self.profile_record:
                    assert "replace" in argv
                    assert (
                        metadata["resourceVersion"]
                        == self.profile_record["metadata"]["resourceVersion"]
                    )
                else:
                    assert "create" in argv
                metadata["uid"] = metadata.get("uid", "profile-record-uid")
                metadata["resourceVersion"] = str(int(metadata.get("resourceVersion", "0")) + 1)
                self.profile_record = document
                return json.dumps(document).encode()
            if self.profile_policies is not None and document["kind"] in APIS:
                version, resource = APIS[document["kind"]]
                values = self.profile_policies[f"/apis/{version}/{resource}"]
                metadata = document["metadata"]
                old = next(
                    (
                        item
                        for item in values
                        if item["metadata"]["name"] == metadata["name"]
                        and item["metadata"].get("namespace") == metadata.get("namespace")
                    ),
                    None,
                )
                if "--dry-run=server" in argv:
                    self.policy_dry_runs += 1
                    if self.profile_dry_run_failure:
                        raise OperationError("Synthetic profile admission dry-run denied.", 409)
                    return json.dumps(document).encode()
                if self.profile_fail_after == self.profile_writes:
                    raise OperationError("Synthetic profile write failure.", 409)
                if old:
                    assert "replace" in argv
                    assert old["metadata"]["resourceVersion"] == metadata["resourceVersion"]
                    values.remove(old)
                else:
                    assert "create" in argv
                metadata["uid"] = metadata.get("uid", metadata["name"] + "-uid")
                metadata["resourceVersion"] = str(int(metadata.get("resourceVersion", "0")) + 1)
                values.append(document)
                self.profile_writes += 1
                self.profile_events.append("policy")
                return json.dumps(document).encode()
            if document["kind"] == "Namespace":
                name = document["metadata"]["name"]
                if self.namespace_failure:
                    raise OperationError("Synthetic namespace permission denied.", 403)
                if name in self.namespace_names:
                    raise OperationError("AlreadyExists", 409)
                if self.namespace_downgrade:
                    document["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] = (
                        "privileged"
                    )
                if "--dry-run=server" in argv:
                    self.namespace_dry_runs += 1
                    return json.dumps(document).encode()
                document["metadata"]["uid"] = name + "-namespace-uid"
                self.created_namespaces[name] = document
                self.namespace_names.append(name)
                return json.dumps(document).encode()
            if document["kind"] == "Pod":
                if self.toolbox_failure:
                    raise OperationError("Synthetic toolbox admission denied.", 409)
                metadata = document["metadata"]
                if "generateName" in metadata and "name" not in metadata:
                    suffix = (
                        "dry01"
                        if "--dry-run=server" in argv
                        else f"{len(self.created_pods) + 1:05d}"
                    )
                    metadata["name"] = metadata["generateName"] + suffix
                if "--dry-run=server" in argv:
                    self.toolbox_dry_runs += 1
                    return json.dumps(document).encode()
                key = (metadata["namespace"], metadata["name"])
                if key in self.created_pods:
                    raise OperationError("AlreadyExists", 409)
                metadata["uid"] = metadata["name"] + "-uid"
                document["spec"]["nodeName"] = "workload-one"
                document["status"] = pod_value(
                    metadata["name"], document["spec"]["containers"][0]["name"]
                )["status"]
                self.created_pods[key] = document
                return json.dumps(document).encode()
            if "--dry-run=server" in argv:
                self.policy_dry_runs += 1
                return b"dry-run"
            metadata = document["metadata"]
            matching = next(
                (
                    item
                    for item in self.network_policies
                    if item["metadata"]["namespace"] == metadata["namespace"]
                    and item["metadata"]["name"] == metadata["name"]
                ),
                None,
            )
            if matching:
                assert metadata["resourceVersion"] == matching["metadata"]["resourceVersion"]
                self.network_policies.remove(matching)
            metadata["uid"] = metadata.get("uid", metadata["name"] + "-uid")
            metadata["resourceVersion"] = str(int(metadata.get("resourceVersion", "0")) + 1)
            self.network_policies.append(document)
            return b"written"
        if "patch" in argv:
            if "daemonset" in argv and self.fail_daemon_patch:
                raise OperationError("Synthetic DaemonSet update conflict.", 409)
            target = self.config if "configmap" in argv else self.daemon
            patches = json.loads(next(arg[8:] for arg in argv if arg.startswith("--patch=")))
            for patch in patches:
                parts = [
                    piece.replace("~1", "/").replace("~0", "~")
                    for piece in patch["path"].split("/")[1:]
                ]
                parent = target
                for part in parts[:-1]:
                    parent = parent[part]
                if patch["op"] == "test":
                    if parent.get(parts[-1]) != patch["value"]:
                        raise OperationError("Synthetic resource-version conflict.", 409)
                elif patch["op"] == "remove":
                    del parent[parts[-1]]
                else:
                    parent[parts[-1]] = patch["value"]
            target["metadata"]["resourceVersion"] = str(
                int(target["metadata"]["resourceVersion"]) + 1
            )
            return b"patched"
        if "rollout" in argv:
            if self.fail_rollout:
                raise OperationError("Synthetic rollout timeout.")
            return b"successfully rolled out"
        if "logs" in argv:
            return b"2026-01-01T00:00:00Z synthetic recent container log\n"
        raw = next((arg[6:] for arg in argv if arg.startswith("--raw=")), None)
        if raw:
            if "delete" in argv and self.profile_policies is not None:
                path = urlsplit(raw).path
                name = path.rsplit("/", 1)[-1]
                resource = path.rsplit("/", 2)[-2]
                namespace = path.split("/")[5] if "/namespaces/" in path else None
                values = next(
                    values
                    for key, values in self.profile_policies.items()
                    if key.endswith("/" + resource)
                )
                old = next(
                    item
                    for item in values
                    if item["metadata"]["name"] == name
                    and item["metadata"].get("namespace") == namespace
                )
                options = json.loads(Path(argv[argv.index("-f") + 1]).read_text())
                assert options["preconditions"] == {
                    key: old["metadata"][key] for key in ("uid", "resourceVersion")
                }
                if not parse_qs(urlsplit(raw).query).get("dryRun"):
                    values.remove(old)
                return b'{"status":"Success"}'
            if raw == "/api/v1/namespaces/kube-system":
                if self.connection_failure:
                    raise OperationError("Synthetic stale API endpoint: no such host.")
                self.identity_active = True
                try:
                    await asyncio.sleep(self.identity_delay)
                finally:
                    self.identity_active = False
            return json.dumps(self.resource(raw)).encode()
        raise AssertionError(argv)

    @staticmethod
    def telemetry_response(result: dict[str, Any]) -> bytes:
        return json.dumps(
            {
                "schema_version": 1,
                "epoch": "c" * 24,
                "ok": True,
                "result": result,
            }
        ).encode()

    def telemetry_control(self, value: dict[str, Any]) -> bytes:
        operation = value["operation"]
        if operation == "describe":
            return self.telemetry_response(
                {"scope": "sandbox", "capture_policy": "native-seccheck-v1"}
            )
        member = value["member"]
        if operation == "policy":
            return self.telemetry_response(
                {
                    "installed": self.telemetry_policy.summary(),
                    "trace_session": self.telemetry_policy.document["trace_session"],
                    "active": self.telemetry_sessions.get((value["pod_uid"], "activity")),
                }
            )
        if operation == "open":
            assert "profile" not in value
            if value["source"] == "activity":
                assert value["policy_revision"] == self.telemetry_policy.revision
            key = (value["pod_uid"], value["source"])
            session = self.telemetry_sessions.get(key)
            if session is None or session["phase"] == "stopped":
                attachment = {
                    "schema_version": 1,
                    "kind": "runtime" if value["source"] == "runtime" else "capture",
                    "sandbox": "b" * 64,
                    "profile": self.telemetry_policy.profile,
                    "policy_revision": self.telemetry_policy.revision,
                }
                session = {
                    "session_id": secrets.token_hex(12),
                    "sandbox": "b" * 64,
                    "source": value["source"],
                    "scope": "sandbox",
                    "phase": "active",
                    "revision": 0,
                    "profile": self.telemetry_policy.profile
                    if value["source"] == "activity"
                    else None,
                    "policy": self.telemetry_policy.summary()
                    if value["source"] == "activity"
                    else None,
                    "members": 0,
                    "sequence": 0,
                    "evicted": 0,
                    "pending": None,
                    "error": None,
                    "attachment": attachment,
                    "last_requested_level": None,
                }
                self.telemetry_sessions[key] = session
                self.telemetry_records[session["session_id"]] = []
            session["members"] += 1
            self.telemetry_members[member] = session
            return self.telemetry_response(session)
        session = self.telemetry_members[member]
        if operation in ("profile", "level"):
            if value["revision"] != session["revision"]:
                return json.dumps(
                    {
                        "schema_version": 1,
                        "epoch": "c" * 24,
                        "ok": False,
                        "error": {
                            "code": "conflict",
                            "message": "Synthetic shared control conflict.",
                        },
                    }
                ).encode()
            session["revision"] += 1
            if operation == "profile":
                session["profile"] = self.guest_profile = value["profile"]
                session["attachment"]["profile"] = value["profile"]
            else:
                session["last_requested_level"] = value["level"]
        if operation == "release":
            del self.telemetry_members[member]
            session["members"] -= 1
            session["phase"] = "active" if session["members"] else "stopped"
            return self.telemetry_response(
                {
                    "released": True,
                    "cleanup": ("shared-capture-retained" if session["members"] else "confirmed"),
                }
            )
        return self.telemetry_response(session)

    def telemetry_batch(
        self,
        session: dict[str, Any],
        messages: list[dict[str, Any]],
        after: int,
    ) -> bytes:
        records = self.telemetry_records[session["session_id"]]
        for value in messages:
            session["sequence"] += 1
            records.append(
                {
                    "sequence": session["sequence"],
                    "received_at": "2026-01-01T00:00:00+00:00",
                    "message": {"schema_version": 1, **value},
                }
            )
        return self.telemetry_response(
            {
                "session": session,
                "records": [item for item in records if item["sequence"] > after],
                "skipped": 0,
                "through_sequence": after,
            }
        )

    async def lines(self, argv: list[str], **kwargs: Any) -> AsyncIterator[bytes | None]:
        self.calls.append((argv, kwargs))
        key = " ".join(argv)
        self.following.add(key)
        try:
            if "/installer/telemetry_client.py" in argv:
                options = json.loads(argv[-1])
                session = self.telemetry_members[options["member"]]
                after = options["after"]
                if session["source"] == "runtime":
                    messages = [session["attachment"]]
                    for level in ("debug", "info", "warning"):
                        messages.append(
                            {
                                "kind": "runtime-log",
                                "schema_version": 1,
                                "level": level,
                                "time": "2026-01-01T00:00:00Z",
                                "msg": "Synthetic Sentry " + level,
                            }
                        )
                    messages.append(
                        {
                            "kind": "health",
                            "schema_version": 1,
                            "received": 3,
                            "collector_dropped": 2,
                            "invalid": 1,
                            "oversized": 1,
                        }
                    )
                    messages.append(
                        {
                            "schema_version": 1,
                            "kind": "gap",
                            "message": "Synthetic runtime rotation gap.",
                        }
                    )
                    yield self.telemetry_batch(session, messages, after)
                    await asyncio.Event().wait()
                previous = ""
                while True:
                    if previous != session["profile"]:
                        previous = session["profile"]
                        messages = [
                            {
                                "kind": "capture",
                                "profile": previous,
                                "sandbox": "b" * 64,
                                "policy_revision": self.telemetry_policy.revision,
                            }
                        ]
                        syscall = Syscall(sysno=20, arg1=1, arg2=4096, arg3=1)
                        syscall.context_data.process_name = "sh"
                        syscall.context_data.thread_group_id = 7
                        syscall.context_data.thread_id = 7
                        syscall.context_data.container_id = "a" * 64
                        for phase in ("enter", "exit"):
                            if phase == "exit":
                                syscall.exit.result = 3
                            messages.append(
                                {
                                    "kind": "frame",
                                    "generation": 1,
                                    "data": base64.b64encode(
                                        struct.pack("<HHI", 8, 6, self.guest_dropped)
                                        + syscall.SerializeToString()
                                    ).decode(),
                                }
                            )
                        yield self.telemetry_batch(session, messages, after)
                        after = session["sequence"]
                    await asyncio.sleep(0.02)
            if "install" in argv:
                yield b"Installing reviewed test pins"
                return
            if Path(argv[0]).name == "hubble":
                yield json.dumps({"lost_events": {"num_events_lost": 3}}).encode()
                if "--protocol" in argv:
                    assert argv[argv.index("--protocol") + 1] == "http"
                    for kind, code in (("REQUEST", 0), ("RESPONSE", 200)):
                        yield json.dumps(
                            {
                                "flow": {
                                    "uuid": "inspection-" + kind.lower(),
                                    "node_name": "workload-one",
                                    "verdict": "FORWARDED",
                                    "source": {"namespace": "workloads", "pod_name": "demo-pod"},
                                    "destination": {"identity": 2},
                                    "l4": {"TCP": {"destination_port": 443}},
                                    "Summary": "fixture-sensitive-marker",
                                    "l7": {
                                        "type": kind,
                                        **({"latency_ns": "12340000"} if code else {}),
                                        "http": {
                                            "method": "HEAD",
                                            "code": code,
                                            "protocol": "HTTP/1.1",
                                            "url": "https://fixture-sensitive-marker:secret@example.invalid/private-fixture-sensitive-marker?token=fixture-sensitive-marker",
                                            "headers": [
                                                {
                                                    "key": "Authorization",
                                                    "value": "fixture-sensitive-marker",
                                                }
                                            ],
                                            "body": "fixture-sensitive-marker",
                                        },
                                    },
                                },
                            }
                        ).encode()
                    await asyncio.Event().wait()
                yield json.dumps(
                    {
                        "flow": {
                            "uuid": "flow-one",
                            "verdict": "DROPPED",
                            "source": {"namespace": "workloads", "pod_name": "demo-pod"},
                            "destination": {"namespace": "external", "pod_name": "origin"},
                            "l4": {"TCP": {"destination_port": 443}},
                            "l7": {
                                "http": {
                                    "url": "https://example.invalid/?fixture-sensitive-marker",
                                    "headers": [
                                        {
                                            "key": "Authorization",
                                            "value": "fixture-sensitive-marker",
                                        }
                                    ],
                                }
                            },
                        }
                    }
                ).encode()
            elif "logs" in argv:
                if "export-stdout" in argv:
                    canary = {
                        "node_name": "workload-one",
                        "process_kprobe": {
                            "process": {
                                "binary": "/usr/bin/cat",
                                "pid": 53,
                                "arguments": "fixture-sensitive-marker",
                            },
                            "args": [
                                {"file_arg": {"path": "/etc/containerd/registry-auth.json.bak"}}
                            ],
                            "policy_name": "sj-host-canaries-v1",
                        },
                    }
                    yield b"2026-01-01T00:00:00.000000000Z " + json.dumps(canary).encode()
                    event = {
                        "process_exec": {
                            "process": {
                                "binary": "/usr/bin/demo",
                                "arguments": "fixture-sensitive-marker",
                                "pid": 42,
                                "pod": {"namespace": "workloads", "name": "demo-pod"},
                            }
                        },
                        "node_name": "workload-one",
                    }
                    yield b"2026-01-01T00:00:00.000000001Z " + json.dumps(event).encode()
                else:
                    yield b"2026-01-01T00:00:00.000000001Z hello from the synthetic container"
            else:
                if self.watch_expired:
                    self.watch_expired = False
                    yield b'{"type":"ERROR","object":{"code":410}}'
                    return
                yield b'{"type":"BOOKMARK","object":{"metadata":{"resourceVersion":"11"}}}'
            await asyncio.Event().wait()
        finally:
            self.following.discard(key)
            self.closed.append(key)


class FakeTools(Tools):
    def __init__(self, processes: Processes) -> None:
        super().__init__(REPOSITORY, processes)
        self.missing: set[str] = set()

    async def resolve(self, key: str) -> str:
        if key in self.missing:
            raise OperationError("Synthetic missing managed tool: " + key, 409)
        return "/synthetic/mise/" + BINARIES[key][1]


def fake_live(directory: Path) -> Live:
    processes = FakeProcesses(directory)
    return Live(FakeTools(processes), processes, directory / "live")
