"""One narrowly owned Envoy Gateway credential-injection route."""

import json
import os
import re
import secrets
import tempfile
import time
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from straightjacket_companion.commands import dns_label
from straightjacket_companion.live import Connection, Live
from straightjacket_companion.networking import endpoint_labels
from straightjacket_companion.operations import Job
from straightjacket_companion.processes import OperationError

GATEWAY_NAMESPACE = "straightjacket-system"
GATEWAY_NAME = "credential-gateway"
GATEWAY_PORT = 8080
MANAGED = "straightjacket.dev/managed-by"
ROUTE = "straightjacket.dev/credential-route"
ROUTE_ID = "default"
RESOURCE_PREFIX = "sj-credential-" + ROUTE_ID
ENVOY_DEPLOYMENT = "/apis/apps/v1/namespaces/straightjacket-system/deployments/envoy-gateway"
GATEWAY = (
    "/apis/gateway.networking.k8s.io/v1/namespaces/straightjacket-system/"
    "gateways/credential-gateway"
)
ALIAS_SERVICE = "/api/v1/namespaces/straightjacket-system/services/credential-gateway"
APIS = (
    ("/apis/gateway.envoyproxy.io/v1alpha1", "Backend"),
    ("/apis/gateway.envoyproxy.io/v1alpha1", "HTTPRouteFilter"),
    ("/apis/gateway.networking.k8s.io/v1", "HTTPRoute"),
    ("/apis/cilium.io/v2", "CiliumNetworkPolicy"),
)
Method = Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]


class CredentialRoute(BaseModel):
    model_config = ConfigDict(extra="forbid")
    caller_namespace: str = Field(min_length=1, max_length=63)
    caller_labels: str = Field(min_length=1, max_length=2048)
    upstream_host: str = Field(min_length=1, max_length=253)
    path_prefix: str = Field(default="/v1/", min_length=1, max_length=512)
    methods: list[Method] = Field(default=["POST"], min_length=1, max_length=6)
    secret_name: str = Field(min_length=1, max_length=63)
    header: str = Field(default="Authorization", min_length=1, max_length=64)
    injection_mode: Literal["gateway", "transparent"] = "gateway"
    tls_secret: str = Field(default="lab-proxy-tls", min_length=1, max_length=63)

    @model_validator(mode="after")
    def valid(self) -> "CredentialRoute":
        dns_label(self.caller_namespace, "Caller namespace")
        dns_label(self.secret_name, "Credential Secret")
        dns_label(self.tls_secret, "Inspection TLS Secret")
        if self.secret_name in ("lab-root-ca", "lab-proxy-tls", "lab-origin-trust"):
            raise ValueError("PKI trust/proxy Secrets cannot be reused as application credentials.")
        for label in endpoint_labels(self.caller_labels):
            if label.startswith(("io.cilium.", "io.kubernetes.")):
                raise ValueError("Use application Pod labels, not Cilium/internal labels.")
        if (
            not re.fullmatch(
                r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
                self.upstream_host,
            )
            or len(self.upstream_host) > 253
        ):
            raise ValueError("Use one exact lowercase upstream DNS hostname.")
        if not re.fullmatch(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*", self.path_prefix):
            raise ValueError("Use an absolute HTTP path prefix without a query or fragment.")
        if (
            "?" in self.path_prefix
            or "#" in self.path_prefix
            or ".." in self.path_prefix.split("/")
        ):
            raise ValueError("Path prefixes cannot contain traversal, queries or fragments.")
        if len(set(self.methods)) != len(self.methods):
            raise ValueError("Each allowed HTTP method must be listed once.")
        if not re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", self.header, flags=re.ASCII):
            raise ValueError("Credential header must be one valid RFC token.")
        forbidden = {
            "host",
            "connection",
            "content-length",
            "transfer-encoding",
            "forwarded",
            "x-forwarded-host",
            "x-forwarded-for",
        }
        if self.header.lower() in forbidden:
            raise ValueError("Credential injection cannot overwrite routing or framing headers.")
        return self

    def labels(self) -> dict[str, str]:
        return endpoint_labels(self.caller_labels)

    def identity(self, pod_namespace: bool = False) -> dict[str, str]:
        labels = self.labels()
        if pod_namespace:
            labels["io.kubernetes.pod.namespace"] = self.caller_namespace
        return labels

    def manifests(self) -> list[dict[str, Any]]:
        if self.injection_mode == "transparent":
            raise ValueError(
                "Transparent manifests must come from the independent core CLI review."
            )
        common = {"managed-by": {MANAGED: "companion", ROUTE: ROUTE_ID}}
        labels = self.identity(True)
        workload_selector = self.labels()
        cilium_labels = {"k8s:" + key: value for key, value in labels.items()}
        prefix = RESOURCE_PREFIX
        route_rules = [
            {
                "matches": [
                    {
                        "path": {"type": "PathPrefix", "value": self.path_prefix},
                        "method": method,
                    }
                ],
                "filters": [
                    {
                        "type": "URLRewrite",
                        "urlRewrite": {"hostname": self.upstream_host},
                    },
                    {
                        "type": "ExtensionRef",
                        "extensionRef": {
                            "group": "gateway.envoyproxy.io",
                            "kind": "HTTPRouteFilter",
                            "name": prefix + "-inject",
                        },
                    },
                ],
                "backendRefs": [
                    {
                        "group": "gateway.envoyproxy.io",
                        "kind": "Backend",
                        "name": prefix + "-upstream",
                    }
                ],
            }
            for method in self.methods
        ]
        annotations = {
            "straightjacket.dev/credential-scope": (
                "exact-host-and-path; secret values not represented"
            ),
            "straightjacket.dev/caller-namespace": self.caller_namespace,
        }
        return [
            {
                "apiVersion": "gateway.envoyproxy.io/v1alpha1",
                "kind": "Backend",
                "metadata": {
                    "name": prefix + "-upstream",
                    "namespace": GATEWAY_NAMESPACE,
                    "labels": common["managed-by"],
                    "annotations": annotations,
                },
                "spec": {
                    "endpoints": [{"fqdn": {"hostname": self.upstream_host, "port": 443}}],
                    "tls": {
                        "sni": self.upstream_host,
                        "wellKnownCACertificates": "System",
                    },
                },
            },
            {
                "apiVersion": "gateway.envoyproxy.io/v1alpha1",
                "kind": "HTTPRouteFilter",
                "metadata": {
                    "name": prefix + "-inject",
                    "namespace": GATEWAY_NAMESPACE,
                    "labels": common["managed-by"],
                },
                "spec": {
                    "credentialInjection": {
                        "overwrite": True,
                        "header": self.header,
                        "credential": {"valueRef": {"name": self.secret_name}},
                    }
                },
            },
            {
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {
                    "name": prefix,
                    "namespace": GATEWAY_NAMESPACE,
                    "labels": common["managed-by"],
                    "annotations": annotations,
                },
                "spec": {
                    "parentRefs": [
                        {
                            "name": GATEWAY_NAME,
                            "sectionName": "credential-http",
                        }
                    ],
                    "rules": route_rules,
                },
            },
            {
                "apiVersion": "cilium.io/v2",
                "kind": "CiliumNetworkPolicy",
                "metadata": {
                    "name": prefix + "-source",
                    "namespace": self.caller_namespace,
                    "labels": common["managed-by"],
                },
                "spec": {
                    "endpointSelector": {
                        "matchLabels": {"k8s:" + k: v for k, v in workload_selector.items()}
                    },
                    "egress": [
                        {
                            "toEndpoints": [
                                {
                                    "matchLabels": {
                                        "k8s:io.kubernetes.pod.namespace": GATEWAY_NAMESPACE,
                                        "k8s:gateway.envoyproxy.io/owning-gateway-name": (
                                            GATEWAY_NAME
                                        ),
                                    }
                                }
                            ],
                            "toPorts": [
                                {"ports": [{"port": str(GATEWAY_PORT), "protocol": "TCP"}]}
                            ],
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
                                        {"port": "53", "protocol": protocol}
                                        for protocol in ("UDP", "TCP")
                                    ],
                                    "rules": {
                                        "dns": [
                                            {
                                                "matchName": (
                                                    "credential-gateway.straightjacket-system."
                                                    "svc.cluster.local"
                                                )
                                            }
                                        ]
                                    },
                                }
                            ],
                        },
                    ],
                },
            },
            {
                "apiVersion": "cilium.io/v2",
                "kind": "CiliumNetworkPolicy",
                "metadata": {
                    "name": prefix + "-gateway",
                    "namespace": GATEWAY_NAMESPACE,
                    "labels": common["managed-by"],
                },
                "spec": {
                    "endpointSelector": {
                        "matchLabels": {
                            "k8s:gateway.envoyproxy.io/owning-gateway-name": GATEWAY_NAME,
                            "k8s:gateway.envoyproxy.io/owning-gateway-namespace": (
                                GATEWAY_NAMESPACE
                            ),
                        }
                    },
                    "ingress": [
                        {
                            "fromEndpoints": [{"matchLabels": cilium_labels}],
                            "toPorts": [
                                {"ports": [{"port": str(GATEWAY_PORT), "protocol": "TCP"}]}
                            ],
                        }
                    ],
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
                                        {"port": "53", "protocol": protocol}
                                        for protocol in ("UDP", "TCP")
                                    ],
                                    "rules": {
                                        "dns": [
                                            {"matchName": self.upstream_host},
                                            {
                                                "matchName": (
                                                    "envoy-gateway.straightjacket-system."
                                                    "svc.cluster.local"
                                                )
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
                                        "k8s:io.kubernetes.pod.namespace": GATEWAY_NAMESPACE,
                                        "k8s:control-plane": "envoy-gateway",
                                    }
                                }
                            ],
                            "toPorts": [{"ports": [{"port": "18000", "protocol": "TCP"}]}],
                        },
                        {
                            "toFQDNs": [{"matchName": self.upstream_host}],
                            "toPorts": [{"ports": [{"port": "443", "protocol": "TCP"}]}],
                        },
                    ],
                },
            },
        ]


class CredentialGateway:
    def __init__(
        self, live: Live, system_namespaces: list[str], repository: Path | None = None
    ) -> None:
        self.live = live
        self.system_namespaces = system_namespaces
        self.plans: dict[str, dict[str, Any]] = {}
        self.repository = repository or Path(__file__).resolve().parents[4]

    async def core(self, connection: Connection, arguments: list[str]) -> dict[str, Any]:
        await self.live.check_identity(connection)
        binary = self.repository / "cli/.data/bin/sj"
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise OperationError(
                "Build the independent core CLI with mise run sj-build before configuring "
                "transparent credentials. No tools are installed automatically.",
                503,
            )
        command = [
            str(binary),
            "--repository",
            str(self.repository),
            "--context",
            connection.context,
            "--output",
            "json",
            "credentials",
            *arguments,
        ]
        if credential_file := self.live.credential_file(connection.context):
            command.extend(["--kubeconfig", str(credential_file)])
        output = await self.live.processes.capture(
            command, env=self.live.environment_for(connection.context), timeout=90, limit=1_048_576
        )
        try:
            result = json.loads(output)
        except ValueError as error:
            raise OperationError("Core credential command returned invalid JSON.", 502) from error
        if not isinstance(result, dict):
            raise OperationError("Core credential command returned an invalid object.", 502)
        await self.live.check_identity(connection)
        return result

    async def transparent_plan(
        self, connection: Connection, value: CredentialRoute
    ) -> dict[str, Any]:
        result = await self.core(
            connection,
            [
                "configure",
                "--transparent",
                "--namespace",
                value.caller_namespace,
                "--selector",
                value.caller_labels.replace("\n", ","),
                "--upstream",
                value.upstream_host,
                "--path",
                value.path_prefix,
                "--method",
                ",".join(value.methods),
                "--header",
                value.header,
                "--secret",
                value.secret_name,
                "--tls-secret",
                value.tls_secret,
            ],
        )
        if (
            result.get("clusterUID") != connection.cluster_uid
            or result.get("server") != connection.server
            or result.get("route", {}).get("transparent") is not True
        ):
            raise OperationError("Core credential review does not match this connection.", 409)
        documents = result.get("documents")
        pods = result.get("snapshot", {}).get("pods")
        if not isinstance(documents, list) or len(documents) != 1 or not isinstance(pods, dict):
            raise OperationError("Core credential review has an invalid resource inventory.", 502)
        now = time.monotonic()
        self.plans = {key: item for key, item in self.plans.items() if now - item["created"] < 120}
        if len(self.plans) >= 20:
            raise OperationError("Too many credential route reviews are pending.", 429)
        identifier = secrets.token_urlsafe(24)
        self.plans[identifier] = {
            "created": now,
            "owner": connection.owner,
            "connection": connection.id,
            "core_plan": result,
        }
        return {
            "id": identifier,
            "context": connection.context,
            "server": connection.server,
            "yaml": yaml.safe_dump_all(documents, sort_keys=False),
            "expires_seconds": 120,
            "matched_pods": len(pods),
            "secret_reference": GATEWAY_NAMESPACE + "/" + value.secret_name,
            "warning": (
                "Applies one core-owned transparent Cilium policy. Applications retain the "
                "original HTTPS URL; native Envoy SDS supplies the header outside the sandbox. "
                "Safe Hubble redaction must remain enabled. Full-body capture is not supported "
                "on this binding. The CLI revalidates the reviewed cluster, callers, policies, "
                "versions and expiry before writing. Certificate coverage, Secret contents and "
                "provider authorization are not proven by a successful configuration write."
            ),
        }

    @staticmethod
    def ready_conditions(resource: dict[str, Any]) -> dict[str, str]:
        result = {}
        for item in resource.get("status", {}).get("conditions", []):
            if (
                isinstance(item, dict)
                and isinstance(item.get("type"), str)
                and isinstance(item.get("status"), str)
            ):
                result[item["type"]] = item["status"]
        return result

    async def optional(self, connection: Connection, path: str) -> dict[str, Any] | None:
        try:
            return await self.live.raw(connection, path)
        except OperationError as error:
            if error.status == 404:
                return None
            raise

    async def status(self, connection: Connection, *, transparent: bool = False) -> dict[str, Any]:
        if transparent:
            return await self.core(connection, ["status", "--transparent"])
        await self.live.check_identity(connection)
        deployment = await self.optional(connection, ENVOY_DEPLOYMENT)
        gateway = await self.optional(connection, GATEWAY)
        service = await self.optional(connection, ALIAS_SERVICE)
        deployment_status = deployment.get("status", {}) if deployment else {}
        ready = bool(
            deployment
            and deployment_status.get("readyReplicas", 0) > 0
            and deployment_status.get("unavailableReplicas", 0) == 0
        )
        conditions = self.ready_conditions(gateway or {})
        return {
            "enabled": bool(deployment),
            "controller_ready": ready,
            "gateway_programmed": conditions.get("Programmed") == "True",
            "gateway_accepted": conditions.get("Accepted") == "True",
            "alias_service": bool(service),
            "namespace": GATEWAY_NAMESPACE,
            "gateway": GATEWAY_NAME,
            "port": GATEWAY_PORT,
            "persistence": "Optional Pulumi installation. Routes are companion-owned.",
            "secret_values_read": False,
        }

    @staticmethod
    def resource_path(document: dict[str, Any]) -> str:
        kind = document["kind"]
        namespace = document["metadata"]["namespace"]
        name = document["metadata"]["name"]
        for prefix, expected in APIS:
            if kind == expected:
                resource = {
                    "Backend": "backends",
                    "HTTPRouteFilter": "httproutefilters",
                    "HTTPRoute": "httproutes",
                    "CiliumNetworkPolicy": "ciliumnetworkpolicies",
                }[kind]
                return f"{prefix}/namespaces/{namespace}/{resource}/{name}"
        raise ValueError("Unsupported credential route resource.")

    async def inventory(
        self, connection: Connection, value: CredentialRoute
    ) -> tuple[dict[str, str], list[str], dict[str, Any], dict[str, Any]]:
        await self.live.check_identity(connection)
        if value.caller_namespace in self.system_namespaces:
            raise OperationError(
                "Credential routes cannot use platform namespaces as callers.", 422
            )
        namespace = await self.live.raw(connection, "/api/v1/namespaces/" + value.caller_namespace)
        if (
            namespace["metadata"].get("labels", {}).get("pod-security.kubernetes.io/enforce")
            != "restricted"
        ):
            raise OperationError("The caller namespace must enforce restricted Pod Security.", 409)
        pods, _ = await self.live.items(
            connection,
            f"/api/v1/namespaces/{value.caller_namespace}/pods",
            labelSelector=value.caller_labels.replace("\n", ","),
        )
        if not pods:
            raise OperationError(
                "The caller selector must match at least one existing gVisor Pod.", 409
            )
        if any(
            pod["spec"].get("runtimeClassName") != "gvisor"
            or any(pod["spec"].get(flag) for flag in ("hostNetwork", "hostPID", "hostIPC"))
            for pod in pods
        ):
            raise OperationError("The caller selector must match gVisor Pods only.", 409)
        gateway_state = await self.status(connection)
        if not all(
            (
                gateway_state["controller_ready"],
                gateway_state["gateway_accepted"],
                gateway_state["gateway_programmed"],
                gateway_state["alias_service"],
            )
        ):
            raise OperationError(
                "Optional Envoy Gateway is not fully ready in straightjacket-system. "
                "Enable credential_gateway in Pulumi and complete a reviewed deployment first.",
                409,
            )
        policies, _ = await self.live.items(
            connection,
            "/apis/cilium.io/v2/ciliumnetworkpolicies",
            labelSelector=f"{ROUTE}={ROUTE_ID}",
        )
        for policy in policies:
            metadata = policy.get("metadata", {})
            if (
                metadata.get("name") == RESOURCE_PREFIX + "-source"
                and metadata.get("namespace") != value.caller_namespace
                and metadata.get("labels", {}).get(MANAGED) == "companion"
            ):
                raise OperationError(
                    "The existing companion-owned caller scope is in another namespace. "
                    "Remove that reviewed old binding before configuring a different caller; "
                    "the companion will not leave stale credential access behind.",
                    409,
                )
        versions = {}
        for document in value.manifests():
            existing = await self.optional(connection, self.resource_path(document))
            if existing is None:
                continue
            metadata = existing.get("metadata", {})
            if metadata.get("labels", {}).get(MANAGED) != "companion":
                raise OperationError(
                    "A matching credential route resource is not companion-owned.", 409
                )
            if metadata.get("ownerReferences"):
                raise OperationError(
                    "A controller owns a credential route resource; do not replace it.", 409
                )
            document["metadata"]["resourceVersion"] = metadata["resourceVersion"]
            document["metadata"]["uid"] = metadata["uid"]
            versions[self.resource_path(document)] = metadata["resourceVersion"]
        gateway = await self.live.raw(connection, GATEWAY)
        return (
            versions,
            sorted(pod["metadata"]["uid"] for pod in pods),
            namespace,
            {
                "uid": gateway["metadata"]["uid"],
                "resourceVersion": gateway["metadata"]["resourceVersion"],
            },
        )

    async def invoke(self, connection: Connection, document: dict, *, dry_run: bool) -> None:
        with tempfile.TemporaryDirectory(prefix="sj-credential-gateway-") as directory:
            path = Path(directory) / "resource.json"
            path.write_text(json.dumps(document))
            path.chmod(0o600)
            args = [
                *await self.live.base(connection),
                "replace" if "resourceVersion" in document["metadata"] else "create",
                "-f",
                str(path),
                "-o",
                "name",
            ]
            if dry_run:
                args.append("--dry-run=server")
            await self.live.processes.capture(
                args,
                env=self.live.environment_for(connection.context),
                timeout=45,
            )

    async def plan(self, connection: Connection, value: CredentialRoute) -> dict[str, Any]:
        if value.injection_mode == "transparent":
            return await self.transparent_plan(connection, value)
        versions, pods, namespace, gateway = await self.inventory(connection, value)
        documents = value.manifests()
        for document in documents:
            existing = versions.get(self.resource_path(document))
            if existing:
                current = await self.live.raw(connection, self.resource_path(document))
                document["metadata"].update(
                    uid=current["metadata"]["uid"],
                    resourceVersion=current["metadata"]["resourceVersion"],
                )
            await self.invoke(connection, document, dry_run=True)
        now = time.monotonic()
        self.plans = {key: item for key, item in self.plans.items() if now - item["created"] < 120}
        if len(self.plans) >= 20:
            raise OperationError("Too many credential route reviews are pending.", 429)
        identifier = secrets.token_urlsafe(24)
        self.plans[identifier] = {
            "id": identifier,
            "created": now,
            "owner": connection.owner,
            "connection": connection.id,
            "input": value,
            "documents": documents,
            "versions": versions,
            "pods": pods,
            "namespace_uid": namespace["metadata"]["uid"],
            "gateway": gateway,
        }
        return {
            "id": identifier,
            "context": connection.context,
            "server": connection.server,
            "yaml": yaml.safe_dump_all(documents, sort_keys=False),
            "expires_seconds": 120,
            "matched_pods": len(pods),
            "secret_reference": GATEWAY_NAMESPACE + "/" + value.secret_name,
            "warning": (
                "Creates/replaces only the five companion-owned Envoy Gateway, route and Cilium "
                "resources shown. Envoy reads its credential from the separately created Secret "
                "and overwrites the selected header. The companion never reads Secret values. "
                "The route permits only the exact HTTPS hostname, path prefix and HTTP methods; "
                "Secret existence/key presence is not queried by the companion and remains an "
                "operator/Envoy reconciliation precondition. "
                "no dynamic resolver is used. The workload may send request bodies containing "
                "application data to the upstream. Existing broader Cilium allows remain additive. "
                "Writes are sequential and can be partial; no rollback is attempted. This is not "
                "proof of network enforcement or provider authorization."
            ),
        }

    async def apply(self, job: Job, connection: Connection, identifier: str) -> dict[str, Any]:
        plan = self.plans.get(identifier)
        if (
            plan is None
            or plan["owner"] != connection.owner
            or plan["connection"] != connection.id
            or time.monotonic() - plan["created"] > 120
        ):
            raise OperationError(
                "The credential route review expired or belongs to another connection.", 409
            )
        del self.plans[identifier]
        if "core_plan" in plan:
            job.progress("Revalidating and applying the reviewed native Envoy credential binding.")
            job.result = {
                "applied": [],
                "uncertain": "CiliumClusterwideNetworkPolicy/sj-credential-transparent-default",
                "enforcement_verified": False,
            }
            with tempfile.TemporaryDirectory(prefix="sj-transparent-credentials-") as directory:
                path = Path(directory) / "review.json"
                path.write_text(json.dumps(plan["core_plan"]))
                path.chmod(0o600)
                result = await self.core(connection, ["apply-reviewed", "--plan-file", str(path)])
            job.result = result
            return result
        versions, pods, namespace, gateway = await self.inventory(connection, plan["input"])
        if (
            versions != plan["versions"]
            or pods != plan["pods"]
            or namespace["metadata"]["uid"] != plan["namespace_uid"]
            or gateway != plan["gateway"]
        ):
            raise OperationError(
                "Gateway, namespace, Pods or owned route changed after review. "
                "Nothing was written; review again.",
                409,
            )
        job.result = {"applied": [], "enforcement_verified": False}
        for document in plan["documents"]:
            name = self.resource_path(document).rsplit("/", 1)[-1]
            job.progress("Applying reviewed credential route resource " + name)
            try:
                await self.invoke(connection, document, dry_run=False)
            except OperationError as error:
                raise OperationError(
                    f"Credential route stopped after {len(job.result['applied'])} completed "
                    "resource writes. Completed writes remain; no automatic rollback was "
                    "attempted. " + error.detail,
                    error.status,
                ) from error
            job.result["applied"].append(name)
        return job.result
