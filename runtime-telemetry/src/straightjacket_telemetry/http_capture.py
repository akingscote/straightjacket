"""Reviewed, Pod-scoped HTTP mirroring for independent consumers or local files."""

import asyncio
import copy
import hashlib
import json
import re
import secrets
import tempfile
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import yaml

from straightjacket_telemetry.capture_files import CaptureFile
from straightjacket_telemetry.client import validate_target
from straightjacket_telemetry.egress import (
    EGRESS_SCOPE,
    SCOPE_EXCLUSION,
    scoped_policy_domains,
    select_scoped_policy,
)
from straightjacket_telemetry.http_contracts import Connection, Host, Job, Stream, StreamInput
from straightjacket_telemetry.processes import OperationError
from straightjacket_telemetry.validation import allowed_domains

LABEL = "straightjacket.dev/body-capture"
BASELINE = "non-system-dns-https-allowlist"
BASELINE_PATH = "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/" + BASELINE
HTTP_POLICY = "sj-profile-external-http"
INSTALLER_NAMESPACE = "straightjacket-runtime"
PROJECT = Path(__file__).resolve().parents[2]
REPOSITORY = PROJECT.parent
Publish = Callable[[dict[str, Any]], Awaitable[None]]


def baseline_version(value: dict) -> str:
    return f"{value['metadata']['uid']}:{value['metadata']['generation']}"


def http_policy_version(inventory: dict) -> str:
    policy = inventory.get("http_extension")
    return baseline_version(policy) if policy is not None else ""


def egress_policy_version(inventory: dict) -> str:
    policy = inventory.get("egress_policy")
    return baseline_version(policy) if policy is not None else ""


def dns_only_extension(policy: dict, baseline: dict, domains: list[str]) -> bool:
    if "specs" in policy or policy.get("kind") != "CiliumNetworkPolicy":
        return False
    spec = policy.get("spec")
    if not isinstance(spec, dict) or set(spec) != {"endpointSelector", "egress"}:
        return False
    selector = spec["endpointSelector"]
    if not isinstance(selector, dict) or set(selector) != {"matchLabels"}:
        return False
    labels = selector["matchLabels"]
    if (
        not isinstance(labels, dict)
        or not labels
        or any(
            not key.startswith("k8s:")
            or key.removeprefix("k8s:") == LABEL
            or not isinstance(value, str)
            for key, value in labels.items()
        )
    ):
        return False
    try:
        egress = spec["egress"]
        if not isinstance(egress, list) or len(egress) != 1:
            return False
        ports = egress[0]["toPorts"]
        if not isinstance(ports, list) or len(ports) != 1:
            return False
        rules = ports[0]["rules"]["dns"]
        if (
            not isinstance(rules, list)
            or not rules
            or any(
                not isinstance(rule, dict)
                or set(rule) != {"matchName"}
                or rule["matchName"] not in domains
                for rule in rules
            )
        ):
            return False
        expected = copy.deepcopy(baseline["spec"]["egress"][0])
        expected["toPorts"][0]["rules"]["dns"] = rules
        return egress == [expected]
    except (KeyError, IndexError, TypeError):
        return False


class HttpCapture[C: Connection]:
    def __init__(self, live: Host[C]) -> None:
        self.live = live
        self.plans: dict[str, dict[str, Any]] = {}

    async def inventory(
        self, connection: C, value: StreamInput, owned_lease: dict | None = None
    ) -> dict[str, Any]:
        validate_target(value.namespace, value.pod, value.pod_uid)
        await self.live.check_identity(connection)
        if self.live.system_namespaces is None or value.namespace in self.live.system_namespaces:
            raise OperationError("Full capture requires a workload namespace.", 409)
        pod = await self.live.raw(
            connection, f"/api/v1/namespaces/{value.namespace}/pods/{value.pod}"
        )
        if (
            pod["metadata"]["uid"] != value.pod_uid
            or pod["metadata"].get("name") != value.pod
            or pod["metadata"].get("namespace") != value.namespace
            or pod["spec"].get("runtimeClassName") != "gvisor"
            or not pod["spec"].get("nodeName")
            or pod.get("status", {}).get("phase") != "Running"
            or pod["metadata"].get("deletionTimestamp")
        ):
            raise OperationError("Select the current running gVisor Pod instance.", 409)
        if LABEL in pod["metadata"].get("labels", {}):
            raise OperationError(
                "This Pod already has a body-capture lease; clean it up first.", 409
            )
        baseline = await self.live.raw(connection, BASELINE_PATH)
        expected = {"key": "k8s:" + LABEL, "operator": "DoesNotExist"}
        if baseline["metadata"].get("annotations", {}).get(
            "straightjacket.dev/body-capture-contract"
        ) != "v1" or expected not in baseline["spec"]["endpointSelector"].get(
            "matchExpressions", []
        ):
            raise OperationError(
                "Deploy the reviewed full-capture infrastructure support first.", 409
            )
        policies, _ = await self.live.items(
            connection, f"/apis/cilium.io/v2/namespaces/{value.namespace}/ciliumnetworkpolicies"
        )
        cluster_policies, _ = await self.live.items(
            connection, "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies"
        )
        extensions = {}
        for path in (
            "cilium/external-port-deny",
            "cilium/external-http",
            "workloads/shared-egress-denies",
        ):
            document = yaml.safe_load((REPOSITORY / f"assets/policies/{path}.yaml").read_text())
            extensions[document["metadata"]["name"]] = document["spec"]
        processing = yaml.safe_load(
            (REPOSITORY / "assets/processing/default-deny.yaml").read_text()
        )
        if value.namespace != "straightjacket-processing":
            # Only this exact deny-only, disjoint reservation is compatible.
            extensions[processing["metadata"]["name"]] = processing["spec"]
        scoped = EGRESS_SCOPE in pod["metadata"].get("labels", {})
        if scoped:
            for name in (BASELINE, HTTP_POLICY):
                policy = (
                    baseline
                    if name == BASELINE
                    else next((p for p in cluster_policies if p["metadata"]["name"] == name), None)
                )
                if policy is not None and SCOPE_EXCLUSION not in policy["spec"][
                    "endpointSelector"
                ].get("matchExpressions", []):
                    raise OperationError(
                        "Deploy scoped-egress exclusions through reviewed Pulumi first.", 409
                    )
            network_policies, _ = await self.live.items(
                connection,
                f"/apis/networking.k8s.io/v1/namespaces/{value.namespace}/networkpolicies",
            )
            if network_policies:
                raise OperationError(
                    "Scoped HTTP capture cannot verify additional Kubernetes NetworkPolicies.", 409
                )
        legacy_extensions = copy.deepcopy(extensions)
        for name, spec in extensions.items():
            if name == HTTP_POLICY:
                expressions = spec["endpointSelector"]["matchExpressions"]
                if SCOPE_EXCLUSION not in expressions:
                    expressions.append(SCOPE_EXCLUSION)
        if any(
            "specs" in p
            or (
                p["metadata"]["name"] not in (BASELINE, "non-system-default-deny")
                and p["spec"] != extensions.get(p["metadata"]["name"])
                and not (not scoped and p["spec"] == legacy_extensions.get(p["metadata"]["name"]))
            )
            for p in cluster_policies
        ):
            raise OperationError(
                "Full capture currently supports the standard baseline only. "
                "Additional Cilium policies need a separate capture compatibility review.",
                409,
            )
        http_extension = next(
            (p for p in cluster_policies if p["metadata"]["name"] == HTTP_POLICY), None
        )
        egress = baseline["spec"]["egress"]
        if len(egress) != 2 or len(egress[1].get("toPorts", [])) != 1:
            raise OperationError("Unrecognized baseline; no capture policy was created.", 409)
        port = egress[1]["toPorts"][0]
        domains = allowed_domains(port.get("serverNames"))
        if (
            port.get("ports") != [{"port": "443", "protocol": "TCP"}]
            or egress[1].get("toFQDNs") != [{"matchName": domain} for domain in domains]
            or port.get("rules")
            != {"http": [{"host": f"^{re.escape(domain)}(?::443)?$"} for domain in domains]}
            or port.get("terminatingTLS")
            != {"secret": {"namespace": "straightjacket-system", "name": "lab-proxy-tls"}}
            or port.get("originatingTLS")
            != {"secret": {"namespace": "straightjacket-system", "name": "lab-origin-trust"}}
        ):
            raise OperationError(
                "Baseline TLS/HTTP restrictions are not supported by this capture.", 409
            )
        scope_policies = [
            policy
            for policy in policies
            if EGRESS_SCOPE in policy["metadata"].get("annotations", {})
        ]
        for policy in scope_policies:
            scoped_policy_domains(policy, baseline)
        egress_policy = select_scoped_policy(pod, scope_policies)
        selected_domains = (
            scoped_policy_domains(egress_policy, baseline) if egress_policy else domains
        )
        for policy in policies:
            if policy in scope_policies:
                continue
            if dns_only_extension(policy, baseline, selected_domains):
                continue
            await self.check_owned_policy(
                connection,
                value,
                policy,
                baseline,
                domains,
                http_extension,
                owned_lease,
                scope_policies,
            )
        daemon = await self.live.raw(
            connection,
            "/apis/apps/v1/namespaces/straightjacket-runtime/daemonsets/gvisor-installer",
        )
        installers, _ = await self.live.items(
            connection,
            "/api/v1/namespaces/straightjacket-runtime/pods",
            labelSelector="app=gvisor-installer",
            fieldSelector="spec.nodeName=" + pod["spec"]["nodeName"],
        )
        installers = [
            item
            for item in installers
            if any(
                owner.get("uid") == daemon["metadata"]["uid"] and owner.get("kind") == "DaemonSet"
                for owner in item["metadata"].get("ownerReferences", [])
            )
            and item["metadata"].get("namespace") == INSTALLER_NAMESPACE
            and not item["metadata"].get("deletionTimestamp")
            and item.get("spec", {}).get("nodeName") == pod["spec"]["nodeName"]
            and item.get("status", {}).get("phase") == "Running"
        ]
        if len(installers) != 1:
            raise OperationError("No unique owned node installer is available.", 409)
        return {
            "pod": pod,
            "baseline": baseline,
            "domains": selected_domains,
            "egress_policy": egress_policy,
            "http_extension": http_extension,
            "installer": installers[0]["metadata"]["name"],
        }

    async def check_owned_policy(
        self,
        connection: C,
        selection: StreamInput,
        policy: dict,
        baseline: dict,
        domains: list[str],
        http_extension: dict | None,
        owned_lease: dict | None,
        scope_policies: list[dict],
    ) -> None:
        """A label alone is not ownership: verify the lease, Pod and complete policy bundle."""
        message = (
            "Additional Cilium policies need a separate capture compatibility review. "
            "Only verified, unexpired full-capture bundles may coexist."
        )
        try:
            metadata = policy["metadata"]
            lease = metadata.get("labels", {}).get(LABEL, "")
            if not re.fullmatch(r"[a-f0-9]{24}", lease):
                raise ValueError("Invalid lease")
            name, namespace = "sj-capture-" + lease, selection.namespace
            owner_map = await self.live.raw(
                connection, f"/api/v1/namespaces/{namespace}/configmaps/{name}"
            )
            data = owner_map["data"]
            validate_target(namespace, data["pod"], data["pod_uid"])
            expiry = float(data["expires_at"])
            if not 0 < expiry - time.time() <= 900:
                raise ValueError("Expired or unbounded lease")
            pod = await self.live.raw(
                connection, f"/api/v1/namespaces/{namespace}/pods/{data['pod']}"
            )
            if (
                pod["metadata"]["uid"] != data["pod_uid"]
                or pod["metadata"].get("deletionTimestamp")
                or pod["spec"].get("runtimeClassName") != "gvisor"
                or pod["status"].get("phase") != "Running"
                or pod["metadata"].get("labels", {}).get(LABEL) not in (None, lease)
            ):
                raise ValueError("Capture Pod changed")
            expected = self.documents(
                {
                    "pod": pod,
                    "baseline": baseline,
                    "domains": domains,
                    "http_extension": http_extension,
                    "egress_policy": select_scoped_policy(pod, scope_policies),
                },
                lease,
                expiry=expiry,
            )
            expected[0]["data"]["expires_at"] = data["expires_at"]
            owner = {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "name": name,
                "uid": owner_map["metadata"]["uid"],
                "blockOwnerDeletion": True,
            }
            if (
                not owner["uid"]
                or owner_map["metadata"].get("deletionTimestamp")
                or owner_map["data"] != expected[0]["data"]
                or any(
                    owner_map["metadata"].get(key) != val
                    for key, val in expected[0]["metadata"].items()
                )
                or any(metadata.get(key) != val for key, val in expected[-1]["metadata"].items())
                or metadata.get("ownerReferences") != [owner]
                or policy.get("spec") != expected[-1]["spec"]
                or "specs" in policy
            ):
                raise ValueError("Capture policy or lease differs")
            if data["pod_uid"] == selection.pod_uid and (
                not owned_lease
                or lease != owned_lease["lease"]
                or owner["uid"] != owned_lease["lease_uid"]
            ):
                raise OperationError("This Pod already has a body-capture lease.", 409)
            for document, resource in zip(
                expected[1:-1],
                (
                    "rbac.authorization.k8s.io/v1/roles",
                    "rbac.authorization.k8s.io/v1/rolebindings",
                    "cilium.io/v2/ciliumenvoyconfigs",
                ),
                strict=True,
            ):
                group, version, plural = resource.split("/")
                actual = await self.live.raw(
                    connection, f"/apis/{group}/{version}/namespaces/{namespace}/{plural}/{name}"
                )
                if (
                    actual["metadata"].get("ownerReferences") != [owner]
                    or actual["metadata"].get("deletionTimestamp")
                    or any(
                        actual["metadata"].get(key) != val
                        for key, val in document["metadata"].items()
                    )
                    or any(
                        actual.get(key) != val
                        for key, val in document.items()
                        if key not in ("metadata", "apiVersion", "kind")
                    )
                    or "specs" in actual
                ):
                    raise ValueError("Capture resource differs")
        except (ValueError, KeyError, TypeError, OverflowError) as error:
            raise OperationError(message, 409) from error

    def documents(self, inventory: dict, lease: str, *, expiry: float | None = None) -> list[dict]:
        pod, baseline, domains = inventory["pod"], inventory["baseline"], inventory["domains"]
        scoped = inventory.get("egress_policy")
        if scoped is not None:
            domains = scoped_policy_domains(scoped, baseline)
        namespace, name = pod["metadata"]["namespace"], "sj-capture-" + lease

        def metadata() -> dict:
            return {"name": name, "namespace": namespace, "labels": {LABEL: lease}}

        hcm = {
            "@type": (
                "type.googleapis.com/envoy.extensions.filters.network."
                "http_connection_manager.v3.HttpConnectionManager"
            ),
            "stat_prefix": "sj_capture_" + lease,
            "use_remote_address": True,
            "skip_xff_append": True,
            "upgrade_configs": [{"upgrade_type": "websocket"}],
            "route_config": {
                "name": "route",
                "virtual_hosts": [
                    {
                        "name": "allowed",
                        "domains": [
                            host for domain in domains for host in (domain, domain + ":443")
                        ],
                        "routes": [
                            {
                                "match": {"prefix": "/"},
                                "route": {"cluster": "origin", "timeout": "0s"},
                            }
                        ],
                    }
                ],
            },
            "http_filters": [
                {
                    "name": "envoy.filters.http.ext_proc",
                    "typed_config": {
                        "@type": (
                            "type.googleapis.com/envoy.extensions.filters.http."
                            "ext_proc.v3.ExternalProcessor"
                        ),
                        "grpc_service": {
                            "envoy_grpc": {"cluster_name": namespace + "/" + name + "/observer"}
                        },
                        "observability_mode": True,
                        "failure_mode_allow": True,
                        "processing_mode": {
                            "request_header_mode": "SEND",
                            "response_header_mode": "SEND",
                            "request_body_mode": "STREAMED",
                            "response_body_mode": "STREAMED",
                            "request_trailer_mode": "SEND",
                            "response_trailer_mode": "SEND",
                        },
                    },
                },
                {
                    "name": "envoy.filters.http.router",
                    "typed_config": {
                        "@type": (
                            "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"
                        )
                    },
                },
            ],
        }
        egress = copy.deepcopy((scoped or baseline)["spec"]["egress"])
        del egress[1]["toPorts"][0]["rules"]
        egress[1]["toPorts"][0]["listener"] = {
            "name": "capture",
            "envoyConfig": {"kind": "CiliumEnvoyConfig", "name": name},
        }
        if inventory.get("http_extension") is not None and scoped is None:
            egress.extend(copy.deepcopy(inventory["http_extension"]["spec"]["egress"]))
        scoped_data = (
            {
                "egress_policy_name": scoped["metadata"]["name"],
                "egress_policy_version": baseline_version(scoped),
                "egress_scope_labels": json.dumps(
                    scoped["spec"]["endpointSelector"]["matchLabels"], sort_keys=True
                ),
            }
            if scoped is not None
            else {}
        )
        scoped_rules = (
            [
                {
                    "apiGroups": ["cilium.io"],
                    "resources": ["ciliumnetworkpolicies"],
                    "resourceNames": [scoped["metadata"]["name"]],
                    "verbs": ["get"],
                }
            ]
            if scoped is not None
            else []
        )
        return [
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    **metadata(),
                    "ownerReferences": [
                        {
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "name": pod["metadata"]["name"],
                            "uid": pod["metadata"]["uid"],
                        }
                    ],
                },
                "data": {
                    "purpose": "bounded-body-capture-lease",
                    "contract": "v1",
                    "pod": pod["metadata"]["name"],
                    "pod_uid": pod["metadata"]["uid"],
                    "node": pod["spec"]["nodeName"],
                    "baseline_version": baseline_version(baseline),
                    "http_policy_version": http_policy_version(inventory),
                    "expires_at": str(time.time() + 900 if expiry is None else expiry),
                    **scoped_data,
                },
            },
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": metadata(),
                "rules": [
                    {
                        "apiGroups": [""],
                        "resources": ["pods"],
                        "resourceNames": [pod["metadata"]["name"]],
                        "verbs": ["get", "patch"],
                    },
                    {
                        "apiGroups": [""],
                        "resources": ["configmaps"],
                        "resourceNames": [name],
                        "verbs": ["get", "delete"],
                    },
                    *scoped_rules,
                ],
            },
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": metadata(),
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
                "subjects": [
                    {
                        "kind": "ServiceAccount",
                        "name": "gvisor-installer",
                        "namespace": INSTALLER_NAMESPACE,
                    }
                ],
            },
            {
                "apiVersion": "cilium.io/v2",
                "kind": "CiliumEnvoyConfig",
                "metadata": metadata(),
                "spec": {
                    "nodeSelector": {
                        "matchLabels": {"kubernetes.io/hostname": pod["spec"]["nodeName"]}
                    },
                    "resources": [
                        {
                            "@type": "type.googleapis.com/envoy.config.listener.v3.Listener",
                            "name": "capture",
                            "listener_filters": [
                                {
                                    "name": "envoy.filters.listener.tls_inspector",
                                    "typed_config": {
                                        "@type": (
                                            "type.googleapis.com/envoy.extensions.filters.listener."
                                            "tls_inspector.v3.TlsInspector"
                                        )
                                    },
                                }
                            ],
                            "filter_chains": [
                                {
                                    "filter_chain_match": {"transport_protocol": "tls"},
                                    "transport_socket": {
                                        "name": "cilium.tls_wrapper",
                                        "typed_config": {
                                            "@type": (
                                                "type.googleapis.com/cilium."
                                                "DownstreamTlsWrapperContext"
                                            )
                                        },
                                    },
                                    "filters": [
                                        {
                                            "name": "envoy.filters.network.http_connection_manager",
                                            "typed_config": hcm,
                                        }
                                    ],
                                }
                            ],
                        },
                        {
                            "@type": "type.googleapis.com/envoy.config.cluster.v3.Cluster",
                            "name": "origin",
                            "type": "ORIGINAL_DST",
                            "lb_policy": "CLUSTER_PROVIDED",
                            "connect_timeout": "10s",
                            "transport_socket": {
                                "name": "cilium.tls_wrapper",
                                "typed_config": {
                                    "@type": "type.googleapis.com/cilium.UpstreamTlsWrapperContext"
                                },
                            },
                        },
                        {
                            "@type": "type.googleapis.com/envoy.config.cluster.v3.Cluster",
                            "name": "observer",
                            "type": "STATIC",
                            "connect_timeout": "2s",
                            "http2_protocol_options": {},
                            "load_assignment": {
                                "cluster_name": "observer",
                                "endpoints": [
                                    {
                                        "lb_endpoints": [
                                            {
                                                "endpoint": {
                                                    "address": {
                                                        "pipe": {
                                                            "path": "/var/run/cilium/"
                                                            "envoy/sockets/sj-observe-"
                                                            + lease
                                                            + ".sock"
                                                        }
                                                    }
                                                }
                                            }
                                        ]
                                    }
                                ],
                            },
                        },
                    ],
                },
            },
            {
                "apiVersion": "cilium.io/v2",
                "kind": "CiliumNetworkPolicy",
                "metadata": metadata(),
                "spec": {"endpointSelector": {"matchLabels": {LABEL: lease}}, "egress": egress},
            },
        ]

    async def write(self, connection: C, document: dict, dry_run: bool = False) -> dict:
        self.live.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix="sj-capture-resource-", dir=self.live.directory
        ) as directory:
            path = Path(directory) / "resource.json"
            path.write_text(json.dumps(document))
            path.chmod(0o600)
            args = [*await self.live.base(connection), "create", "-f", str(path), "-o", "json"]
            if dry_run:
                args.append("--dry-run=server")
            data = await self.live.processes.capture(
                args,
                env=self.live.environment_for(connection.context),
                timeout=45,
            )
        return json.loads(data)

    async def binary(self) -> Path:
        source = PROJECT / "collectors/http"
        digest = hashlib.sha256(
            str(self.live.tools.pins["go"]).encode()
            + b"".join(
                path.read_bytes()
                for path in sorted(source.iterdir())
                if path.name in ("go.mod", "go.sum") or path.suffix == ".go"
            )
        ).hexdigest()
        directory = (self.live.directory.parent / "http-collector").resolve()
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        output = directory / digest
        if output.is_symlink() or (output.exists() and not output.is_file()):
            raise OperationError("Collector cache path is not a regular file.", 409)
        if not output.exists():
            go = await self.live.tools.resolve("go")
            with tempfile.TemporaryDirectory(prefix="build-", dir=directory) as temporary:
                binary = Path(temporary) / "collector"
                await self.live.processes.capture(
                    [
                        go,
                        "-C",
                        str(source),
                        "build",
                        "-mod=readonly",
                        "-trimpath",
                        "-ldflags=-s -w",
                        "-o",
                        str(binary),
                        ".",
                    ],
                    env={
                        **self.live.environment,
                        "CGO_ENABLED": "0",
                        "GOOS": "linux",
                        "GOARCH": "amd64",
                        "GOTOOLCHAIN": "local",
                    },
                    timeout=300,
                )
                binary.chmod(0o700)
                binary.replace(output)
        return output

    async def plan(self, job: Job, connection: C, selection: StreamInput) -> dict:
        inventory = await self.inventory(connection, selection)
        job.progress("Building the pinned observational collector locally...")
        binary = await self.binary()
        lease = secrets.token_hex(12)
        documents = self.documents(inventory, lease)
        job.progress("Server-side dry-run of scoped listener, policy and cleanup permissions...")
        for document in documents:
            await self.write(connection, document, True)
        now = time.monotonic()
        self.plans = {key: p for key, p in self.plans.items() if now - p["created"] < 120}
        if len(self.plans) >= 20:
            raise OperationError("Too many capture reviews are pending.", 429)
        identifier = secrets.token_urlsafe(24)
        self.plans[identifier] = {
            "created": now,
            "connection": connection.id,
            "owner": connection.owner,
            "selection": selection,
            "inventory": inventory,
            "documents": documents,
            "binary": binary,
            "lease": lease,
        }
        return {
            "id": identifier,
            "context": connection.context,
            "pod": selection.namespace + "/" + selection.pod,
            "domains": documents[-1]["spec"]["egress"][1]["toPorts"][0]["serverNames"],
            "yaml": yaml.safe_dump_all(documents, sort_keys=False),
            "directory": str((self.live.directory.parent / "captures").resolve()),
            "warning": "Copies complete observed HTTPS headers, query strings, bodies and trailers "
            "to private local files. Files may contain credentials and personal data. "
            "No per-body cut-off; preview memory remains bounded. "
            "Recording failures/loss are explicit and do not disable network/TLS enforcement. "
            "Switches this Pod's baseline HTTPS listener; new connections are required "
            "and existing connections may be interrupted. "
            "The exact reviewed HTTP/80 allowance, when present, is preserved without mirroring. "
            "No Pod/node restart. One capture per Pod, maximum 15 minutes. "
            "A scoped cleanup lease restores the original route on Stop/expiry. "
            "This raw mirror is separate from Hubble redaction and does not change its flag.",
        }

    def take(self, connection: C, selection: StreamInput) -> dict:
        plan = self.plans.get(selection.capture_plan)
        if (
            not plan
            or plan["connection"] != connection.id
            or plan["owner"] != connection.owner
            or time.monotonic() - plan["created"] > 120
            or any(
                getattr(plan["selection"], key) != getattr(selection, key)
                for key in ("namespace", "pod", "pod_uid")
            )
        ):
            raise OperationError("Full capture review expired or its target changed.", 409)
        del self.plans[selection.capture_plan]
        return plan

    async def patch_label(self, connection: C, pod: dict, lease: str, remove: bool = False) -> None:
        metadata = pod["metadata"]
        patches: list[dict] = [
            {"op": "test", "path": "/metadata/uid", "value": metadata["uid"]},
            {
                "op": "test",
                "path": "/metadata/resourceVersion",
                "value": metadata["resourceVersion"],
            },
        ]
        if remove:
            patches.extend(
                [
                    {
                        "op": "test",
                        "path": "/metadata/labels/straightjacket.dev~1body-capture",
                        "value": lease,
                    },
                    {"op": "remove", "path": "/metadata/labels/straightjacket.dev~1body-capture"},
                ]
            )
        elif not metadata.get("labels"):
            patches.append({"op": "add", "path": "/metadata/labels", "value": {LABEL: lease}})
        else:
            patches.append(
                {
                    "op": "add",
                    "path": "/metadata/labels/straightjacket.dev~1body-capture",
                    "value": lease,
                }
            )
        await self.live.processes.capture(
            [
                *await self.live.base(connection),
                "-n",
                metadata["namespace"],
                "patch",
                "pod",
                metadata["name"],
                "--type=json",
                "-p",
                json.dumps(patches),
            ],
            env=self.live.environment_for(connection.context),
            timeout=30,
        )

    async def cleanup(self, stream: Stream[C]) -> None:
        control = stream.capture_control
        if not control:
            return
        con, selection = stream.connection, stream.selection
        if not control.get("lease_uid"):
            if control.get("setup_started"):
                name = "sj-capture-" + control["lease"]
                maps, _ = await self.live.items(
                    con,
                    f"/api/v1/namespaces/{selection.namespace}/configmaps",
                    fieldSelector="metadata.name=" + name,
                )
                if maps:
                    raise OperationError(
                        "Lease creation could not be confirmed. "
                        f"Inspect {selection.namespace}/{name}; "
                        "its ownership was not assumed and the Pod route was not changed."
                    )
            return
        await self.live.check_identity(con)
        for attempt in range(3):
            pods, _ = await self.live.items(
                con,
                f"/api/v1/namespaces/{selection.namespace}/pods",
                fieldSelector="metadata.name=" + selection.pod,
            )
            target = next(
                (
                    pod
                    for pod in pods
                    if (
                        pod["metadata"]["uid"] == selection.pod_uid
                        and pod["metadata"].get("labels", {}).get(LABEL) == control["lease"]
                    )
                ),
                None,
            )
            if target is None:
                break
            try:
                await self.patch_label(con, target, control["lease"], remove=True)
                break
            except OperationError:
                if attempt == 2:
                    raise
        name = "sj-capture-" + control["lease"]
        maps, _ = await self.live.items(
            con,
            f"/api/v1/namespaces/{selection.namespace}/configmaps",
            fieldSelector="metadata.name=" + name,
        )
        if maps:
            if maps[0]["metadata"]["uid"] != control["lease_uid"]:
                raise OperationError(
                    "Capture lease ownership changed; cleanup requires operator review."
                )
            with tempfile.TemporaryDirectory(
                prefix="sj-capture-stop-", dir=self.live.directory
            ) as directory:
                options = Path(directory) / "delete.json"
                options.write_text(
                    json.dumps(
                        {
                            "apiVersion": "v1",
                            "kind": "DeleteOptions",
                            "preconditions": {"uid": control["lease_uid"]},
                            "propagationPolicy": "Foreground",
                        }
                    )
                )
                options.chmod(0o600)
                try:
                    await self.live.processes.capture(
                        [
                            *await self.live.base(con),
                            "delete",
                            f"--raw=/api/v1/namespaces/{selection.namespace}/configmaps/{name}",
                            "-f",
                            str(options),
                        ],
                        env=self.live.environment_for(con.context),
                        timeout=30,
                    )
                except OperationError:
                    remaining, _ = await self.live.items(
                        con,
                        f"/api/v1/namespaces/{selection.namespace}/configmaps",
                        fieldSelector="metadata.name=" + name,
                    )
                    if remaining:
                        raise
        for _ in range(20):
            remaining, _ = await self.live.items(
                con,
                f"/api/v1/namespaces/{selection.namespace}/configmaps",
                fieldSelector="metadata.name=" + name,
            )
            if not remaining:
                break
            await asyncio.sleep(0.5)
        else:
            raise OperationError(
                "Capture resources are still being removed; cleanup is not confirmed."
            )
        if control.get("pid"):
            script = (
                "import os,sys,signal,pathlib; p=int(sys.argv[1]); "
                "f=pathlib.Path('/proc/'+str(p)+'/stat'); v=f.read_text() if f.exists() else ''; "
                "same=bool(v) and v[v.rfind(')')+1:].split()[19]==sys.argv[2]; "
                "assert not v or same, 'Collector process identity changed'; "
                "os.kill(p,signal.SIGTERM) if same else None"
            )
            await self.live.processes.capture(
                [
                    *await self.live.base(con),
                    "-n",
                    INSTALLER_NAMESPACE,
                    "exec",
                    control["installer"],
                    "-c",
                    "installer",
                    "--",
                    "python",
                    "-c",
                    script,
                    str(control["pid"]),
                    control["start_ticks"],
                ],
                env=self.live.environment_for(con.context),
                timeout=20,
            )
        await self.live.processes.capture(
            [
                *await self.live.base(con),
                "-n",
                INSTALLER_NAMESPACE,
                "exec",
                control["installer"],
                "-c",
                "installer",
                "--",
                "rm",
                "-f",
                "/host/run/straightjacket-http-observer-" + control["lease"],
            ],
            env=self.live.environment_for(con.context),
            timeout=20,
        )

    async def run(self, stream: Stream[C], *, publish: Publish | None = None) -> None:
        plan = stream.capture_control
        assert plan is not None
        con, selection = stream.connection, stream.selection
        inventory = await self.inventory(con, selection)
        if baseline_version(inventory["baseline"]) != baseline_version(
            plan["inventory"]["baseline"]
        ):
            raise OperationError("Baseline changed after review; nothing was applied.", 409)
        if http_policy_version(inventory) != http_policy_version(plan["inventory"]):
            raise OperationError("HTTP/80 policy changed after review; nothing was applied.", 409)
        if egress_policy_version(inventory) != egress_policy_version(plan["inventory"]):
            raise OperationError("Scoped egress changed after review; nothing was applied.", 409)
        if inventory["pod"]["spec"]["nodeName"] != plan["inventory"]["pod"]["spec"]["nodeName"]:
            raise OperationError("Workload placement changed after review.", 409)
        plan["installer"] = inventory["installer"]
        capture: CaptureFile | None = None
        ready_task: asyncio.Task[None] | None = None
        error_text = None
        expired = False
        try:
            await self.status(
                stream,
                publish,
                "starting",
                "Creating the reviewed capture lease and scoped proxy resources...",
            )
            lifetime = float(plan["documents"][0]["data"]["expires_at"]) - time.time()
            if not 0 < lifetime <= 900:
                raise OperationError("Capture lease expired before activation.", 409)
            plan["setup_started"] = True
            first = await self.write(con, plan["documents"][0])
            plan["lease_uid"] = first["metadata"]["uid"]
            owner = {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "name": first["metadata"]["name"],
                "uid": plan["lease_uid"],
                "blockOwnerDeletion": True,
            }
            for document in plan["documents"][1:]:
                document["metadata"]["ownerReferences"] = [owner]
                await self.write(con, document)
            path = "/host/run/straightjacket-http-observer-" + plan["lease"]
            env = self.live.environment_for(con.context)
            await self.live.processes.capture(
                [
                    *await self.live.base(con),
                    "-n",
                    INSTALLER_NAMESPACE,
                    "cp",
                    str(plan["binary"]),
                    plan["installer"] + ":" + path,
                    "-c",
                    "installer",
                    "--no-preserve",
                ],
                env=env,
                timeout=60,
            )
            await self.live.processes.capture(
                [
                    *await self.live.base(con),
                    "-n",
                    INSTALLER_NAMESPACE,
                    "exec",
                    plan["installer"],
                    "-c",
                    "installer",
                    "--",
                    "chmod",
                    "0555",
                    path,
                ],
                env=env,
                timeout=20,
            )
            start = {
                "kind": "capture-start",
                "source": "envoy.ext_proc",
                "lease": plan["lease"],
                "lease_uid": plan["lease_uid"],
                "cluster_uid": con.cluster_uid,
                "context": con.context,
                "namespace": selection.namespace,
                "pod": selection.pod,
                "pod_uid": selection.pod_uid,
                "node": inventory["pod"]["spec"]["nodeName"],
                "domains": plan["documents"][-1]["spec"]["egress"][1]["toPorts"][0]["serverNames"],
                "expires_at": plan["documents"][0]["data"]["expires_at"],
            }
            if publish is not None:
                await publish(start)
            else:
                capture = CaptureFile(
                    self.live.directory.parent / "captures",
                    con.context,
                    selection.namespace,
                    selection.pod,
                    selection.pod_uid,
                )
                capture.info.update(
                    lease=plan["lease"],
                    lease_uid=plan["lease_uid"],
                    node=inventory["pod"]["spec"]["nodeName"],
                )
                capture.save_manifest()
                capture.append({**start, "schema_version": 1, "capture_id": capture.id})
                stream.capture_status = capture.info
            args = [
                *await self.live.base(con, "0"),
                "-n",
                INSTALLER_NAMESPACE,
                "exec",
                plan["installer"],
                "-c",
                "installer",
                "--",
                path,
                "-lease",
                plan["lease"],
                "-namespace",
                selection.namespace,
                "-pod",
                selection.pod,
                "-pod-uid",
                selection.pod_uid,
                "-lease-uid",
                plan["lease_uid"],
                "-baseline-version",
                baseline_version(inventory["baseline"]),
                "-http-policy-version",
                http_policy_version(inventory),
                "-duration",
                str(max(0, float(plan["documents"][0]["data"]["expires_at"]) - time.time())) + "s",
            ]
            if inventory.get("egress_policy") is not None:
                args.extend(
                    [
                        "-egress-policy-name",
                        inventory["egress_policy"]["metadata"]["name"],
                        "-egress-policy-version",
                        egress_policy_version(inventory),
                    ]
                )
            async for line in self.live.processes.lines(args, env=env, timeout=960):
                if ready_task is not None and ready_task.done():
                    ready_task.result()
                if line is None:
                    raise OperationError(
                        "Capture transport discarded an oversized frame; recording is incomplete."
                    )
                value = json.loads(line)
                if value["kind"] == "ready":
                    plan.update(pid=value["pid"], start_ticks=value["start_ticks"])
                    current = await self.inventory(con, selection, plan)
                    if baseline_version(current["baseline"]) != baseline_version(
                        inventory["baseline"]
                    ):
                        raise OperationError("Baseline changed during capture setup.")
                    if http_policy_version(current) != http_policy_version(inventory):
                        raise OperationError("HTTP/80 policy changed during capture setup.")
                    if egress_policy_version(current) != egress_policy_version(inventory):
                        raise OperationError("Scoped egress changed during capture setup.")
                    await self.patch_label(con, current["pod"], plan["lease"])
                    await self.status(
                        stream,
                        publish,
                        "starting",
                        "Waiting for Cilium to activate the selected Pod's capture route...",
                    )
                    ready_task = asyncio.create_task(
                        self.wait_ready(stream, plan["lease"], publish=publish)
                    )
                    if publish is not None:
                        await publish(value)
                    elif capture is not None:
                        stream.emit(
                            "capture-file",
                            "Full HTTP capture writes private local files.",
                            {
                                "capture_id": capture.id,
                                "path": capture.info["path"],
                                "domains": inventory["domains"],
                            },
                        )
                elif value["kind"] == "error":
                    if publish is not None:
                        await publish(value)
                    raise OperationError(
                        "The node capture lease ended unexpectedly: " + value["message"]
                    )
                elif value["kind"] == "lease-end":
                    expired = value.get("reason") == "expired"
                    if publish is not None:
                        await publish(value)
                    elif capture is not None:
                        capture.append(value, control=True)
                elif publish is not None:
                    if value["kind"] not in ("record-chunk", "trace-end", "trace-error", "health"):
                        raise ValueError("Unknown observational message")
                    await publish(value)
                else:
                    assert capture is not None
                    write = asyncio.create_task(asyncio.to_thread(capture.accept, value))
                    cancelled = False
                    while not write.done():
                        try:
                            await asyncio.shield(write)
                        except asyncio.CancelledError:
                            cancelled = True
                    preview = write.result()
                    if cancelled:
                        raise asyncio.CancelledError
                    if preview:
                        stream.emit(
                            "http-capture",
                            f"Trace {preview['trace']} · {preview['phase']} · full record saved",
                            preview,
                        )
                        stream.status(
                            "streaming",
                            "Recording complete observed HTTP payloads to local files. "
                            "Only the browser preview is shortened; "
                            "files are not per-body truncated.",
                        )
                    stream.changed.set()
            if publish is not None and not expired:
                raise OperationError("HTTP capture transport ended before its lease expired.")
            await self.status(
                stream,
                publish,
                "expired" if expired else "stopped",
                "The bounded node lease ended. Rollover requires a new capture with an explicit "
                "gap; existing connections may keep the previous listener."
                if publish is not None
                else "The node capture lease ended. Local files are retained.",
            )
        except asyncio.CancelledError:
            raise
        except (ValueError, KeyError, TypeError, RecursionError) as error:
            error_text = "Malformed or incomplete HTTP capture framing; recording failed."
            raise OperationError(error_text) from error
        except OSError as error:
            error_text = "Local capture storage failed; recording is incomplete."
            raise OperationError(error_text) from error
        except OperationError as error:
            error_text = error.detail
            raise
        finally:
            if ready_task is not None:
                ready_task.cancel()
                await asyncio.gather(ready_task, return_exceptions=True)

            async def finish() -> None:
                nonlocal error_text
                try:
                    await self.cleanup(stream)
                except OperationError as error:
                    stream.cleanup_error = error.detail
                    error_text = error_text or error.detail
                if capture:
                    try:
                        await asyncio.to_thread(capture.close, error_text)
                    except OSError:
                        stream.cleanup_error = (
                            "Capture file finalization failed; inspect local storage."
                        )
                stream.changed.set()

            cleanup = asyncio.create_task(finish())
            while not cleanup.done():
                try:
                    await asyncio.shield(cleanup)
                except asyncio.CancelledError:
                    continue
            cleanup.result()
            if stream.cleanup_error:
                raise OperationError(stream.cleanup_error)

    async def status(
        self, stream: Stream[C], publish: Publish | None, state: str, message: str
    ) -> None:
        stream.status(state, message)
        if publish is not None:
            await publish({"kind": "capture-state", "state": state, "message": message})

    async def wait_ready(
        self, stream: Stream[C], lease: str, *, publish: Publish | None = None
    ) -> None:
        deadline = time.monotonic() + 60
        selection = stream.selection
        while time.monotonic() < deadline:
            endpoints, _ = await self.live.items(
                stream.connection,
                f"/apis/cilium.io/v2/namespaces/{selection.namespace}/ciliumendpoints",
                fieldSelector="metadata.name=" + selection.pod,
            )
            for endpoint in endpoints:
                status = endpoint.get("status", {})
                if (
                    any(
                        owner.get("uid") == selection.pod_uid
                        for owner in endpoint["metadata"].get("ownerReferences", [])
                    )
                    and status.get("state") == "ready"
                    and "k8s:" + LABEL + "=" + lease in status.get("identity", {}).get("labels", [])
                ):
                    if stream.state == "starting":
                        await self.status(
                            stream,
                            publish,
                            "ready" if publish is not None else "starting",
                            "Full capture attached. Open a NEW HTTPS connection "
                            "to a reviewed domain. "
                            "Existing keep-alive connections may still use the previous listener.",
                        )
                    return
            await asyncio.sleep(1)
        raise OperationError(
            "Cilium did not confirm the capture endpoint identity within 60 seconds."
        )
