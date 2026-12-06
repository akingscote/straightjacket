"""Scoped Cilium policy bundles with reviewed, version-checked writes."""

import hashlib
import json
import re
import secrets
import tempfile
import time
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from straightjacket_companion.commands import allowed_domains, dns_label
from straightjacket_companion.live import Connection, Live
from straightjacket_companion.namespace_scope import NamespaceScope, NamespaceScopeReader
from straightjacket_companion.networking import endpoint_labels, port_list
from straightjacket_companion.operations import Job
from straightjacket_companion.processes import OperationError

MANAGED = "straightjacket.dev/managed-by"
BUNDLE = "straightjacket.dev/policy-bundle"
API = "/apis/cilium.io/v2"


class Endpoint(BaseModel):
    model_config = ConfigDict(extra="forbid")
    namespace: str = Field(min_length=1, max_length=63)
    labels: str = Field(min_length=1, max_length=2048)

    @model_validator(mode="after")
    def valid(self) -> "Endpoint":
        dns_label(self.namespace, "Namespace")
        for key in endpoint_labels(self.labels):
            if ":" in key or key.startswith(("io.cilium.", "io.kubernetes.")):
                raise ValueError("Use application labels without Cilium/internal prefixes.")
        return self

    def match(self, peer: bool = False) -> dict[str, str]:
        values = {"k8s:" + key: value for key, value in endpoint_labels(self.labels).items()}
        if peer:
            values["k8s:io.kubernetes.pod.namespace"] = self.namespace
        return values


class Inspection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    server_names: list[str] = Field(min_length=1, max_length=20)
    terminating_secret: str = Field(min_length=1, max_length=63)
    upstream_secret: str = Field(min_length=1, max_length=63)

    @model_validator(mode="after")
    def valid(self) -> "Inspection":
        allowed_domains(self.server_names)
        dns_label(self.terminating_secret, "Terminating TLS Secret")
        dns_label(self.upstream_secret, "Upstream trust Secret")
        if self.terminating_secret in ("lab-root-ca", "lab-origin-trust"):
            raise ValueError("Public trust Secrets cannot be used as terminating key material.")
        if self.upstream_secret in ("lab-root-ca", "lab-proxy-tls"):
            raise ValueError(
                "Use a dedicated public upstream trust bundle, not lab signing/proxy material."
            )
        return self


class NetworkBundle(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=30)
    source: Endpoint
    destination: Endpoint | None = None
    pair_protocol: Literal["TCP", "UDP"] = "TCP"
    pair_ports: list[str] = Field(default_factory=lambda: ["443"], min_length=1, max_length=20)
    pair_tls: Inspection | None = None
    egress_tls: Inspection | None = None
    detail: Literal["summary", "detailed"] = "detailed"
    minimum_severity: Literal["trace", "debug", "info", "warn", "error", "critical"] = "trace"

    @model_validator(mode="after")
    def valid(self) -> "NetworkBundle":
        dns_label(self.name, "Bundle name")
        port_list(self.pair_ports)
        if self.destination is None and self.egress_tls is None:
            raise ValueError("Select a Pod pair, inspected external egress, or both.")
        if self.pair_tls and (self.destination is None or self.pair_protocol != "TCP"):
            raise ValueError("Pod-pair TLS inspection requires a selected TCP destination.")
        return self

    def manifests(self, bundle_id: str) -> list[dict[str, Any]]:
        def manifest(namespace: str, suffix: str, selector: dict, rules: dict) -> dict:
            return {
                "apiVersion": "cilium.io/v2",
                "kind": "CiliumNetworkPolicy",
                "metadata": {
                    "name": "sj-companion-" + self.name + suffix,
                    "namespace": namespace,
                    "labels": {MANAGED: "companion", BUNDLE: bundle_id},
                    "annotations": {
                        "straightjacket.dev/view-detail": self.detail,
                        "straightjacket.dev/view-minimum-severity": self.minimum_severity,
                    },
                },
                "spec": {"endpointSelector": {"matchLabels": selector}, **rules},
            }

        def ports(protocol: str, values: list[str], tls: Inspection | None = None) -> dict:
            result: dict[str, Any] = {"ports": []}
            for value in values:
                first, separator, last = value.partition("-")
                result["ports"].append(
                    {
                        "port": str(int(first)),
                        "protocol": protocol,
                        **({"endPort": int(last)} if separator else {}),
                    }
                )
            if tls:
                result.update(
                    {
                        "serverNames": tls.server_names,
                        "terminatingTLS": {
                            "secret": {
                                "namespace": "straightjacket-system",
                                "name": tls.terminating_secret,
                            }
                        },
                        "originatingTLS": {
                            "secret": {
                                "namespace": "straightjacket-system",
                                "name": tls.upstream_secret,
                            }
                        },
                        "rules": {
                            "http": [
                                {"host": "^" + re.escape(name) + r"(?::[0-9]+)?$"}
                                for name in tls.server_names
                            ]
                        },
                    }
                )
            return result

        egress: list[dict] = []
        output = []
        dns_names: set[str] = set()
        if self.destination:
            egress.append(
                {
                    "toEndpoints": [{"matchLabels": self.destination.match(peer=True)}],
                    "toPorts": [ports(self.pair_protocol, self.pair_ports, self.pair_tls)],
                }
            )
            output.append(
                manifest(
                    self.destination.namespace,
                    "-ingress",
                    self.destination.match(),
                    {
                        "ingress": [
                            {
                                "fromEndpoints": [{"matchLabels": self.source.match(peer=True)}],
                                "toPorts": [ports(self.pair_protocol, self.pair_ports)],
                            }
                        ],
                    },
                )
            )
            if self.pair_tls:
                dns_names.update(self.pair_tls.server_names)
        if self.egress_tls:
            dns_names.update(self.egress_tls.server_names)
            egress.append(
                {
                    "toFQDNs": [{"matchName": name} for name in self.egress_tls.server_names],
                    "toPorts": [ports("TCP", ["443"], self.egress_tls)],
                }
            )
        if dns_names:
            egress.append(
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
                                {"port": "53", "protocol": protocol} for protocol in ("UDP", "TCP")
                            ],
                            "rules": {"dns": [{"matchName": name} for name in sorted(dns_names)]},
                        }
                    ],
                }
            )
        output.append(
            manifest(self.source.namespace, "-egress", self.source.match(), {"egress": egress})
        )
        return output


class PolicyWorkbench:
    def __init__(self, live: Live, system_namespaces: list[str]) -> None:
        self.live, self.system_namespaces = live, system_namespaces
        self.scope_reader = NamespaceScopeReader(live)
        self.plans: dict[str, dict[str, Any]] = {}

    async def inventory(
        self, connection: Connection, value: NetworkBundle
    ) -> tuple[list[dict], dict, NamespaceScope]:
        await self.live.check_identity(connection)
        scope = await self.scope_reader.read(connection)
        matched = {}
        for role, endpoint in (("source", value.source), ("destination", value.destination)):
            if endpoint is None:
                continue
            if endpoint.namespace in {
                *self.system_namespaces,
                *scope.system,
                "straightjacket-processing",
            }:
                raise OperationError("Network bundles cannot select platform namespaces.", 422)
            namespace = await self.live.raw(connection, "/api/v1/namespaces/" + endpoint.namespace)
            if (
                namespace["metadata"].get("labels", {}).get("pod-security.kubernetes.io/enforce")
                != "restricted"
            ):
                raise OperationError(
                    "The selected namespace must enforce restricted Pod Security.", 409
                )
            pods, _ = await self.live.items(
                connection,
                f"/api/v1/namespaces/{endpoint.namespace}/pods",
                labelSelector=endpoint.labels.replace("\n", ","),
            )
            if not pods or any(
                pod["spec"].get("runtimeClassName") != "gvisor"
                or any(pod["spec"].get(flag) for flag in ("hostNetwork", "hostPID", "hostIPC"))
                for pod in pods
            ):
                raise OperationError("Each selector must match existing gVisor Pods only.", 409)
            matched[role] = sorted(pod["metadata"]["uid"] for pod in pods)
        bundle_id = hashlib.sha256(
            (connection.cluster_uid + "/" + value.name).encode()
        ).hexdigest()[:24]
        existing, _ = await self.live.items(
            connection, API + "/ciliumnetworkpolicies", labelSelector=f"{BUNDLE}={bundle_id}"
        )
        return existing, matched, scope

    async def invoke(
        self, connection: Connection, verb: str, document: dict, dry_run: bool
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="sj-policy-") as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps(document))
            path.chmod(0o600)
            args = [*await self.live.base(connection), verb, "-f", str(path), "-o", "name"]
            if dry_run:
                args.append("--dry-run=server")
            await self.live.processes.capture(
                args,
                env=self.live.environment_for(connection.context),
                timeout=45,
            )

    async def plan(self, connection: Connection, value: NetworkBundle) -> dict[str, Any]:
        existing, matched, scope = await self.inventory(connection, value)
        bundle_id = hashlib.sha256(
            (connection.cluster_uid + "/" + value.name).encode()
        ).hexdigest()[:24]
        documents = value.manifests(bundle_id)
        indexed = {
            (item["metadata"]["namespace"], item["metadata"]["name"]): item for item in existing
        }
        desired = {(item["metadata"]["namespace"], item["metadata"]["name"]) for item in documents}
        if indexed.keys() - desired:
            raise OperationError(
                "This bundle already has another namespace/scope. Keep its scope or remove "
                "those owned policies manually before reusing its name.",
                409,
            )
        versions = {}
        for document in documents:
            key = (document["metadata"]["namespace"], document["metadata"]["name"])
            old = indexed.get(key)
            if old:
                if old["metadata"].get("labels", {}).get(MANAGED) != "companion":
                    raise OperationError("A matching policy is not companion-owned.", 409)
                if old["metadata"].get("ownerReferences"):
                    raise OperationError(
                        "A controller owns this policy; update it through that controller.", 409
                    )
                for field in ("labels", "annotations"):
                    document["metadata"][field] = {
                        **old["metadata"].get(field, {}),
                        **document["metadata"][field],
                    }
                if old["metadata"].get("finalizers"):
                    document["metadata"]["finalizers"] = old["metadata"]["finalizers"]
                versions["/".join(key)] = old["metadata"]["resourceVersion"]
                document["metadata"].update(
                    resourceVersion=old["metadata"]["resourceVersion"],
                    uid=old["metadata"]["uid"],
                )
            await self.invoke(connection, "replace" if old else "create", document, True)
        now = time.monotonic()
        self.plans = {key: plan for key, plan in self.plans.items() if now - plan["created"] < 120}
        if len(self.plans) >= 20:
            raise OperationError("Too many policy reviews are pending. Wait two minutes.", 429)
        identifier = secrets.token_urlsafe(24)
        self.plans[identifier] = {
            "created": now,
            "owner": connection.owner,
            "connection": connection.id,
            "input": value,
            "documents": documents,
            "versions": versions,
            "matched": matched,
            "namespace_scope": scope.fingerprint,
        }
        return {
            "id": identifier,
            "context": connection.context,
            "matched_pods": {k: len(v) for k, v in matched.items()},
            "yaml": yaml.safe_dump_all(documents, sort_keys=False),
            "previous_yaml": yaml.safe_dump_all(
                [
                    {
                        "apiVersion": item["apiVersion"],
                        "kind": item["kind"],
                        "metadata": item["metadata"],
                        "spec": item["spec"],
                    }
                    for item in existing
                ],
                sort_keys=False,
            ),
            "warning": "Adds/replaces only this companion-owned Cilium bundle. Allows are "
            "additive across all policies; this does not remove broader existing allows. "
            "A network-policy change can interrupt connections, but does not restart Pods/nodes. "
            "TLS Secret contents are not read or validated here; certificates and "
            "client/upstream trust must already match the specified names. "
            "Viewer severity/detail annotations do not change collectors or daemon verbosity.",
            "expires_seconds": 120,
        }

    async def apply(self, job: Job, connection: Connection, identifier: str) -> dict:
        plan = self.plans.get(identifier)
        if (
            not plan
            or plan["owner"] != connection.owner
            or plan["connection"] != connection.id
            or time.monotonic() - plan["created"] > 120
        ):
            raise OperationError(
                "The network review expired or belongs to another connection.", 409
            )
        del self.plans[identifier]
        existing, matched, scope = await self.inventory(connection, plan["input"])
        versions = {
            item["metadata"]["namespace"] + "/" + item["metadata"]["name"]: item["metadata"][
                "resourceVersion"
            ]
            for item in existing
        }
        if (
            versions != plan["versions"]
            or matched != plan["matched"]
            or scope.fingerprint != plan["namespace_scope"]
        ):
            raise OperationError(
                "Policies or matched Pod instances changed. Review again; nothing was applied.", 409
            )
        job.result = {"applied": [], "enforcement_verified": False}
        for document in plan["documents"]:
            name = document["metadata"]["namespace"] + "/" + document["metadata"]["name"]
            job.progress("Applying reviewed policy " + name)
            try:
                if (await self.scope_reader.read(connection)).fingerprint != plan[
                    "namespace_scope"
                ]:
                    raise OperationError("Namespace scope changed after review. Review again.", 409)
                await self.invoke(
                    connection,
                    "replace" if "resourceVersion" in document["metadata"] else "create",
                    document,
                    False,
                )
            except OperationError as error:
                raise OperationError(
                    f"Policy apply stopped; {len(job.result['applied'])} policy resources "
                    "were written. "
                    "No automatic rollback was attempted. " + error.detail,
                ) from error
            job.result["applied"].append(name)
        return job.result
