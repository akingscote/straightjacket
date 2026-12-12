"""Discover reviewed namespace boundaries from actual admission and network resources."""

import copy
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from straightjacket_profiles import declaration
from straightjacket_profiles.egress import EGRESS_SCOPE, isolate_scoped_egress
from straightjacket_profiles.namespaces import (
    PRE_PROCESSING_SYSTEM_NAMESPACES,
    SYSTEM_NAMESPACES,
    historical_admission_types,
    historical_namespace_scope,
    workload_exclusions,
)

from straightjacket_companion.live import Connection, Live
from straightjacket_companion.processes import OperationError

SCOPE_APIS = {
    "ValidatingAdmissionPolicy": (
        "admissionregistration.k8s.io/v1",
        "validatingadmissionpolicies",
    ),
    "ValidatingAdmissionPolicyBinding": (
        "admissionregistration.k8s.io/v1",
        "validatingadmissionpolicybindings",
    ),
    "CiliumClusterwideNetworkPolicy": ("cilium.io/v2", "ciliumclusterwidenetworkpolicies"),
}


def resource_key(document: dict[str, Any]) -> str:
    return "/".join(
        (
            document["kind"],
            document["metadata"].get("namespace", ""),
            document["metadata"]["name"],
        )
    )


def reservation_documents(repository: Path, *, enabled: bool) -> list[dict[str, Any]]:
    result = []
    for name in (
        "pod-backstop",
        "namespace-backstop",
        "binding-backstop",
        "workload-placement-backstop",
    ):
        document = yaml.safe_load((repository / f"assets/processing/{name}.yaml").read_text())
        if name == "workload-placement-backstop":
            document["spec"]["matchConstraints"]["namespaceSelector"] = {
                "matchExpressions": [
                    {
                        "key": "kubernetes.io/metadata.name",
                        "operator": "NotIn",
                        "values": list(SYSTEM_NAMESPACES),
                    }
                ]
            }
        for variable in document["spec"].get("variables", []):
            if variable["name"] == "processingEnabled":
                variable["expression"] = "true" if enabled else "false"
        result.extend(
            [
                document,
                {
                    "apiVersion": "admissionregistration.k8s.io/v1",
                    "kind": "ValidatingAdmissionPolicyBinding",
                    "metadata": {"name": document["metadata"]["name"]},
                    "spec": {
                        "policyName": document["metadata"]["name"],
                        "validationActions": ["Deny"],
                    },
                },
            ]
        )
    network = yaml.safe_load((repository / "assets/processing/default-deny.yaml").read_text())
    if enabled:
        del network["spec"]["ingressDeny"]
        del network["spec"]["egressDeny"]
    return [*result, network]


@dataclass(frozen=True)
class NamespaceScope:
    mode: Literal["legacy", "disabled", "enabled"]
    system: frozenset[str]
    fingerprint: str
    scoped_egress: bool = False

    def platform(self, current: dict[str, Any]) -> dict[str, Any]:
        document = historical_namespace_scope(current) if self.mode == "legacy" else current
        return isolate_scoped_egress(document) if self.scoped_egress else document

    def accepts_platform(self, document: dict[str, Any], current: dict[str, Any]) -> bool:
        expected = [self.platform(current)]
        if self.mode == "disabled":
            historical = historical_namespace_scope(current)
            expected.append(isolate_scoped_egress(historical) if self.scoped_egress else historical)
        expected.extend(historical_admission_types(candidate) for candidate in tuple(expected))
        effective = isolate_scoped_egress(document) if self.scoped_egress else document
        return any(declaration(effective) == declaration(candidate) for candidate in expected)

    def check_policy(self, document: dict[str, Any], current: dict[str, Any] | None = None) -> None:
        exclusions = workload_exclusions(document)
        new_scope = exclusions == frozenset(SYSTEM_NAMESPACES)
        old_scope = exclusions == frozenset(PRE_PROCESSING_SYSTEM_NAMESPACES)
        if current is not None:
            old = historical_namespace_scope(current)
            changed = declaration(current) != declaration(old)
            new_scope |= changed and declaration(document) == declaration(current)
            old_scope |= changed and declaration(document) == declaration(old)
        if self.mode == "legacy" and new_scope:
            raise OperationError(
                "Processing-exempt profiles require the installed always-on processing "
                "reservation guards. Upgrade the platform through reviewed Pulumi first.",
                409,
            )
        if self.mode == "enabled" and old_scope:
            raise OperationError(
                "Historical workload scope would target enabled processing. Select a "
                "processing-compatible profile; the companion cannot change this boundary.",
                409,
            )

    def effective(self, document: dict[str, Any], current: dict[str, Any] | None) -> dict[str, Any]:
        if current is not None:
            scoped = self.platform(current)
            if declaration(document) == declaration(historical_admission_types(scoped)):
                return {**copy.deepcopy(scoped), "metadata": copy.deepcopy(document["metadata"])}
        if (
            self.mode == "disabled"
            and current is not None
            and declaration(document)
            in (
                declaration(historical_namespace_scope(current)),
                declaration(historical_admission_types(historical_namespace_scope(current))),
            )
        ):
            return {**copy.deepcopy(current), "metadata": copy.deepcopy(document["metadata"])}
        return document


class NamespaceScopeReader:
    def __init__(self, live: Live) -> None:
        self.live = live
        self.repository = live.tools.directory.parents[1]

    async def read(self, connection: Connection) -> NamespaceScope:
        found = {}
        await self.live.check_identity(connection)
        for kind, (version, resource) in SCOPE_APIS.items():
            items, _ = await self.live.items(connection, f"/apis/{version}/{resource}")
            for item in items:
                document = {**item, "apiVersion": version, "kind": kind}
                found[resource_key(document)] = document
        return self.from_inventory(found)

    def from_inventory(self, inventory: dict[str, dict[str, Any]]) -> NamespaceScope:
        evidence = {}

        def require(expected: dict[str, Any]) -> dict[str, Any]:
            key = resource_key(expected)
            actual = inventory.get(key)
            metadata = actual.get("metadata", {}) if actual else {}
            status = actual.get("status", {}) if actual else {}
            if (
                actual is None
                or not metadata.get("uid")
                or not metadata.get("resourceVersion")
                or metadata.get("deletionTimestamp")
                or declaration(actual) != declaration(expected)
                or status.get("typeChecking", {}).get("expressionWarnings")
                or any(
                    condition.get("status") == "False"
                    and condition.get("type") in ("Valid", "Ready", "Accepted")
                    for condition in status.get("conditions", [])
                )
            ):
                raise OperationError(
                    f"Cannot verify installed namespace scope: {key} is missing, changed or "
                    "invalid. Repair admission and processing reservation guards with "
                    "reviewed Pulumi; labels and profile records are not sufficient.",
                    409,
                )
            # Profile loads may legitimately update version annotations. Keep the
            # capability fingerprint stable for those writes, not for replacement
            # or changed security declarations; profile inventory separately fences RVs.
            evidence[key] = (metadata["uid"], declaration(actual))
            return actual

        gvisor = yaml.safe_load(
            (self.repository / "assets/policies/kyverno/gvisor-backstop.yaml").read_text()
        )
        actual = inventory.get(resource_key(gvisor))
        legacy = actual is not None and declaration(actual) == declaration(
            historical_namespace_scope(gvisor)
        )
        require(historical_namespace_scope(gvisor) if legacy else gvisor)
        require(
            yaml.safe_load(
                (
                    self.repository / "assets/policies/kyverno/gvisor-backstop-binding.yaml"
                ).read_text()
            )
        )
        expected = reservation_documents(self.repository, enabled=False)
        if legacy:
            if any(resource_key(document) in inventory for document in expected):
                raise OperationError(
                    "Namespace scope is mid-migration. Complete the reviewed Pulumi "
                    "reservation/exclusion update before changing workload policies.",
                    409,
                )
            mode: Literal["legacy", "disabled", "enabled"] = "legacy"
        else:
            pod_guard = inventory.get(resource_key(expected[0]), {})
            flags = [
                variable.get("expression")
                for variable in pod_guard.get("spec", {}).get("variables", [])
                if variable.get("name") == "processingEnabled"
            ]
            if flags not in (["true"], ["false"]):
                raise OperationError(
                    "Always-on processing reservation capability is missing or unrecognized. "
                    "Repair with reviewed Pulumi before changing workload policies.",
                    409,
                )
            mode = "enabled" if flags == ["true"] else "disabled"
            for document in reservation_documents(self.repository, enabled=mode == "enabled"):
                require(document)
        baseline = inventory.get(
            "CiliumClusterwideNetworkPolicy//non-system-dns-https-allowlist", {}
        )
        scoped_egress = {"key": "k8s:" + EGRESS_SCOPE, "operator": "DoesNotExist"} in baseline.get(
            "spec", {}
        ).get("endpointSelector", {}).get("matchExpressions", [])
        fingerprint = hashlib.sha256(
            json.dumps([mode, evidence, scoped_egress], sort_keys=True).encode()
        ).hexdigest()
        return NamespaceScope(
            mode,
            frozenset(PRE_PROCESSING_SYSTEM_NAMESPACES if legacy else SYSTEM_NAMESPACES),
            fingerprint,
            scoped_egress,
        )
