"""Reviewed reconciliation of owned workload policies; never platform takeover."""

import copy
import hashlib
import json
import re
import secrets
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import yaml
from fastapi import HTTPException
from straightjacket_profiles import APIS, EDITABLE, NativePolicies, declaration
from straightjacket_profiles.analysis import compile_dns_policy
from straightjacket_profiles.egress import isolate_scoped_egress
from straightjacket_profiles.inspection import compile_policy
from straightjacket_profiles.namespaces import SYSTEM_NAMESPACES, validation_policy
from straightjacket_profiles.policies import ANNOTATIONS, stamp, validate_bindings

from straightjacket_companion.inspection import InspectionCertificates
from straightjacket_companion.live import Connection, Live
from straightjacket_companion.models import documents, identity
from straightjacket_companion.namespace_scope import NamespaceScope, NamespaceScopeReader
from straightjacket_companion.operations import Job
from straightjacket_companion.policy_workbench import PolicyWorkbench
from straightjacket_companion.processes import OperationError
from straightjacket_companion.profiles import (
    PolicyProfiles,
    policy_key,
    profile_documents,
    technology_for,
)

MANAGER = "straightjacket.dev/managed-by"
SCOPE = "straightjacket.dev/profile-scope"
RECORD_NAMESPACE = "straightjacket-system"
RECORD_NAME = "straightjacket-profile"
RECORD_PATH = f"/api/v1/namespaces/{RECORD_NAMESPACE}/configmaps"
DNS_KEY = "CiliumClusterwideNetworkPolicy//non-system-dns-https-allowlist"


def matches(actual: dict[str, Any], desired: dict[str, Any]) -> bool:
    return (
        all(actual.get(key) == desired.get(key) for key in ("apiVersion", "kind"))
        and (declaration(actual) == declaration(desired))
        and all(
            actual["metadata"].get(field, {}).get(key) == value
            for field in ("labels", "annotations")
            for key, value in desired["metadata"].get(field, {}).items()
        )
    )


class ProfileLoader(NativePolicies):
    def __init__(self, live: Live, profiles: PolicyProfiles, system: list[str]) -> None:
        super().__init__(frozenset(SYSTEM_NAMESPACES), observations=profiles.observations)
        self.live, self.profiles = live, profiles
        self.workbench = PolicyWorkbench(live, system)
        self.inspection = InspectionCertificates(live, self.workbench)
        self.scope_reader = NamespaceScopeReader(live)
        self.platform_documents = {
            key: documents(text)[0] for key, text in profiles.platform.items()
        }
        self.plans: dict[str, dict[str, Any]] = {}

    def validate(
        self,
        document: dict[str, Any],
        *,
        scope: NamespaceScope | None = None,
        removal: bool = False,
    ) -> None:
        try:
            if scope is not None and not removal:
                scope.check_policy(document)
            super().validate(
                validation_policy(
                    document,
                    processing_enabled=not removal and (scope is None or scope.mode == "enabled"),
                )
            )
        except ValueError as error:
            raise OperationError(str(error), 422) from error

    @staticmethod
    def scope(connection: Connection) -> str:
        return hashlib.sha256(connection.cluster_uid.encode()).hexdigest()[:24]

    def owned(self, document: dict[str, Any], connection: Connection) -> bool:
        metadata = document["metadata"]
        labels = metadata.get("labels", {})
        return (
            (
                labels.get(MANAGER) == "companion-profiles"
                and labels.get(SCOPE) == self.scope(connection)
                or labels.get(MANAGER) == "profile-bundles"
                and bool(labels.get("straightjacket.dev/policy-profile"))
            )
            and metadata["name"].startswith("sj-profile-")
            and not metadata.get("ownerReferences")
            and document["kind"] in EDITABLE
            and metadata.get("namespace", "") not in self.system
        )

    @staticmethod
    def with_dns(document: dict[str, Any], rules: list[dict[str, str]]) -> dict[str, Any]:
        try:
            return compile_dns_policy(document, rules)
        except ValueError as error:
            raise OperationError(str(error), 409) from error

    def desired(
        self, profile: dict[str, Any], scope: NamespaceScope | None = None, *, managed: bool = False
    ) -> dict[str, dict[str, Any]]:
        native = profile_documents(profile["policies"])
        result = {
            policy_key(document): (
                scope.effective(document, self.platform_documents.get(policy_key(document)))
                if scope is not None
                else document
            )
            for document in native
        }
        if DNS_KEY in result and "dns_rules" in profile:
            result[DNS_KEY] = self.with_dns(result[DNS_KEY], profile["dns_rules"])
        if scope is not None and scope.scoped_egress:
            result = {key: isolate_scoped_egress(document) for key, document in result.items()}
        if profile.get("bindings") is not None:
            bindings = validate_bindings(
                profile["bindings"],
                native,
                self.profiles.catalog,
            )
            for binding in bindings:
                result[binding["key"]] = stamp(result[binding["key"]], binding)
        if managed:
            result = {
                key: compile_policy(document)[0] if key not in self.profiles.platform else document
                for key, document in result.items()
            }
        return result

    async def record(self, connection: Connection) -> dict[str, Any] | None:
        items, _ = await self.live.items(
            connection, RECORD_PATH, fieldSelector="metadata.name=" + RECORD_NAME
        )
        if not items:
            return None
        if len(items) != 1:
            raise OperationError("The cluster profile record is ambiguous.", 409)
        record = items[0]
        metadata, data = record.get("metadata", {}), record.get("data", {})
        if (
            metadata.get("name") != RECORD_NAME
            or metadata.get("namespace") != RECORD_NAMESPACE
            or metadata.get("labels", {}).get(MANAGER) != "profile-bundles"
            or metadata.get("ownerReferences")
            or metadata.get("finalizers")
            or not metadata.get("uid")
            or not metadata.get("resourceVersion")
            or data.get("format") != "straightjacket.profile/v1"
            or not isinstance(data.get("name"), str)
            or not isinstance(data.get("id"), str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", data["id"])
            or not isinstance(data.get("version"), str)
            or not re.fullmatch(r"[1-9][0-9]{0,8}", data["version"])
            or not isinstance(data.get("digest"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", data["digest"])
        ):
            raise OperationError(
                "The reserved cluster profile record is invalid or not owned.", 409
            )
        return {**record, "apiVersion": "v1", "kind": "ConfigMap"}

    def deployment(self, record: dict[str, Any] | None) -> dict[str, Any]:
        if record is None:
            return {"state": "unrecorded", "deployed": None, "latest": None}
        deployed = {**record["data"], "version": int(record["data"]["version"])}
        try:
            latest = self.profiles.files.get(deployed["id"])
        except HTTPException as error:
            if error.status_code != 404:
                raise
            deleted = (self.profiles.files.directory(deployed["id"]) / "deleted.json").exists()
            return {
                "state": "deleted" if deleted else "unavailable",
                "deployed": deployed,
                "latest": None,
            }
        state = (
            "current"
            if deployed["version"] == latest["version"] and deployed["digest"] == latest["digest"]
            else "outdated"
            if deployed["version"] < latest["version"]
            else "mismatch"
        )
        return {
            "state": state,
            "deployed": deployed,
            "latest": {key: latest[key] for key in ("id", "name", "version", "digest")},
        }

    @staticmethod
    def marker(profile: dict[str, Any], previous: dict[str, Any] | None) -> dict[str, Any]:
        metadata = {
            key: value
            for key, value in (previous or {}).get("metadata", {}).items()
            if key in {"name", "namespace", "labels", "annotations", "uid", "resourceVersion"}
        }
        metadata.update(name=RECORD_NAME, namespace=RECORD_NAMESPACE)
        metadata["labels"] = {**metadata.get("labels", {}), MANAGER: "profile-bundles"}
        return {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": metadata,
            "data": {
                **(previous or {}).get("data", {}),
                "format": "straightjacket.profile/v1",
                "id": profile["id"],
                "name": profile["name"],
                "version": str(profile["revision"]),
                "digest": profile["digest"],
            },
        }

    async def inventory(
        self, connection: Connection
    ) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
        await self.live.check_identity(connection)
        found = {}
        failures = {}
        for kind, (version, resource) in APIS.items():
            try:
                items, _ = await self.live.items(connection, f"/apis/{version}/{resource}")
            except OperationError as error:
                failures[kind] = error.detail
                continue
            for item in items:
                item = {**item, "kind": kind, "apiVersion": version}
                found[policy_key(item)] = item
        return found, failures

    @staticmethod
    def invalid(document: dict[str, Any]) -> bool:
        return any(
            item.get("type") in ("Valid", "Ready") and item.get("status") == "False"
            for item in document.get("status", {}).get("conditions", [])
        )

    def states(
        self,
        profile: dict[str, Any],
        inventory: dict[str, dict[str, Any]],
        failures: dict[str, str],
        scope: NamespaceScope | None = None,
        *,
        managed: bool = False,
    ) -> list[dict[str, Any]]:
        rows = []
        for key, doc in self.desired(profile, scope, managed=managed).items():
            actual = inventory.get(key)
            state = (
                "missing"
                if actual is None
                else ("implemented" if matches(actual, doc) else "different")
            )
            if doc["kind"] in failures:
                state = "unknown"
            elif doc["kind"] not in APIS:
                state = "unsupported"
            elif actual and self.invalid(actual):
                state = "invalid"
            rows.append(
                {
                    "key": key,
                    "technology": technology_for(doc["kind"]),
                    "state": state,
                    "version": doc["metadata"].get("annotations", {}).get(ANNOTATIONS["version"]),
                    "installed_version": (
                        actual["metadata"].get("annotations", {}).get(ANNOTATIONS["version"])
                        if actual
                        else None
                    ),
                    "platform": key in self.profiles.platform,
                }
            )
        return rows

    async def observe(self, connection: Connection, identifier: str) -> dict[str, Any]:
        profile = self.profiles.get(identifier)
        inventory, failures = await self.inventory(connection)
        scope = self.observed_scope(inventory, failures)
        managed = False
        try:
            managed = await self.inspection.configuration(connection) is not None
        except OperationError as error:
            failures["inspection"] = error.detail
        if scope is not None:
            try:
                for document in profile_documents(profile["policies"]):
                    scope.check_policy(document, self.platform_documents.get(policy_key(document)))
            except OperationError as error:
                failures["profile scope"] = error.detail
        return {
            "profile": identifier,
            "revision": profile["revision"],
            "cluster_uid": connection.cluster_uid,
            "policies": self.states(profile, inventory, failures, scope, managed=managed),
            "checked_at": self.profiles.store.now(),
            "enforcement_verified": False,
            "errors": failures,
        }

    async def active(self, connection: Connection) -> dict[str, Any]:
        inventory, failures = await self.inventory(connection)
        scope = self.observed_scope(inventory, failures)
        managed = False
        try:
            managed = await self.inspection.configuration(connection) is not None
        except OperationError as error:
            failures["inspection"] = error.detail
        applied = self.profiles.applied(connection.profile)
        if applied and applied["cluster_uid"] != connection.cluster_uid:
            applied = None
        baseline = self.profiles.get(self.profiles.baseline_id)
        owned = {key for key, document in inventory.items() if self.owned(document, connection)}
        active = None
        source = None
        candidates = ([applied] if applied else []) + [baseline]
        deployment = {"state": "unknown", "deployed": None, "latest": None}
        unavailable = bool(applied and applied["policies"] is None)
        try:
            record = await self.record(connection)
            deployment = self.deployment(record)
            if record:
                data = record["data"]
                value = self.profiles.files.get(
                    data["id"], int(data["version"]), include_deleted=True
                )
                if value["digest"] != data["digest"]:
                    raise ValueError("The recorded bundle checksum differs from this repository.")
                candidates = [
                    {
                        **value,
                        "revision": value["version"],
                        "deleted": deployment["state"] == "deleted",
                    }
                ]
                unavailable = False
        except HTTPException as error:
            if error.status_code != 404:
                raise
            failures["profile record"] = "The recorded profile version is unavailable locally."
        except (OperationError, ValueError) as error:
            failures["profile record"] = (
                error.detail if isinstance(error, OperationError) else str(error)
            )
        if not failures and not unavailable:
            for profile in candidates:
                if scope is not None:
                    try:
                        for document in profile_documents(profile["policies"]):
                            scope.check_policy(
                                document, self.platform_documents.get(policy_key(document))
                            )
                    except OperationError as error:
                        failures["profile scope"] = error.detail
                        continue
                keys = {policy_key(documents(text)[0]) for text in profile["policies"]}
                rows = self.states(profile, inventory, failures, scope, managed=managed)
                if rows and owned <= keys and all(row["state"] == "implemented" for row in rows):
                    failures.pop("profile scope", None)
                    active = {key: profile[key] for key in ("id", "name", "baseline", "revision")}
                    active["deleted"] = profile.get("deleted", False)
                    source = (
                        "loaded"
                        if applied
                        and active["id"] == applied["id"]
                        and active["revision"] == applied["revision"]
                        else "recorded"
                        if deployment["deployed"]
                        else "observed"
                    )
                    break
        return {
            "active": active,
            "source": source,
            "last_loaded": (
                {
                    key: applied[key]
                    for key in ("id", "name", "baseline", "revision", "loaded_at", "deleted")
                }
                if applied
                else None
            ),
            "state": "matched" if active else "unknown" if failures or unavailable else "different",
            "errors": failures,
            "checked_at": self.profiles.store.now(),
            "cluster_uid": connection.cluster_uid,
            "enforcement_verified": False,
            "deployment": deployment,
        }

    def observed_scope(
        self, inventory: dict[str, dict[str, Any]], failures: dict[str, str]
    ) -> NamespaceScope | None:
        try:
            return self.scope_reader.from_inventory(inventory)
        except OperationError as error:
            failures["namespace scope"] = error.detail
            return None

    async def guards(self, connection: Connection, scope: NamespaceScope) -> dict[str, Any]:
        namespaces, _ = await self.live.items(connection, "/api/v1/namespaces")
        pods, _ = await self.live.items(connection, "/api/v1/pods")
        nodes = await self.live.nodes(connection)
        eligible = {
            node["name"] for node in nodes if node["pool"] == "workloads" and node["gvisor_ready"]
        }
        workload = {
            item["metadata"]["name"]: item
            for item in namespaces
            if item["metadata"]["name"] not in scope.system
        }
        if any(
            item["metadata"].get("labels", {}).get("pod-security.kubernetes.io/enforce")
            != "restricted"
            for item in workload.values()
        ):
            raise OperationError(
                "Every workload namespace must enforce restricted Pod Security.", 409
            )
        for pod in pods:
            if pod["metadata"]["namespace"] in scope.system:
                continue
            spec = pod["spec"]
            if (
                spec.get("runtimeClassName") != "gvisor"
                or any(spec.get(flag) for flag in ("hostNetwork", "hostPID", "hostIPC"))
                or (spec.get("nodeName") and spec["nodeName"] not in eligible)
            ):
                raise OperationError(
                    "Workload preflight found a Pod outside the gVisor boundary.", 409
                )
        return {
            "namespace_scope": scope.fingerprint,
            "captures": sorted(
                pod["metadata"]["uid"]
                for pod in pods
                if pod["metadata"].get("labels", {}).get("straightjacket.dev/body-capture")
                and pod["metadata"]["namespace"] not in scope.system
            ),
            "namespaces": sorted(
                (name, item["metadata"].get("uid"), item["metadata"].get("resourceVersion"))
                for name, item in workload.items()
            ),
            "pods": sorted(
                (
                    pod["metadata"]["namespace"],
                    pod["metadata"]["name"],
                    pod["metadata"]["uid"],
                    pod["metadata"].get("resourceVersion"),
                )
                for pod in pods
                if pod["metadata"]["namespace"] not in scope.system
            ),
            "nodes": sorted((node["name"], node["pool"], node["gvisor_ready"]) for node in nodes),
        }

    def namespaces_for(self, document: dict[str, Any]) -> set[str]:
        names = (
            {document["metadata"]["namespace"]} if document["metadata"].get("namespace") else set()
        )

        def visit(value: Any) -> None:
            if isinstance(value, dict):
                if (
                    value.get("key")
                    in ("k8s:io.kubernetes.pod.namespace", "kubernetes.io/metadata.name")
                    and value.get("operator") == "In"
                ):
                    names.update(value.get("values", []))
                labels = value.get("matchLabels")
                if isinstance(labels, dict):
                    namespace = labels.get("k8s:io.kubernetes.pod.namespace")
                    if namespace and namespace not in self.system:
                        names.add(namespace)
                for item in value.values():
                    visit(item)
            elif isinstance(value, list):
                for item in value:
                    visit(item)

        visit(document["spec"])
        for name in names:
            self.namespace(name)
        return names

    async def delete(self, connection: Connection, document: dict[str, Any], dry: bool) -> None:
        kind, namespace, name = identity(document)
        version, resource = APIS[kind]
        path = (
            f"/apis/{version}/"
            + ("namespaces/" + quote(namespace, safe="") + "/" if namespace else "")
            + resource
            + "/"
            + quote(name, safe="")
        )
        if dry:
            path += "?dryRun=All"
        metadata = document["metadata"]
        options = {
            "apiVersion": "v1",
            "kind": "DeleteOptions",
            "preconditions": {
                "uid": metadata["uid"],
                "resourceVersion": metadata["resourceVersion"],
            },
        }
        with tempfile.TemporaryDirectory(prefix="sj-profile-delete-") as directory:
            source = Path(directory) / "preconditions.json"
            source.write_text(json.dumps(options))
            source.chmod(0o600)
            await self.live.processes.capture(
                [*await self.live.base(connection), "delete", "--raw=" + path, "-f", str(source)],
                env=self.live.environment_for(connection.context),
                timeout=45,
            )

    async def plan(self, connection: Connection, identifier: str, revision: int) -> dict[str, Any]:
        profile = self.profiles.get(identifier)
        if profile["revision"] != revision:
            raise OperationError("The profile changed. Reload before reviewing.", 409)
        inventory, failures = await self.inventory(connection)
        scope = self.scope_reader.from_inventory(inventory)
        previous_record = await self.record(connection)
        guards = await self.guards(connection, scope)
        bundled = {
            policy_key(document): document for document in profile_documents(profile["policies"])
        }
        for key, document in bundled.items():
            scope.check_policy(document, self.platform_documents.get(key))
        inspection = await self.inspection.configuration(connection)
        desired = self.desired(profile, scope, managed=inspection is not None)
        blockers = [
            kind + ": inventory unavailable: " + message for kind, message in failures.items()
        ]
        actions = []
        for key, text in self.profiles.platform.items():
            current = documents(text)[0]
            expected = scope.platform(current)
            if key not in bundled or not (
                scope.accepts_platform(bundled[key], current)
                and bundled[key]["metadata"] == current["metadata"]
                and all(bundled[key][field] == current[field] for field in ("apiVersion", "kind"))
            ):
                blockers.append(key + ": mandatory platform policy cannot be removed or edited.")
            actual = inventory.get(key)
            comparable = (
                self.with_dns(actual, expected["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"])
                if actual is not None and key == DNS_KEY
                else actual
            )
            if comparable is None or not matches(comparable, expected) or self.invalid(comparable):
                blockers.append(key + ": platform drift; repair with reviewed Pulumi deployment.")
            if actual and (
                actual["metadata"].get("ownerReferences") or actual["metadata"].get("finalizers")
            ):
                blockers.append(key + ": platform ownership/finalizers require manual review.")
        for key, document in desired.items():
            if key in self.profiles.platform:
                actual = inventory.get(key)
                if actual is not None and not matches(actual, document):
                    replacement = copy.deepcopy(actual)
                    if key == DNS_KEY:
                        rules = document["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"]
                        if guards["captures"] and (
                            actual["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"] != rules
                        ):
                            blockers.append(
                                "Stop full HTTP captures before changing profile DNS rules."
                            )
                        replacement = self.with_dns(replacement, rules)
                    replacement["metadata"]["annotations"] = {
                        **replacement["metadata"].get("annotations", {}),
                        **{
                            name: value
                            for name, value in document["metadata"].get("annotations", {}).items()
                            if name in ANNOTATIONS.values()
                        },
                    }
                    document = replacement
                    document.pop("status", None)
                    document["metadata"] = {
                        field: value
                        for field, value in document["metadata"].items()
                        if field
                        in {
                            "name",
                            "namespace",
                            "labels",
                            "annotations",
                            "uid",
                            "resourceVersion",
                            "finalizers",
                            "ownerReferences",
                        }
                    }
                    await self.workbench.invoke(connection, "replace", document, True)
                    actions.append(
                        {
                            "key": key,
                            "action": "replace",
                            "platform": True,
                            "document": document,
                            "previous": actual,
                        }
                    )
                else:
                    actions.append({"key": key, "action": "verify", "platform": True})
                continue
            self.validate(document, scope=scope)
            if inspection is None and any(
                entry.get("terminatingTLS", {})
                .get("secret", {})
                .get("name", "")
                .startswith("sj-inspection-")
                for rule in document.get("spec", {}).get("egress", [])
                for entry in rule.get("toPorts", [])
            ):
                blockers.append(
                    key + ": deploy managed inspection before using managed certificates."
                )
            missing = self.namespaces_for(document) - {item[0] for item in guards["namespaces"]}
            if missing:
                raise OperationError(
                    "Workload namespaces do not exist: " + ", ".join(sorted(missing)), 409
                )
            old = inventory.get(key)
            if old and (not self.owned(old, connection) or old["metadata"].get("finalizers")):
                blockers.append(key + ": existing resource is not profile-owned.")
                continue
            if old and matches(old, document):
                actions.append(
                    {"key": key, "action": "unchanged", "document": old, "previous": old}
                )
                continue
            document = copy.deepcopy(document)
            document["metadata"]["labels"] = {
                **document["metadata"].get("labels", {}),
                MANAGER: "companion-profiles",
                SCOPE: self.scope(connection),
                "straightjacket.dev/policy-profile": identifier,
            }
            if old:
                for field in ("labels", "annotations"):
                    document["metadata"][field] = {
                        **old["metadata"].get(field, {}),
                        **document["metadata"].get(field, {}),
                    }
                for field in ("uid", "resourceVersion", "finalizers"):
                    if field in old["metadata"]:
                        document["metadata"][field] = old["metadata"][field]
            action = (
                "unchanged" if old and matches(old, document) else ("replace" if old else "create")
            )
            if action != "unchanged":
                if guards["captures"] and document["kind"].startswith("Cilium"):
                    blockers.append("Stop full HTTP captures before changing Cilium policies.")
                await self.workbench.invoke(connection, action, document, True)
            actions.append({"key": key, "action": action, "document": document, "previous": old})
        for key, old in inventory.items():
            if key not in desired and self.owned(old, connection):
                if guards["captures"] and old["kind"].startswith("Cilium"):
                    blockers.append("Stop full HTTP captures before changing Cilium policies.")
                if old["metadata"].get("finalizers"):
                    blockers.append(key + ": finalizers require manual review.")
                    continue
                candidate = {key: value for key, value in old.items() if key != "status"}
                candidate["metadata"] = {
                    field: value
                    for field, value in old["metadata"].items()
                    if field in {"name", "namespace", "labels", "annotations"}
                }
                candidate["metadata"]["labels"] = {
                    key: value
                    for key, value in candidate["metadata"].get("labels", {}).items()
                    if not key.startswith("straightjacket.dev/")
                }
                self.validate(candidate, scope=scope, removal=True)
                await self.delete(connection, old, True)
                actions.append({"key": key, "action": "delete", "document": old, "previous": old})
        certificate_plan = (
            await self.inspection.plan(
                connection,
                inspection,
                [
                    document
                    for key, document in desired.items()
                    if key not in self.profiles.platform
                ],
            )
            if inspection is not None
            else None
        )
        record = self.marker(profile, previous_record)
        record_action = (
            "unchanged"
            if previous_record and matches(previous_record, record)
            else "replace"
            if previous_record
            else "create"
        )
        if record_action != "unchanged":
            await self.workbench.invoke(connection, record_action, record, True)
        now = time.monotonic()
        self.plans = {
            key: value for key, value in self.plans.items() if now - value["created"] < 120
        }
        if len(self.plans) >= 20:
            raise OperationError("Too many pending profile reviews. Wait two minutes.", 429)
        token = secrets.token_urlsafe(24)
        self.plans[token] = {
            "created": now,
            "owner": connection.owner,
            "connection": connection.id,
            "profile": profile,
            "actions": actions,
            "blockers": blockers,
            "guards": guards,
            "namespace_scope": scope.fingerprint,
            "record": record,
            "record_action": record_action,
            "record_stamp": self.stamp(previous_record),
            "versions": {key: self.stamp(value) for key, value in inventory.items()},
            "inspection": certificate_plan,
        }
        return {
            "id": token,
            "profile": profile["name"],
            "revision": revision,
            "context": connection.context,
            "expires_seconds": 120,
            "ready": not blockers,
            "blockers": blockers,
            "actions": [
                {
                    "key": "Certificate/straightjacket-system/"
                    + item["document"]["metadata"]["name"],
                    "action": "prepare" if item["stamp"] is None else "verify",
                }
                for item in (certificate_plan["actions"] if certificate_plan is not None else [])
            ]
            + [{"key": item["key"], "action": item["action"]} for item in actions]
            + [
                {
                    "key": f"ConfigMap/{RECORD_NAMESPACE}/{RECORD_NAME}",
                    "action": record_action,
                }
            ],
            "yaml": yaml.safe_dump_all(
                [
                    item["document"]
                    for item in (
                        certificate_plan["actions"] if certificate_plan is not None else []
                    )
                ]
                + [item["document"] for item in actions if "document" in item]
                + [record],
                sort_keys=False,
            ),
            "previous_yaml": yaml.safe_dump_all(
                [item["previous"] for item in actions if item.get("previous")]
                + ([previous_record] if previous_record else []),
                sort_keys=False,
            ),
            "warning": (
                "Managed inspection prepares reviewed exact-hostname certificates "
                "before policy writes. "
                "Certificates can remain after a failed/expired review, but do not grant egress. "
                "Private certificate values are never read. "
                if certificate_plan is not None
                else "TLS certificates/trust must already be prepared. "
            )
            + "Reconciles profile-owned workload policies, the bundled observe-only "
            "node policy when selected, and the fixed platform "
            "DNS-match fragment. DNS Off permits DNS lookups, not arbitrary HTTPS, "
            "change certificates or bypass TLS inspection. All other platform safeguards retain "
            "their configuration; their policy ID/version/digest annotations may be updated. "
            "Node observation adds file-open and TCP metadata on lab nodes; it cannot send "
            "signals, override calls or inspect guest syscalls. It may increase event volume. "
            "Unrelated resources are preserved. The profile version is recorded only after "
            "native policy verification. Network/admission changes can "
            "interrupt traffic or reject workloads. No Pods or nodes are restarted. "
            "Local sizing, telemetry and "
            "other configuration drafts are not policy manifests and are not deployed.",
        }

    @staticmethod
    def stamp(document: dict[str, Any] | None) -> tuple[str | None, str | None] | None:
        return (
            (document["metadata"].get("uid"), document["metadata"].get("resourceVersion"))
            if document
            else None
        )

    async def apply(self, job: Job, connection: Connection, token: str) -> dict[str, Any]:
        plan = self.plans.get(token)
        if (
            not plan
            or plan["owner"] != connection.owner
            or plan["connection"] != connection.id
            or time.monotonic() - plan["created"] >= 120
        ):
            raise OperationError(
                "The profile review expired or belongs to another connection.", 409
            )
        del self.plans[token]
        if plan["blockers"]:
            raise OperationError(
                "The profile review has unresolved blockers. Nothing was loaded.", 409
            )
        try:
            profile = self.profiles.get(plan["profile"]["id"])
        except (HTTPException, ValueError) as error:
            raise OperationError(
                "The reviewed profile is no longer available. Review another profile.", 409
            ) from error
        current, failures = await self.inventory(connection)
        scope = self.scope_reader.from_inventory(current)
        if (
            failures
            or profile["revision"] != plan["profile"]["revision"]
            or profile["digest"] != plan["profile"]["digest"]
            or self.stamp(await self.record(connection)) != plan["record_stamp"]
            or {key: self.stamp(value) for key, value in current.items()} != plan["versions"]
            or await self.guards(connection, scope) != plan["guards"]
        ):
            raise OperationError(
                "Profile, policies or workload instances changed. Review again.", 409
            )
        job.result = {
            "written": [],
            "deleted": [],
            "enforcement_verified": False,
            "context": connection.context,
            "profile": profile["id"],
            "revision": profile["revision"],
            "recorded": False,
            "certificates_created": [],
        }
        if plan["inspection"] is not None:
            try:
                await self.inspection.prepare(
                    job, connection, plan["inspection"], plan["created"] + 120
                )
                current, failures = await self.inventory(connection)
                scope = self.scope_reader.from_inventory(current)
                if (
                    time.monotonic() >= plan["created"] + 120
                    or failures
                    or self.profiles.get(profile["id"])["digest"] != profile["digest"]
                    or self.stamp(await self.record(connection)) != plan["record_stamp"]
                    or {key: self.stamp(value) for key, value in current.items()}
                    != plan["versions"]
                    or await self.guards(connection, scope) != plan["guards"]
                ):
                    raise OperationError(
                        "Profile review expired or inputs changed "
                        "while certificates were prepared.",
                        409,
                    )
            except OperationError as error:
                raise OperationError(
                    "Certificate preparation stopped after "
                    f"{len(job.result['certificates_created'])} "
                    f"certificate creates. No policy grants were applied. {error.detail}",
                    409,
                ) from error
        for item in sorted(plan["actions"], key=lambda item: item["action"] == "delete"):
            action = item["action"]
            if action in ("verify", "unchanged"):
                continue
            job.progress(action.capitalize() + " " + item["key"])
            try:
                workspace = self.profiles.store.cluster(connection.profile)
                if (workspace["context"] or workspace["name"]) != connection.context:
                    raise OperationError(
                        "The workspace context mapping changed. Review again.", 409
                    )
                await self.live.check_identity(connection)
                if (await self.scope_reader.read(connection)).fingerprint != plan[
                    "namespace_scope"
                ]:
                    raise OperationError("Namespace scope changed after review. Review again.", 409)
                if action == "delete":
                    await self.delete(connection, item["document"], False)
                    job.result["deleted"].append(item["key"])
                else:
                    await self.workbench.invoke(connection, action, item["document"], False)
                    job.result["written"].append(item["key"])
            except OperationError as error:
                raise OperationError(
                    f"Profile load stopped after {len(job.result['written'])} writes and "
                    f"{len(job.result['deleted'])} deletions. "
                    f"No rollback was attempted. {error.detail}"
                ) from error
        verified, failures = await self.inventory(connection)
        try:
            verified_scope = self.scope_reader.from_inventory(verified)
        except OperationError as error:
            raise OperationError(
                "Writes completed but namespace reservation verification failed. Completed "
                "writes remain; no rollback was attempted. " + error.detail,
                409,
            ) from error
        desired = self.desired(profile, verified_scope, managed=plan["inspection"] is not None)
        if (
            failures
            or verified_scope.fingerprint != plan["namespace_scope"]
            or any(
                key not in verified
                or not matches(verified[key], doc)
                or self.invalid(verified[key])
                for key, doc in desired.items()
            )
            or any(
                self.owned(doc, connection) and key not in desired for key, doc in verified.items()
            )
        ):
            raise OperationError(
                "Writes completed but the resulting profile could not be verified. "
                "Completed writes remain; inspect policies and review again.",
                409,
            )
        try:
            await self.live.check_identity(connection)
            if (await self.scope_reader.read(connection)).fingerprint != plan["namespace_scope"]:
                raise OperationError("Namespace scope changed before profile recording.", 409)
            if plan["record_action"] != "unchanged":
                job.progress("Recording deployed profile version")
                await self.workbench.invoke(
                    connection, plan["record_action"], plan["record"], False
                )
            recorded = await self.record(connection)
            if recorded is None or not matches(recorded, plan["record"]):
                raise OperationError("The deployment record could not be verified.", 409)
        except OperationError as error:
            raise OperationError(
                "Native policy writes completed, but profile version recording failed. "
                "Completed writes remain; no rollback was attempted. " + error.detail,
                409,
            ) from error
        job.result["recorded"] = True
        self.profiles.loaded(connection.profile, profile, connection.cluster_uid)
        return {**job.result, "profile": profile["id"], "revision": profile["revision"]}
