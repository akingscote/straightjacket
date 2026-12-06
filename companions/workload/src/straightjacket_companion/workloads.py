"""Reviewed creation of restricted workload namespaces and example Pods."""

import json
import re
import secrets
import tempfile
import time
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from straightjacket_companion.commands import dns_label
from straightjacket_companion.library import BASIC_PODSPEC, PodLibrary, pod_document
from straightjacket_companion.live import Connection, Live
from straightjacket_companion.operations import Job
from straightjacket_companion.processes import OperationError
from straightjacket_companion.workload_bundles import apply_bundle, plan_bundle


class ToolboxInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    template: Literal["ubuntu-toolbox", "ubuntu-basic", "library"] = "ubuntu-toolbox"
    library_id: str | None = Field(default=None, min_length=1, max_length=100)
    revision: int | None = Field(default=None, ge=1, strict=True)
    namespace: str = Field(default="workloads", min_length=1, max_length=63)
    create_namespace: bool = Field(default=False, strict=True)
    name: str = Field(default="sj-ubuntu-toolbox", min_length=1, max_length=63)

    @model_validator(mode="after")
    def valid(self) -> "ToolboxInput":
        dns_label(self.namespace, "Namespace")
        dns_label(self.name, "Pod name")
        if self.template == "ubuntu-basic" and self.name != "ubuntu-basic":
            raise ValueError(
                "The ubuntu-basic file-based example uses the fixed Pod name ubuntu-basic."
            )
        if self.template == "library":
            if self.library_id is None or self.revision is None:
                raise ValueError("Select a saved Library entry and its current revision.")
        elif self.library_id is not None or self.revision is not None:
            raise ValueError("Library references require the library template.")
        if self.create_namespace and self.template != "library":
            raise ValueError("Combined namespace creation is available for Library Pods only.")
        return self


class Workloads:
    def __init__(
        self, live: Live, repository: Path, system_namespaces: list[str], library: PodLibrary
    ) -> None:
        self.live, self.repository, self.system_namespaces = live, repository, system_namespaces
        self.library = library
        self.plans: dict[str, dict[str, Any]] = {}

    def save_plan(self, connection: Connection, kind: str, details: dict[str, Any]) -> str:
        now = time.monotonic()
        self.plans = {key: p for key, p in self.plans.items() if now - p["created"] < 120}
        if len(self.plans) >= 20:
            raise OperationError("Too many creation reviews are pending. Wait two minutes.", 429)
        identifier = secrets.token_urlsafe(24)
        self.plans[identifier] = {
            **details,
            "kind": kind,
            "created": now,
            "connection": connection.id,
            "owner": connection.owner,
        }
        return identifier

    def take_plan(self, connection: Connection, identifier: str, kind: str) -> dict[str, Any]:
        plan = self.plans.get(identifier)
        if (
            not plan
            or plan["kind"] != kind
            or plan["connection"] != connection.id
            or plan["owner"] != connection.owner
            or time.monotonic() - plan["created"] > 120
        ):
            raise OperationError(
                f"The {kind} review expired, belongs to another connection, or is the wrong type.",
                409,
            )
        del self.plans[identifier]
        return plan

    def library_entry(self, value: ToolboxInput) -> dict[str, Any]:
        if value.library_id is None or value.revision is None:
            raise OperationError("Select a saved Library revision.", 422)
        entry = self.library.get(value.library_id, value.revision)
        if entry["pod_name"] != value.name:
            raise OperationError("The Pod name changed. Reload the Library entry.", 409)
        if entry["is_bundle"] and "registry.example.invalid/" in entry["yaml"]:
            raise OperationError(
                "Build and push the agent-swarm image first, then edit every placeholder "
                "image in this Library entry to your registry's immutable image reference.",
                422,
            )
        if entry["is_bundle"]:
            bundle = yaml.safe_load(entry["yaml"])
            for item in bundle["items"]:
                if item["kind"] != "Pod":
                    continue
                spec = item["spec"]
                for container in [*spec["containers"], *spec.get("initContainers", [])]:
                    if not re.search(r"@sha256:[0-9a-f]{64}$", container["image"]):
                        raise OperationError(
                            "Bundle images must use immutable @sha256 digests, including "
                            "any init-container images. Build/push and update the saved YAML.",
                            422,
                        )
                environment = {
                    item.get("name"): item.get("value")
                    for item in container.get("env", [])
                    if isinstance(item, dict) and isinstance(item.get("name"), str)
                }
                if environment.get("SWARM_MODEL") == "operator-select-real-model-before-deploy":
                    raise OperationError(
                        "Set SWARM_MODEL in every agent Pod to an exact provider model allowed "
                        "by the credential route before deploying this bundle.",
                        422,
                    )
        return entry

    def document(self, value: ToolboxInput) -> dict[str, Any]:
        if value.namespace in self.system_namespaces:
            raise OperationError("Example Pods cannot run in platform namespaces.", 422)
        if value.template == "library":
            entry = self.library_entry(value)
            document = self.library.deployment_document(
                entry, value.namespace if entry["is_bundle"] else None
            )
            if entry["is_bundle"]:
                if not value.create_namespace:
                    raise OperationError("Library bundles require a new restricted namespace.", 422)
                return document
        else:
            path = (
                BASIC_PODSPEC
                if value.template == "ubuntu-basic"
                else Path("companions/workload/assets/ubuntu-toolbox-pod.yaml")
            )
            document = yaml.safe_load((self.repository / path).read_text())
            document["metadata"]["name"] = value.name
        document["metadata"]["namespace"] = value.namespace
        return document

    def command(self, connection: Connection, value: ToolboxInput) -> str | None:
        if value.template in ("ubuntu-basic", "library"):
            entry = self.library_entry(value) if value.template == "library" else None
            path = (
                self.library.deployment_manifest(
                    entry,
                    value.namespace if entry["is_bundle"] else None,
                )
                if entry is not None
                else (self.repository / BASIC_PODSPEC).resolve()
            )
            command = self.live.kubectl_recipe(
                connection,
                [
                    "--namespace",
                    value.namespace,
                    "create",
                    "-f",
                    str(path),
                ],
            )
            if value.create_namespace:
                namespace_path = self.library.manifest(
                    {
                        "id": "namespace-" + value.namespace,
                        "revision": 1,
                        "yaml": yaml.safe_dump(
                            self.namespace_document(value.namespace), sort_keys=False
                        ),
                    }
                )
                command = (
                    self.live.kubectl_recipe(connection, ["create", "-f", str(namespace_path)])
                    + " && "
                    + command
                )
            return command
        return None

    async def prerequisites(self, connection: Connection, value: ToolboxInput) -> str:
        await self.live.check_identity(connection)
        namespace = await self.live.raw(connection, "/api/v1/namespaces/" + value.namespace)
        metadata = namespace["metadata"]
        if (
            metadata.get("deletionTimestamp")
            or metadata.get("labels", {}).get("pod-security.kubernetes.io/enforce") != "restricted"
        ):
            raise OperationError("Choose an existing, active restricted workload namespace.", 409)
        if value.template != "library":
            pods, _ = await self.live.items(
                connection,
                f"/api/v1/namespaces/{value.namespace}/pods",
                fieldSelector="metadata.name=" + value.name,
            )
            if pods:
                raise OperationError(
                    "A Pod with that name already exists. Nothing will be replaced; "
                    "choose a new name.",
                    409,
                )
        return metadata["uid"]

    async def create(
        self, connection: Connection, document: dict[str, Any], *, dry_run: bool
    ) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="sj-toolbox-") as directory:
            path = Path(directory) / "resource.json"
            path.write_text(json.dumps(document))
            path.chmod(0o600)
            args = [*await self.live.base(connection), "create", "-f", str(path), "-o", "json"]
            if dry_run:
                args.append("--dry-run=server")
            output = await self.live.processes.capture(
                args, env=self.live.environment_for(connection.context), timeout=45
            )
        try:
            result = json.loads(output)
            metadata = result["metadata"]
            dns_label(metadata["name"], "Created resource name")
            expected = document["metadata"]
            name_matches = (
                metadata["name"] == expected["name"]
                if "name" in expected
                else (
                    metadata["name"].startswith(expected["generateName"])
                    and len(metadata["name"]) > len(expected["generateName"])
                )
            )
            if (
                result["kind"] != document["kind"]
                or result.get("apiVersion") != document["apiVersion"]
                or not name_matches
                or metadata.get("namespace") != document["metadata"].get("namespace")
                or (not dry_run and not metadata.get("uid"))
            ):
                raise ValueError("Unexpected resource response")
            return result
        except (ValueError, KeyError, TypeError) as error:
            raise OperationError(
                f"Kubernetes returned an unexpected {document['kind']} create response. "
                "Check the resource before retrying; a failed response does not prove "
                "no write occurred."
            ) from error

    def namespace_document(self, name: str) -> dict[str, Any]:
        dns_label(name, "Namespace")
        if name in self.system_namespaces:
            raise OperationError(
                "Platform namespaces cannot be created through this workflow.", 422
            )
        return {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": name,
                "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
            },
        }

    async def namespace_absent(self, connection: Connection, name: str) -> None:
        await self.live.check_identity(connection)
        items, _ = await self.live.items(
            connection, "/api/v1/namespaces", fieldSelector="metadata.name=" + name
        )
        if any(item["metadata"]["name"] == name for item in items):
            raise OperationError(
                "That namespace already exists. Select it from the dropdown; nothing was changed.",
                409,
            )

    @staticmethod
    def namespace_restricted(document: dict[str, Any]) -> None:
        if (
            document["metadata"].get("labels", {}).get("pod-security.kubernetes.io/enforce")
            != "restricted"
        ):
            raise OperationError(
                "The Namespace response is not restricted. No Pod will be deployed; "
                "inspect the namespace before retrying.",
                409,
            )

    @staticmethod
    def admitted_pod(admitted: dict[str, Any]) -> None:
        try:
            pod_document(
                yaml.safe_dump(
                    {
                        "apiVersion": admitted.get("apiVersion"),
                        "kind": admitted.get("kind"),
                        "metadata": {"name": admitted["metadata"]["name"]},
                        "spec": admitted.get("spec"),
                    }
                )
            )
        except ValueError as error:
            raise OperationError(
                "The admitted Pod is outside Library safeguards: " + str(error), 409
            ) from error

    async def plan(self, job: Job, connection: Connection, value: ToolboxInput) -> dict[str, Any]:
        if value.template == "library" and self.library_entry(value)["is_bundle"]:
            return await plan_bundle(self, job, connection, value)
        document = self.document(value)
        namespace_document = None
        namespace_uid = None
        namespace_yaml = ""
        admitted_yaml = ""
        if value.create_namespace:
            namespace_document = self.namespace_document(value.namespace)
            job.progress("Checking the new namespace and running its server-side dry-run...")
            await self.namespace_absent(connection, value.namespace)
            admitted_namespace = await self.create(connection, namespace_document, dry_run=True)
            self.namespace_restricted(admitted_namespace)
            namespace_yaml = yaml.safe_dump(admitted_namespace, sort_keys=False)
            job.progress(
                "Namespace dry-run passed. Pod admission will run after confirmation, "
                "once the namespace exists. Nothing has been created."
            )
        else:
            job.progress("Checking cluster identity, namespace and Pod name...")
            namespace_uid = await self.prerequisites(connection, value)
            job.progress("Running server-side dry-run; no Pod has been created.")
            admitted = await self.create(connection, document, dry_run=True)
            if value.template == "library":
                self.admitted_pod(admitted)
            admitted_yaml = yaml.safe_dump(admitted, sort_keys=False)
        command = self.command(connection, value)
        identifier = self.save_plan(
            connection,
            "Pod",
            {
                "namespace_uid": namespace_uid,
                "namespace_document": namespace_document,
                "value": value,
                "document": document,
            },
        )
        return {
            "id": identifier,
            "context": connection.context,
            "server": connection.server,
            "yaml": yaml.safe_dump(document, sort_keys=False),
            "command": command,
            "admitted_yaml": admitted_yaml,
            "namespace_yaml": namespace_yaml,
            "create_namespace": value.create_namespace,
            "expires_seconds": 120,
            "warning": (
                "One confirmation creates the restricted namespace, then dry-runs and creates "
                "the Pod. Pod admission cannot be checked until the namespace exists. "
                "If Pod admission or creation fails, the new namespace remains; no rollback "
                "or existing-resource replacement is attempted. Resources may add capacity/cost. "
                "No network or admission policies are changed. This is not an atomic transaction. "
                "Kubernetes assigns a unique Pod suffix at creation; dry-run names are examples."
            )
            if value.create_namespace
            else (
                "Creates only the reviewed Library Pod. No existing Pod or node is replaced. "
                "Resource requests, limits and lifetime come from the reviewed YAML; existing "
                "autoscaling may add capacity and cost. No namespace or network policy is created. "
                "Network and admission policies still apply. Creation is not readiness. "
                "Cancellation does not undo a completed write. Kubernetes assigns a unique "
                "Pod suffix at creation; the dry-run name is an example, not the final name."
            )
            if value.template == "library"
            else "Creates one standalone Ubuntu Pod for up to four hours. "
            "No existing Pod/node is restarted or replaced. Requests 50m CPU / 64Mi memory "
            "plus gVisor overhead; existing autoscaling may add capacity and cost. "
            "No network policy, namespace, volume claim or monitoring export is created. "
            "Root/package installation and privileged networking tools are unavailable. "
            "Files under /tmp are ephemeral. The Pod stops after four hours but its object "
            "remains until explicitly deleted. Review the admitted YAML for platform CA mounts. "
            "CA file mounts are snapshots: changing the bundle requires reviewed Pod recreation, "
            "not a live reload or an automatic restart. "
            "Custom trust stores/pinning may ignore them.",
        }

    async def apply(self, job: Job, connection: Connection, identifier: str) -> dict[str, Any]:
        if self.plans.get(identifier, {}).get("kind") == "Bundle":
            return await apply_bundle(self, job, connection, identifier)
        plan = self.take_plan(connection, identifier, "Pod")
        value = plan["value"]
        namespace_created = False
        if value.template == "library":
            self.library_entry(value)
        try:
            if plan["namespace_document"] is not None:
                await self.namespace_absent(connection, value.namespace)
                job.progress(
                    f"Creating namespace {value.namespace} with restricted Pod Security..."
                )
                job.result = {
                    "namespace": value.namespace,
                    "namespace_created": None,
                    "pod_created": False,
                }
                namespace = await self.create(connection, plan["namespace_document"], dry_run=False)
                namespace_created = True
                job.result["namespace_created"] = True
                self.namespace_restricted(namespace)
                plan["namespace_uid"] = namespace["metadata"]["uid"]
                job.progress(
                    f"Namespace {value.namespace} created. Checking Pod admission next; "
                    "the namespace will remain if deployment fails."
                )
            if await self.prerequisites(connection, value) != plan["namespace_uid"]:
                raise OperationError(
                    "The namespace was replaced. Review again; no Pod was created.", 409
                )
            if value.template == "library":
                self.library_entry(value)
            if namespace_created:
                admitted = await self.create(connection, plan["document"], dry_run=True)
                self.admitted_pod(admitted)
                self.library_entry(value)
            job.progress(
                "Creating the reviewed Pod; cancellation does not roll back completed writes."
            )
            job.result = {
                "namespace": value.namespace,
                "namespace_created": namespace_created,
                "pod_created": None,
            }
            result = await self.create(connection, plan["document"], dry_run=False)
            job.result["pod_created"] = True
        except OperationError as error:
            raise OperationError(
                (
                    f"Namespace {value.namespace} was created and retained. "
                    if namespace_created
                    else ""
                )
                + "Deployment did not complete successfully. "
                "Check namespace and Pod state before retrying; "
                "no replacement or rollback was attempted. " + error.detail,
                error.status,
            ) from error
        metadata = result["metadata"]
        return {
            "name": metadata["name"],
            "namespace": metadata["namespace"],
            "uid": metadata["uid"],
            "phase": result.get("status", {}).get("phase", "Pending"),
            "ready": False,
            "namespace_created": namespace_created,
            "pod_created": True,
        }
