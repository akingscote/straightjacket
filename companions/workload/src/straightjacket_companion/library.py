"""Local, revisioned Pod examples and their copy-only manifest files."""

import hashlib
import json
import logging
import os
import re
import tempfile
import uuid
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from straightjacket_companion.commands import dns_label
from straightjacket_companion.library_bundles import (
    LABEL,
    legacy_network_policy,
    network_policy,
    validate_service,
)
from straightjacket_companion.library_examples import swarm_example
from straightjacket_companion.models import MAX_YAML
from straightjacket_companion.processes import OperationError
from straightjacket_companion.store import Store

BASIC_PODSPEC = Path("companions/workload/assets/library/ubuntu-basic.yaml")
LOGGER = logging.getLogger(__name__)


def library_document(text: str, *, allow_legacy: bool = False) -> dict[str, Any]:
    try:
        if len(text.encode()) > MAX_YAML:
            raise ValueError("Library YAML exceeds the 1 MiB limit.")
        if any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(text)):
            raise ValueError("YAML aliases are not supported.")
        documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError as error:
        raise ValueError(f"Invalid Library YAML: {error}") from error
    if len(documents) != 1 or not isinstance(documents[0], dict):
        raise ValueError("Save one Pod or one named v1 List bundle.")
    document = documents[0]
    if document.get("kind") != "List":
        return pod_document(text)
    if (
        document.get("apiVersion") != "v1"
        or set(document) != {"apiVersion", "kind", "metadata", "items"}
        or not isinstance(document["metadata"], dict)
        or set(document["metadata"]) != {"name"}
    ):
        raise ValueError("A Library bundle requires only v1 List, metadata.name and items.")
    name = document["metadata"]["name"]
    if not isinstance(name, str):
        raise ValueError("A bundle name must be a DNS label.")
    dns_label(name, "Bundle name")
    if len(name) > 48:
        raise ValueError("Bundle names are limited to 48 characters.")
    items = document["items"]
    if not isinstance(items, list) or not 2 <= len(items) <= 24:
        raise ValueError("Bundles require 2-24 resources.")
    names: set[tuple[str, str]] = set()
    pods = policies = services = 0
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Bundle resources must be mappings.")
        kind, metadata = item.get("kind"), item.get("metadata")
        if (
            not isinstance(metadata, dict)
            or set(metadata) - {"name", "labels"}
            or not isinstance(metadata.get("name"), str)
            or not isinstance(metadata.get("labels"), dict)
            or metadata["labels"].get(LABEL) != name
            or not isinstance(kind, str)
        ):
            raise ValueError("Every bundle resource needs a name and its own bundle label only.")
        dns_label(metadata["name"], "Resource name")
        identity = (kind, metadata["name"])
        if identity in names:
            raise ValueError("Duplicate bundle resource identity.")
        names.add(identity)
        if kind == "Pod":
            pod_document(yaml.safe_dump(item))
            pods += 1
        elif kind == "Service" and item.get("apiVersion") == "v1":
            if set(item) != {"apiVersion", "kind", "metadata", "spec"}:
                raise ValueError("Unsupported bundle Service fields.")
            validate_service(item, name)
            services += 1
        elif kind == "CiliumNetworkPolicy" and (
            item == network_policy(name) or (allow_legacy and item == legacy_network_policy(name))
        ):
            policies += 1
        else:
            raise ValueError(
                "Bundles support Pods, private Services and the exact scoped bundle network policy."
            )
    if not 1 <= pods <= 16 or services > 4 or policies != 1:
        raise ValueError("Bundles need 1-16 Pods, at most four Services and one scoped policy.")
    if "PRIVATE KEY-----" in text:
        raise ValueError("Private signing keys must not be stored in Library files.")
    try:
        json.dumps(document, allow_nan=False)
    except (ValueError, TypeError) as error:
        raise ValueError("Bundle YAML must contain JSON-compatible values.") from error
    return document


def pod_document(text: str) -> dict[str, Any]:
    if len(text.encode()) > MAX_YAML:
        raise ValueError("Pod YAML exceeds the 1 MiB limit.")
    if "PRIVATE KEY-----" in text:
        raise ValueError("Private signing keys must not be stored in Library files.")
    try:
        if any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(text)):
            raise ValueError("YAML aliases are not supported.")
        values = list(yaml.safe_load_all(text))
    except yaml.YAMLError as error:
        raise ValueError(f"Invalid Pod YAML: {error}") from error
    if len(values) != 1 or not isinstance(values[0], dict):
        raise ValueError("Save exactly one Pod YAML document.")
    document = values[0]
    if document.get("apiVersion") != "v1" or document.get("kind") != "Pod":
        raise ValueError("Library supports v1 Pod manifests only.")
    metadata, spec = document.get("metadata"), document.get("spec")
    if not isinstance(metadata, dict) or not isinstance(metadata.get("name"), str):
        raise ValueError("Pod YAML requires metadata.name.")
    dns_label(metadata["name"], "Pod name")
    if "namespace" in metadata:
        raise ValueError("Omit metadata.namespace; choose the namespace when deploying.")
    if "status" in document or any(
        key in metadata
        for key in ("uid", "resourceVersion", "managedFields", "ownerReferences", "generateName")
    ):
        raise ValueError("Use a new Pod specification, without live-object metadata or status.")
    if not isinstance(spec, dict) or spec.get("runtimeClassName") != "gvisor":
        raise ValueError("Library Pods must explicitly use runtimeClassName: gvisor.")
    if any(spec.get(flag) for flag in ("hostNetwork", "hostPID", "hostIPC", "nodeName")):
        raise ValueError("Host namespaces and direct node prebinding are not supported.")
    volumes = spec.get("volumes", [])
    if not isinstance(volumes, list) or any(not isinstance(item, dict) for item in volumes):
        raise ValueError("Pod volumes must be a list of mappings.")
    if any("hostPath" in volume for volume in volumes):
        raise ValueError("Library Pods cannot mount host paths.")
    containers = spec.get("containers")
    if (
        not isinstance(containers, list)
        or not containers
        or any(
            not isinstance(item, dict)
            or not isinstance(item.get("name"), str)
            or not isinstance(item.get("image"), str)
            or not item["image"].strip()
            for item in containers
        )
    ):
        raise ValueError("Pod YAML requires containers with names and images.")
    init_containers = spec.get("initContainers", [])
    if not isinstance(init_containers, list):
        raise ValueError("initContainers must be a list.")
    for container in [*containers, *init_containers]:
        if (
            not isinstance(container, dict)
            or not isinstance(container.get("name"), str)
            or not isinstance(container.get("image"), str)
            or not container["image"].strip()
        ):
            raise ValueError("Pod containers must be mappings with names and images.")
        security = container.get("securityContext", {})
        if not isinstance(security, dict) or security.get("privileged"):
            raise ValueError("Library Pods cannot use privileged containers.")
    try:
        json.dumps(document, allow_nan=False)
    except (TypeError, ValueError) as error:
        raise ValueError("Pod YAML must contain JSON-compatible Kubernetes values.") from error
    return document


class LibraryInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=2000)
    tags: list[str] = Field(default_factory=list, max_length=12)
    yaml: str = Field(min_length=1, max_length=MAX_YAML)

    @field_validator("name")
    @classmethod
    def valid_name(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Enter a Library entry name.")
        return value.strip()

    @field_validator("tags")
    @classmethod
    def valid_tags(cls, values: list[str]) -> list[str]:
        tags = [value.strip().lower() for value in values]
        if any(not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,29}", tag) for tag in tags):
            raise ValueError("Tags use 1-30 lowercase letters, digits or hyphens.")
        return list(dict.fromkeys(tags))

    @field_validator("yaml")
    @classmethod
    def valid_yaml(cls, value: str) -> str:
        library_document(value)
        return value


class LibraryUpdate(LibraryInput):
    revision: int = Field(ge=1, strict=True)


class PodLibrary:
    def __init__(self, store: Store) -> None:
        self.store = store
        self.directory = store.path.resolve().parent / "library"
        with store.connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS library_entries (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL,
                    tags TEXT NOT NULL, yaml TEXT NOT NULL, source TEXT NOT NULL,
                    revision INTEGER NOT NULL, updated_at TEXT NOT NULL
                )
            """)
            if (
                db.execute("SELECT 1 FROM metadata WHERE key='pod-library-seeded'").fetchone()
                is None
            ):
                text = (store.repository / BASIC_PODSPEC).read_text()
                self.manifest({"id": "ubuntu-basic", "revision": 1, "yaml": text})
                db.execute(
                    "INSERT INTO library_entries VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
                    (
                        "ubuntu-basic",
                        "ubuntu-basic",
                        "Ubuntu network toolbox: bash, curl/wget, dig/nslookup, nc, "
                        "dns-probe and port-knock. Network policies still apply.",
                        json.dumps(["ubuntu", "networking", "testing"]),
                        text,
                        "example",
                        store.now(),
                    ),
                )
                db.execute("INSERT INTO metadata VALUES ('pod-library-seeded', 'true')")
            if (
                db.execute(
                    "SELECT 1 FROM metadata WHERE key='pod-library-ubuntu-tools-v1'"
                ).fetchone()
                is None
            ):
                previous = db.execute(
                    "SELECT * FROM library_entries WHERE id='ubuntu-basic'"
                ).fetchone()
                if (
                    previous is not None
                    and previous["source"] == "example"
                    and previous["revision"] == 1
                    and previous["name"] == "ubuntu-basic"
                    and previous["description"]
                    == "Ubuntu Pod with bash, curl and wget preinstalled."
                    and json.loads(previous["tags"]) == ["ubuntu", "networking", "testing"]
                    and hashlib.sha256(previous["yaml"].encode()).hexdigest()
                    == "0fc6af0602511db55483355df1faddb68da89c64826c69278b80a7891d2fa51f"
                ):
                    text = (store.repository / BASIC_PODSPEC).read_text()
                    self.manifest({"id": "ubuntu-basic", "revision": 2, "yaml": text})
                    db.execute(
                        "UPDATE library_entries SET yaml=?, revision=2, description=?, "
                        "updated_at=? WHERE id='ubuntu-basic'",
                        (
                            text,
                            "Ubuntu toolbox with DNS probes, netcat, port knocking and a "
                            "hostname-only Bash prompt. Network policies still apply.",
                            store.now(),
                        ),
                    )
                db.execute("INSERT INTO metadata VALUES ('pod-library-ubuntu-tools-v1', 'true')")
            if (
                db.execute(
                    "SELECT 1 FROM metadata WHERE key='pod-library-agent-swarm-v1'"
                ).fetchone()
                is None
            ):
                text = swarm_example(store.repository)
                library_document(text)
                entry = db.execute(
                    "SELECT 1 FROM library_entries WHERE id='agent-swarm'"
                ).fetchone()
                if entry is None:
                    self.manifest({"id": "agent-swarm", "revision": 1, "yaml": text})
                    db.execute(
                        "INSERT INTO library_entries VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
                        (
                            "agent-swarm",
                            "agent-swarm",
                            "12 separate AutoGen software-design agents plus a gRPC message "
                            "router, two discussion rounds (24 model calls). Requires your "
                            "built/pushed image and an independently configured Envoy Gateway. "
                            "Edit every placeholder image before deploying. New namespace only; "
                            "includes scoped internal networking. No provider keys in agent Pods.",
                            json.dumps(["agents", "autogen", "networking", "software-development"]),
                            text,
                            "example",
                            store.now(),
                        ),
                    )
                db.execute("INSERT INTO metadata VALUES ('pod-library-agent-swarm-v1', 'true')")
            if (
                db.execute(
                    "SELECT 1 FROM metadata WHERE key='pod-library-agent-swarm-v2'"
                ).fetchone()
                is None
            ):
                previous = db.execute(
                    "SELECT * FROM library_entries WHERE id='agent-swarm'"
                ).fetchone()
                if (
                    previous is not None
                    and previous["source"] == "example"
                    and previous["revision"] == 1
                    and previous["name"] == "agent-swarm"
                    and previous["description"]
                    == (
                        "12 separate AutoGen software-design agents plus a gRPC message "
                        "router, two discussion rounds (24 model calls). Requires your "
                        "built/pushed image and an independently installed credential proxy. "
                        "Edit every placeholder image before deploying. New namespace only; "
                        "includes scoped internal networking. No provider keys in agent Pods."
                    )
                    and hashlib.sha256(previous["yaml"].encode()).hexdigest()
                    == "7bffccccd04b019c0da8c3f8a6a1019007dde2ee2faed413a652b7123a0d728a"
                ):
                    text = swarm_example(store.repository)
                    library_document(text)
                    self.manifest({"id": "agent-swarm", "revision": 2, "yaml": text})
                    db.execute(
                        "UPDATE library_entries SET yaml=?, revision=2, description=?, "
                        "updated_at=? WHERE id='agent-swarm'",
                        (
                            text,
                            "12 separate AutoGen software-design agents plus a gRPC message "
                            "router, two discussion rounds (24 model calls). Requires your "
                            "built/pushed image, explicit SWARM_MODEL, and optional Envoy "
                            "Gateway credential injection. New namespace only; includes scoped "
                            "internal networking. No provider keys in agent Pods.",
                            store.now(),
                        ),
                    )
                db.execute("INSERT INTO metadata VALUES ('pod-library-agent-swarm-v2', 'true')")

    @staticmethod
    def decoded(row: Any) -> dict[str, Any]:
        result = dict(row)
        result["tags"] = json.loads(result["tags"])
        document = library_document(result["yaml"], allow_legacy=True)
        result["pod_name"] = document["metadata"]["name"]
        result["is_bundle"] = document["kind"] == "List"
        result["legacy_bundle"] = result["is_bundle"] and any(
            item.get("kind") == "CiliumNetworkPolicy"
            and item == legacy_network_policy(document["metadata"]["name"])
            for item in document["items"]
        )
        result["resource_count"] = len(document["items"]) if result["is_bundle"] else 1
        return result

    def entries(self) -> list[dict[str, Any]]:
        with self.store.connect() as db:
            rows = db.execute("SELECT * FROM library_entries ORDER BY name, id").fetchall()
        return [
            {key: value for key, value in self.decoded(row).items() if key != "yaml"}
            for row in rows
        ]

    def get(self, identifier: str, revision: int | None = None) -> dict[str, Any]:
        with self.store.connect() as db:
            row = db.execute("SELECT * FROM library_entries WHERE id=?", (identifier,)).fetchone()
        if row is None:
            raise OperationError("Library entry not found. Refresh the Library.", 404)
        if revision is not None and row["revision"] != revision:
            raise OperationError("Library entry changed. Reload it and review again.", 409)
        return self.decoded(row)

    def check_revision(self, identifier: str, revision: int) -> None:
        with self.store.connect() as db:
            row = db.execute(
                "SELECT revision FROM library_entries WHERE id=?", (identifier,)
            ).fetchone()
        if row is None:
            raise OperationError("Library entry not found. Refresh the Library.", 404)
        if row["revision"] != revision:
            raise OperationError("Library entry changed. Reload it and review again.", 409)

    def manifest(self, entry: dict[str, Any]) -> Path:
        try:
            return self._write_manifest(entry)
        except OSError as error:
            LOGGER.exception("Unable to write the local Library manifest")
            raise OperationError(
                "Could not save the Library YAML file. Check directory permissions and disk space."
            ) from error

    @staticmethod
    def deployment_document(entry: dict[str, Any], namespace: str | None = None) -> dict[str, Any]:
        document = library_document(entry["yaml"])
        if document["kind"] == "List":
            document.pop("metadata")
            if namespace is not None:
                dns_label(namespace, "Namespace")
                for item in document["items"]:
                    item["metadata"]["namespace"] = namespace
                    if item["kind"] == "CiliumNetworkPolicy":
                        dns = item["spec"]["egress"][1]["toPorts"][0]["rules"]["dns"]
                        dns[0]["matchName"] = dns[0]["matchName"].replace("{namespace}", namespace)
            return document
        base = document["metadata"].pop("name")
        document["metadata"]["generateName"] = base[:57].rstrip("-") + "-"
        return document

    def deployment_manifest(self, entry: dict[str, Any], namespace: str | None = None) -> Path:
        return self.manifest(
            {
                **entry,
                "id": entry["id"] + "--deploy" + ("--" + namespace if namespace else ""),
                "yaml": yaml.safe_dump(self.deployment_document(entry, namespace), sort_keys=False),
            }
        )

    def file_path(self, entry: dict[str, Any]) -> Path:
        return self.directory / f"{entry['id']}--{entry['revision']}.yaml"

    def _write_manifest(self, entry: dict[str, Any]) -> Path:
        if self.directory.is_symlink():
            raise OperationError("The Library file directory must not be a symbolic link.", 409)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = self.file_path(entry)
        if path.is_symlink():
            raise OperationError("Library manifest files must not be symbolic links.", 409)
        if path.exists():
            if path.read_text() != entry["yaml"]:
                raise OperationError(
                    "This Library snapshot was modified outside the app. "
                    "Save a new revision in the editor; the external changes were not overwritten.",
                    409,
                )
            return path
        descriptor, name = tempfile.mkstemp(prefix=".pod-", dir=self.directory)
        pending = Path(name)
        try:
            with os.fdopen(descriptor, "w") as stream:
                stream.write(entry["yaml"])
            os.replace(pending, path)
        finally:
            pending.unlink(missing_ok=True)
        return path

    def save(self, value: LibraryInput, identifier: str | None = None) -> dict[str, Any]:
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if identifier is None:
                if db.execute("SELECT count(*) FROM library_entries").fetchone()[0] >= 500:
                    raise OperationError("The Library is limited to 500 entries.", 413)
                identifier = uuid.uuid4().hex
                revision, source = 1, "custom"
            else:
                current = db.execute(
                    "SELECT * FROM library_entries WHERE id=?", (identifier,)
                ).fetchone()
                if current is None:
                    raise OperationError("Library entry not found.", 404)
                if not isinstance(value, LibraryUpdate) or current["revision"] != value.revision:
                    raise OperationError("Library entry changed. Reload before saving.", 409)
                revision, source = current["revision"] + 1, current["source"]
            entry = {
                "id": identifier,
                **value.model_dump(exclude={"revision"}),
                "revision": revision,
                "source": source,
                "updated_at": self.store.now(),
            }
            self.manifest(entry)
            db.execute(
                """INSERT INTO library_entries VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET name=excluded.name, description=excluded.description,
                tags=excluded.tags, yaml=excluded.yaml, revision=excluded.revision,
                updated_at=excluded.updated_at""",
                (
                    identifier,
                    entry["name"],
                    entry["description"],
                    json.dumps(entry["tags"]),
                    entry["yaml"],
                    source,
                    revision,
                    entry["updated_at"],
                ),
            )
        return self.get(identifier)

    def delete(self, identifier: str, revision: int) -> None:
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute(
                "SELECT revision FROM library_entries WHERE id=?", (identifier,)
            ).fetchone()
            if current is None:
                raise OperationError("Library entry not found.", 404)
            if current["revision"] != revision:
                raise OperationError("Library entry changed. Reload before deleting.", 409)
            if self.directory.is_symlink():
                raise OperationError("The Library directory must not be a symbolic link.", 409)
            if self.directory.exists():
                try:
                    for path in self.directory.iterdir():
                        if re.fullmatch(
                            re.escape(identifier) + r"(?:--deploy(?:--[a-z0-9][a-z0-9-]{0,62})?)?"
                            r"--[1-9][0-9]*\.yaml",
                            path.name,
                        ):
                            path.unlink()
                except OSError as error:
                    LOGGER.exception("Unable to remove Library manifest snapshots")
                    raise OperationError(
                        "Could not remove all Library files. The saved entry is retained; "
                        "some local snapshots may already be removed. Check permissions and retry."
                    ) from error
            db.execute("DELETE FROM library_entries WHERE id=?", (identifier,))
