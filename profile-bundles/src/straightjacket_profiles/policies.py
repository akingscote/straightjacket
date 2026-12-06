"""Policy release identities, exact bindings and native-object version metadata."""

import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Literal

from straightjacket_profiles import APIS
from straightjacket_profiles.artifacts import ArtifactError, ArtifactFiles

Bump = Literal["patch", "minor", "major"]
ANNOTATIONS = {
    "id": "straightjacket.dev/policy-id",
    "version": "straightjacket.dev/policy-version",
    "digest": "straightjacket.dev/policy-digest",
}
POLICY_KINDS = {*APIS, "NetworkPolicy", "ClusterPolicy", "Policy"}


def semantic_version(value: Any) -> tuple[int, int, int]:
    if (
        not isinstance(value, str)
        or len(value) > 64
        or not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", value)
    ):
        raise ValueError("Policy versions must use MAJOR.MINOR.PATCH without leading zeroes.")
    major, minor, patch = (int(part) for part in value.split("."))
    return major, minor, patch


def next_version(value: str, bump: Bump = "patch") -> str:
    major, minor, patch = semantic_version(value)
    if bump == "major":
        return f"{major + 1}.0.0"
    if bump == "minor":
        return f"{major}.{minor + 1}.0"
    if bump != "patch":
        raise ValueError("Choose a patch, minor or major policy release.")
    return f"{major}.{minor}.{patch + 1}"


def key(document: dict[str, Any]) -> str:
    kind, metadata = document.get("kind"), document.get("metadata")
    if not isinstance(metadata, dict) or not isinstance(kind, str):
        raise ValueError("A native policy needs its kind and metadata.")
    namespace, name = metadata.get("namespace", ""), metadata.get("name")
    if (
        not isinstance(namespace, str)
        or not isinstance(name, str)
        or not name
        or "/" in namespace
        or "/" in name
    ):
        raise ValueError("A native policy needs a plain Kubernetes name and namespace.")
    if not namespace and kind in {
        "NetworkPolicy",
        "CiliumNetworkPolicy",
        "TracingPolicyNamespaced",
        "Policy",
    }:
        namespace = "default"
    return "/".join((kind, namespace, name))


def policy_id(document: dict[str, Any]) -> str:
    kind, _, name = key(document).split("/", 2)
    prefix = re.sub(r"[^a-z0-9-]", "-", kind.lower() + "-" + name)[:70].rstrip("-")
    return prefix + "-" + hashlib.sha256(key(document).encode()).hexdigest()[:20]


def material(document: dict[str, Any]) -> dict[str, Any]:
    value = copy.deepcopy(document)
    value.pop("status", None)
    metadata = value.get("metadata")
    if not isinstance(metadata, dict) or value.get("kind") not in POLICY_KINDS:
        raise ValueError("Catalog entries must be native policy documents.")
    for field in ("uid", "resourceVersion", "generation", "creationTimestamp", "managedFields"):
        metadata.pop(field, None)
    annotations = metadata.get("annotations", {})
    if not isinstance(annotations, dict):
        raise ValueError("Policy annotations must be a mapping.")
    annotations = {
        name: item for name, item in annotations.items() if name not in ANNOTATIONS.values()
    }
    if annotations:
        metadata["annotations"] = annotations
    else:
        metadata.pop("annotations", None)
    return value


def content_digest(document: dict[str, Any]) -> str:
    try:
        raw = json.dumps(
            material(document), sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
    except (TypeError, ValueError) as error:
        raise ValueError("Native policies must contain finite, JSON-compatible values.") from error
    return hashlib.sha256(raw).hexdigest()


def binding_for(artifact: dict[str, Any]) -> dict[str, str]:
    return {
        "id": artifact["id"],
        "key": artifact["name"],
        "version": artifact["semantic_version"],
        "digest": artifact["content_digest"],
    }


class PolicyReader:
    def __init__(self, root: Path, *, files: ArtifactFiles | None = None) -> None:
        self.files = files if files is not None else ArtifactFiles(root)

    def releases(self, identifier: str) -> dict[str, int]:
        head = self.files.get(identifier)
        pointer, _ = self.files.read(self.files.directory(identifier) / "latest.json")
        releases = pointer.get("releases")
        if not isinstance(releases, dict) or not releases:
            raise ValueError("Policy history needs an explicit semantic-version index.")
        for release, revision in releases.items():
            semantic_version(release)
            if type(revision) is not int or str(revision) not in pointer.get("digests", {}):
                raise ValueError("Policy history references an unpublished revision.")
        if (
            len(set(releases.values())) != len(releases)
            or set(str(value) for value in releases.values()) != set(pointer["digests"])
            or pointer.get("latest") != max(releases, key=semantic_version)
            or max(releases.values()) != head["version"]
        ):
            raise ValueError("Policy latest/history index is inconsistent.")
        return releases

    def get(self, identifier: str, version: str = "latest") -> dict[str, Any]:
        releases = self.releases(identifier)
        selected = max(releases, key=semantic_version) if version == "latest" else version
        semantic_version(selected)
        if selected not in releases:
            raise ArtifactError(404, "Policy version not found.")
        value = self.files.get(identifier, releases[selected])
        document = value.get("document")
        if (
            value.get("format") != "straightjacket.policy/v1"
            or value.get("semantic_version") != selected
            or not isinstance(document, dict)
            or value["id"] != policy_id(document)
            or value.get("name") != key(document)
            or value.get("content_digest") != content_digest(document)
        ):
            raise ValueError("Policy release identity/content checksum mismatch.")
        return value


def validate_bindings(
    bindings: Any,
    documents: list[dict[str, Any]],
    reader: PolicyReader | None = None,
) -> list[dict[str, str]]:
    if not isinstance(bindings, list) or len(bindings) != len(documents):
        raise ValueError("Every profile policy needs exactly one version binding.")
    by_key = {key(document): document for document in documents}
    seen = set()
    for binding in bindings:
        if not isinstance(binding, dict) or set(binding) != {"id", "key", "version", "digest"}:
            raise ValueError("A policy binding needs its ID, identity, version and content digest.")
        if any(not isinstance(value, str) for value in binding.values()):
            raise ValueError("Policy binding fields must be strings.")
        document = by_key.get(binding["key"])
        semantic_version(binding["version"])
        if (
            document is None
            or binding["key"] in seen
            or binding["id"] != policy_id(document)
            or binding["digest"] != content_digest(document)
        ):
            raise ValueError("Policy bindings do not match their frozen native snapshots.")
        if reader is not None:
            artifact = reader.get(binding["id"], binding["version"])
            if binding != binding_for(artifact):
                raise ValueError("The bound policy version has different catalog content.")
        seen.add(binding["key"])
    return bindings


def stamp(document: dict[str, Any], binding: dict[str, str]) -> dict[str, Any]:
    value = copy.deepcopy(document)
    value["metadata"]["annotations"] = {
        **value["metadata"].get("annotations", {}),
        **{annotation: binding[field] for field, annotation in ANNOTATIONS.items()},
    }
    return value
