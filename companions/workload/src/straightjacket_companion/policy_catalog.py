"""Shared immutable native-policy releases; profiles pin, rather than follow, them."""

from pathlib import Path
from typing import Any

import yaml
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator
from straightjacket_profiles.artifacts import ArtifactError
from straightjacket_profiles.policies import (
    POLICY_KINDS,
    Bump,
    PolicyReader,
    binding_for,
    content_digest,
    key,
    material,
    next_version,
    policy_id,
    semantic_version,
)

from straightjacket_companion.models import MAX_YAML, documents
from straightjacket_companion.revisions import RevisionFiles


class PolicySelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,99}$")
    version: str = "latest"

    @field_validator("version")
    @classmethod
    def valid_version(cls, value: str) -> str:
        if value != "latest":
            semantic_version(value)
        return value


class PolicyReleaseInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    yaml: str = Field(min_length=1, max_length=MAX_YAML)
    revision: int = Field(ge=0, strict=True)
    bump: Bump = "patch"


class PolicyCatalog(PolicyReader):
    def __init__(self, root: Path) -> None:
        super().__init__(root, files=RevisionFiles(root))

    def get(self, identifier: str, version: str = "latest") -> dict[str, Any]:
        try:
            return super().get(identifier, version)
        except ArtifactError as error:
            raise HTTPException(error.status_code, str(error)) from error

    @staticmethod
    def document(text: str) -> dict[str, Any]:
        parsed = documents(text)
        if len(parsed) != 1 or parsed[0]["kind"] not in POLICY_KINDS:
            raise ValueError("A policy release contains exactly one native policy document.")
        return material(parsed[0])

    def describe(self, artifact: dict[str, Any]) -> dict[str, Any]:
        latest = self.get(artifact["id"])
        document = artifact["document"]
        return {
            "id": artifact["id"],
            "key": artifact["name"],
            "name": document["metadata"]["name"],
            "namespace": key(document).split("/", 2)[1],
            "kind": document["kind"],
            "version": artifact["semantic_version"],
            "digest": artifact["content_digest"],
            "revision": self.revision(artifact["id"]),
            "latest": latest["semantic_version"],
            "versions": sorted(self.releases(artifact["id"]), key=semantic_version, reverse=True),
            "yaml": self.text(artifact),
        }

    @staticmethod
    def text(artifact: dict[str, Any]) -> str:
        return yaml.safe_dump(artifact["document"], sort_keys=False)

    def list(self) -> list[dict[str, Any]]:
        return [
            self.describe(self.get(path.parent.name))
            for path in sorted(self.files.root.glob("*/latest.json"))
        ]

    def revision(self, identifier: str) -> int:
        return int(self.files.get(identifier)["version"])

    def publish(self, value: PolicyReleaseInput) -> dict[str, Any]:
        document = self.document(value.yaml)
        identifier = policy_id(document)
        current = (
            self.get(identifier)
            if (self.files.directory(identifier) / "latest.json").exists()
            else None
        )
        if value.revision != (self.revision(identifier) if current else 0):
            raise HTTPException(
                409,
                "The policy changed. Reload before publishing a release."
                if current
                else "This is a new policy identity. Create a new policy at revision 0.",
            )
        if current and current["content_digest"] == content_digest(document):
            return current
        version = next_version(current["semantic_version"], value.bump) if current else "0.0.1"
        return self.write(document, version, value.revision)

    def write(self, document: dict[str, Any], version: str, expected: int) -> dict[str, Any]:
        semantic_version(version)
        directory = self.files.directory(policy_id(document))
        latest = (
            max([*self.releases(policy_id(document)), version], key=semantic_version)
            if (directory / "latest.json").exists()
            else version
        )
        return self.files.publish(
            policy_id(document),
            {
                "format": "straightjacket.policy/v1",
                "name": key(document),
                "semantic_version": version,
                "content_digest": content_digest(document),
                "document": document,
            },
            expected,
            release=version,
            latest_release=latest,
        )

    def ensure(self, text: str) -> dict[str, Any]:
        document = self.document(text)
        identifier, digest = policy_id(document), content_digest(document)
        if (self.files.directory(identifier) / "latest.json").exists():
            latest = self.get(identifier)
            if latest["content_digest"] == digest:
                return latest
            for version in sorted(self.releases(identifier), key=semantic_version, reverse=True):
                artifact = self.get(identifier, version)
                if artifact["content_digest"] == digest:
                    return artifact
            return self.publish(PolicyReleaseInput(yaml=text, revision=self.revision(identifier)))
        return self.publish(PolicyReleaseInput(yaml=text, revision=0))

    def import_binding(self, binding: dict[str, str], text: str) -> None:
        document = self.document(text)
        identifier = policy_id(document)
        if (self.files.directory(identifier) / "latest.json").exists():
            releases = self.releases(identifier)
            if binding["version"] in releases:
                if binding_for(self.get(identifier, binding["version"])) != binding:
                    raise HTTPException(
                        409, "This policy ID/version already exists with different content."
                    )
                return
            revision = self.revision(identifier)
        else:
            revision = 0
        self.write(document, binding["version"], revision)

    def template(self, value: dict[str, Any]) -> dict[str, Any]:
        document = documents(value["yaml"])[0]
        if document["kind"] not in POLICY_KINDS:
            return value
        identifier, digest = policy_id(document), content_digest(document)
        if not (self.files.directory(identifier) / "latest.json").exists():
            return {
                **value,
                "policy_id": identifier,
                "policy_version": None,
                "policy_latest": None,
                "policy_revision": 0,
                "policy_versions": [],
                "policy_error": "Local edits have not been published as a policy release.",
            }
        selected = next(
            (
                artifact
                for version in sorted(self.releases(identifier), key=semantic_version, reverse=True)
                for artifact in [self.get(identifier, version)]
                if artifact["content_digest"] == digest
            ),
            None,
        )
        if selected is None:
            latest = self.describe(self.get(identifier))
            return {
                **value,
                "policy_id": identifier,
                "policy_version": None,
                "policy_latest": latest["latest"],
                "policy_revision": latest["revision"],
                "policy_versions": latest["versions"],
                "policy_error": "Local edits have not been published as a policy release.",
            }
        release = self.describe(selected)
        return {
            **value,
            "policy_id": release["id"],
            "policy_version": release["version"],
            "policy_latest": release["latest"],
            "policy_revision": release["revision"],
            "policy_versions": release["versions"],
        }
