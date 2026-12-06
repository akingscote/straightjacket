"""Versioned shared domain lists and profile-local DNS composition."""

from __future__ import annotations

import builtins
import uuid
from typing import TYPE_CHECKING, Any, Literal

import yaml
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator
from straightjacket_profiles.dns import (
    dns_rules,
    effective_domains,
    matches_domain,
    normalize_domain,
    normalize_domains,
)

from straightjacket_companion.models import LinkInput
from straightjacket_companion.revisions import RevisionFiles

if TYPE_CHECKING:
    from straightjacket_companion.store import Store


class DomainListRef(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,99}$")
    version: int | None = Field(default=None, ge=1, strict=True)


class DnsSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    matcher: Literal["recursive-subdomains-v1"] = "recursive-subdomains-v1"
    enabled: bool = Field(default=True, strict=True)
    baselines: list[DomainListRef] = Field(
        default_factory=lambda: [
            DomainListRef(id=identifier)
            for identifier in ("openai", "openrouter", "azure", "fireworks")
        ],
        max_length=32,
    )
    additional_domains: list[str] = Field(default_factory=list, max_length=1000)

    @field_validator("baselines")
    @classmethod
    def unique_lists(cls, values: list[DomainListRef]) -> list[DomainListRef]:
        if len({item.id for item in values}) != len(values):
            raise ValueError("Select each baseline domain list only once.")
        return values

    @field_validator("additional_domains")
    @classmethod
    def valid_additions(cls, values: list[str]) -> list[str]:
        return normalize_domains(values)


class DnsPreview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    settings: DnsSettings
    test_domain: str | None = Field(default=None, max_length=254)
    profile: str | None = Field(default=None, min_length=1, max_length=100)
    revision: int | None = Field(default=None, ge=1, strict=True)

    @field_validator("test_domain")
    @classmethod
    def exact_test_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = normalize_domain(value)
        if value.startswith("*."):
            raise ValueError("Test one DNS name, not a wildcard pattern.")
        return value


class DomainContent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100)
    description: str = Field(default="", max_length=2000)
    domains: list[str] = Field(min_length=1, max_length=1000)
    references: list[str] = Field(default_factory=list, max_length=10)

    @field_validator("name", "description")
    @classmethod
    def plain_text(cls, value: str) -> str:
        value = value.strip()
        if any(ord(char) < 32 for char in value):
            raise ValueError("Names and descriptions must not contain control characters.")
        return value

    @field_validator("name")
    @classmethod
    def nonempty_name(cls, value: str) -> str:
        if not value:
            raise ValueError("Enter a name for the shared domain list.")
        return value

    @field_validator("domains")
    @classmethod
    def valid_domains(cls, values: list[str]) -> list[str]:
        return normalize_domains(values)

    @field_validator("references")
    @classmethod
    def valid_references(cls, values: list[str]) -> list[str]:
        if any(len(value) > 2048 for value in values):
            raise ValueError("Reference URLs must fit within 2048 characters.")
        return [LinkInput.valid_url(value) for value in values]


class DomainListInput(DomainContent):
    revision: int = Field(ge=0, strict=True)


class DomainSnapshot(DomainContent):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,99}$")
    version: int = Field(ge=1, strict=True)


class DomainLists:
    def __init__(self, store: Store) -> None:
        self.store = store
        self.files = RevisionFiles(store.profile_directory.parent / "domain-lists")
        seeds = yaml.safe_load(
            (store.repository / "companions/workload/assets/domain-lists.yaml").read_text()
        )
        for seed in seeds:
            if not (self.files.directory(seed["id"]) / "latest.json").exists():
                value = DomainListInput(
                    **{key: item for key, item in seed.items() if key != "id"}, revision=0
                )
                self.files.publish(seed["id"], value.model_dump(exclude={"revision"}), expected=0)

    def get(self, identifier: str, version: int | None = None) -> dict[str, Any]:
        latest = self.files.get(identifier)
        value = latest if version is None else self.files.get(identifier, version)
        pointer = self.files.read(self.files.directory(identifier) / "latest.json")[0]
        versions = sorted(
            map(int, pointer.get("digests", {str(latest["version"]): latest["digest"]})),
            reverse=True,
        )
        return {
            **value,
            "latest_version": latest["version"],
            "versions": versions,
        }

    def list(self) -> list[dict[str, Any]]:
        return sorted(
            (self.get(item["id"]) for item in self.files.list()), key=lambda item: item["name"]
        )

    def publish(self, value: DomainListInput, identifier: str | None = None) -> dict[str, Any]:
        target = identifier or str(uuid.uuid4())
        if identifier is None and value.revision != 0:
            raise HTTPException(409, "New domain lists must start at revision zero.")
        if identifier is not None:
            self.get(identifier)
        self.files.publish(target, value.model_dump(exclude={"revision"}), value.revision)
        return self.get(target)

    def preview(
        self, value: DnsPreview, snapshots: builtins.list[dict[str, Any]] | None = None
    ) -> dict[str, Any]:
        settings = value.settings
        frozen = {(item["id"], item["version"]): item for item in (snapshots or [])}
        baselines = [
            frozen[(item.id, item.version)]
            if item.version is not None and (item.id, item.version) in frozen
            else self.get(item.id, item.version)
            for item in settings.baselines
        ]
        domains, redundant = effective_domains(
            [domain for item in baselines for domain in item["domains"]]
            + settings.additional_domains
        )
        if settings.enabled and not domains:
            raise ValueError(
                "Select a baseline list or add a domain before enabling DNS allowlisting."
            )
        matched = next(
            (
                domain
                for domain in domains
                if value.test_domain and matches_domain(domain, value.test_domain)
            ),
            None,
        )
        return {
            "settings": settings.model_dump(),
            "baselines": baselines,
            "domains": domains,
            "redundant": redundant,
            "dns_rules": dns_rules(settings.enabled, domains),
            "test": {
                "domain": value.test_domain,
                "allowed": not settings.enabled or matched is not None,
                "matched_by": matched if settings.enabled else None,
            }
            if value.test_domain
            else None,
            "deployed": False,
        }
