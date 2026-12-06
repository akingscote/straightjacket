"""Versioned local policy bundles, independent of cluster workspaces."""

from __future__ import annotations

import builtins
import hashlib
import json
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from difflib import unified_diff
from functools import cached_property
from typing import TYPE_CHECKING, Any, Literal

import yaml
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from straightjacket_profiles.dns import dns_rules, effective_domains
from straightjacket_profiles.policies import (
    POLICY_KINDS,
    Bump,
    binding_for,
    content_digest,
    semantic_version,
    validate_bindings,
)

from straightjacket_companion.domains import DnsPreview, DnsSettings, DomainLists, DomainSnapshot
from straightjacket_companion.models import MAX_YAML, documents, identity
from straightjacket_companion.policy_catalog import (
    PolicyCatalog,
    PolicyReleaseInput,
    PolicySelection,
)
from straightjacket_companion.revisions import RevisionFiles

if TYPE_CHECKING:
    from straightjacket_companion.store import Store


@contextmanager
def publication_errors() -> Iterator[None]:
    try:
        yield
    except (HTTPException, ValueError) as error:
        detail = error.detail if isinstance(error, HTTPException) else str(error)
        raise HTTPException(
            error.status_code if isinstance(error, HTTPException) else 422,
            f"{detail} Any policy releases already published remain in the catalog; "
            "no cluster policies were changed.",
        ) from error


def policy_key(document: dict[str, Any]) -> str:
    kind, namespace, name = identity(document)
    return "/".join((kind, namespace, name))


def technology_for(kind: str) -> str:
    if kind.startswith("TracingPolicy"):
        return "tetragon"
    if kind == "RuntimeClass":
        return "gvisor"
    if kind.startswith(("Cilium", "NetworkPolicy")):
        return "cilium"
    return "kyverno"


def profile_documents(values: list[str]) -> list[dict[str, Any]]:
    if sum(len(value.encode()) for value in values) > MAX_YAML:
        raise ValueError("A profile must fit within 1 MiB.")
    result = []
    keys = []
    for value in values:
        parsed = documents(value)
        if len(parsed) != 1:
            raise ValueError("Each profile entry must contain exactly one policy.")
        if parsed[0]["kind"] not in {
            "CiliumNetworkPolicy",
            "CiliumClusterwideNetworkPolicy",
            "NetworkPolicy",
            "TracingPolicy",
            "TracingPolicyNamespaced",
            "RuntimeClass",
            "MutatingPolicy",
            "ValidatingPolicy",
            "GeneratingPolicy",
            "ValidatingAdmissionPolicy",
            "ValidatingAdmissionPolicyBinding",
        }:
            raise ValueError("Profiles contain native policy documents, not Secrets or workloads.")
        keys.append(policy_key(parsed[0]))
        result.append(parsed[0])
    if len(set(keys)) != len(keys):
        raise ValueError("A profile cannot contain duplicate policy identities.")
    return result


class ProfileInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100)
    source: str = Field(min_length=1, max_length=100)
    revision: int = Field(ge=1, strict=True)
    policies: list[str] = Field(default_factory=list, max_length=100)
    bindings: list[PolicySelection] | None = Field(default=None, max_length=100)
    policy_bump: Bump = "patch"
    policy_revisions: dict[str, int] = Field(default_factory=dict, max_length=100)
    publish_changes: bool = Field(default=False, strict=True)
    dns: DnsSettings | None = None

    @field_validator("name")
    @classmethod
    def friendly_name(cls, value: str) -> str:
        value = value.strip()
        if not value or any(ord(char) < 32 for char in value):
            raise ValueError("Enter a friendly profile name without control characters.")
        return value

    @field_validator("policies")
    @classmethod
    def valid_policies(cls, values: list[str]) -> list[str]:
        profile_documents(values)
        return values


class ProfileSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: str = Field(min_length=1, max_length=100)


class BundleData(BaseModel):
    model_config = ConfigDict(extra="forbid")
    format: Literal["straightjacket.profile/v1"]
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,99}$")
    name: str
    version: int = Field(ge=1, strict=True)
    baseline: bool = Field(strict=True)
    source: str | None
    policies: list[str]
    bindings: list[dict[str, str]] | None = None
    dns: DnsSettings
    domain_lists: list[DomainSnapshot] = Field(max_length=32)
    dns_rules: list[dict[str, str]]
    updated_at: str

    @cached_property
    def native_documents(self) -> list[dict[str, Any]]:
        return profile_documents(self.policies)

    @model_validator(mode="after")
    def consistent_dns(self) -> BundleData:
        native = self.native_documents
        if self.bindings is not None:
            validate_bindings(self.bindings, native)
        snapshots = {item.id: item for item in self.domain_lists}
        if len(snapshots) != len(self.domain_lists) or set(snapshots) != {
            item.id for item in self.dns.baselines
        }:
            raise ValueError("Profile domain-list snapshots do not match its selections.")
        if any(
            item.version is not None and item.version != snapshots[item.id].version
            for item in self.dns.baselines
        ):
            raise ValueError("Profile domain-list snapshot versions do not match its selections.")
        domains, _ = effective_domains(
            [domain for item in self.domain_lists for domain in item.domains]
            + self.dns.additional_domains
        )
        if self.dns_rules != dns_rules(self.dns.enabled, domains):
            raise ValueError("Profile DNS rules do not match its domain-list snapshots.")
        return self


class ProfileImport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100)
    format: Literal["straightjacket.profile-export/v1"]
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    bundle: dict[str, Any]

    @field_validator("name")
    @classmethod
    def friendly_name(cls, value: str) -> str:
        return ProfileInput.friendly_name(value)


class PolicyProfiles:
    def __init__(self, store: Store) -> None:
        self.store = store
        self.domains = DomainLists(store)
        self.files = RevisionFiles(store.profile_directory)
        catalog = yaml.safe_load(
            (store.repository / "companions/workload/assets/catalog.yaml").read_text()
        )
        self.platform = {
            policy_key(documents(text)[0]): text
            for item in catalog["policies"]
            if item["stage"] == "baseline"
            for text in [(store.repository / item["source"]).read_text()]
        }
        for name in (
            "workload-trust-generation",
            "workload-trust-mutation",
            "workload-trust-backstop",
            "workload-trust-backstop-binding",
        ):
            text = (store.repository / f"assets/policies/kyverno/{name}.yaml").read_text()
            self.platform[policy_key(documents(text)[0])] = text
        self.catalog = PolicyCatalog(store.profile_directory.parent / "policy-catalog")
        for text in self.platform.values():
            self.catalog.ensure(text)
        for item in store.policies():
            if item["kind"] in POLICY_KINDS:
                self.catalog.ensure(item["yaml"])
        observation_text = (
            store.repository / "assets/policies/tetragon/development-observation.yaml"
        ).read_text()
        observation = documents(observation_text)[0]
        self.observations = {observation["metadata"]["name"]: observation}
        defaults = [
            *self.platform.values(),
            observation_text,
            *[
                (store.repository / f"assets/policies/cilium/{name}.yaml").read_text()
                for name in ("external-port-deny", "external-http")
            ],
        ]
        content = json.dumps(defaults)
        self.baseline_id = "development"
        with store.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS policy_profiles (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
                    baseline INTEGER NOT NULL, source TEXT,
                    revision INTEGER NOT NULL, policies TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS workspace_policy_profiles (
                    cluster_id TEXT PRIMARY KEY REFERENCES clusters(id),
                    selected TEXT NOT NULL REFERENCES policy_profiles(id),
                    applied TEXT REFERENCES policy_profiles(id),
                    applied_revision INTEGER, cluster_uid TEXT, loaded_at TEXT
                );
            """)
            columns = {
                row["name"] for row in db.execute("PRAGMA table_info(workspace_policy_profiles)")
            }
            if "dns" not in {
                row["name"] for row in db.execute("PRAGMA table_info(policy_profiles)")
            }:
                db.execute("ALTER TABLE policy_profiles ADD COLUMN dns TEXT")
            if "applied_policies" not in columns:
                db.execute("ALTER TABLE workspace_policy_profiles ADD COLUMN applied_policies TEXT")
            if "applied_profile" not in columns:
                db.execute("ALTER TABLE workspace_policy_profiles ADD COLUMN applied_profile TEXT")
            for row in db.execute(
                """SELECT w.cluster_id, p.id, p.name, p.baseline
                FROM workspace_policy_profiles w JOIN policy_profiles p ON p.id=w.applied
                WHERE w.applied_profile IS NULL"""
            ).fetchall():
                db.execute(
                    "UPDATE workspace_policy_profiles SET applied_profile=? WHERE cluster_id=?",
                    (
                        json.dumps(
                            {
                                "id": row["id"],
                                "name": row["name"],
                                "baseline": bool(row["baseline"]),
                            }
                        ),
                        row["cluster_id"],
                    ),
                )
            db.execute(
                """UPDATE policy_profiles SET name='development (' || id || ')'
                WHERE baseline=1 AND id<>? AND name='development'""",
                (self.baseline_id,),
            )
            db.execute(
                """INSERT OR IGNORE INTO policy_profiles
                (id, name, baseline, source, revision, policies, updated_at)
                VALUES (?, ?, 1, NULL, 1, ?, ?)""",
                (
                    self.baseline_id,
                    "development",
                    content,
                    store.now(),
                ),
            )
            db.execute(
                "UPDATE policy_profiles SET name='development' WHERE id=?",
                (self.baseline_id,),
            )
            db.execute(
                """UPDATE workspace_policy_profiles SET selected=?
                WHERE selected IN (
                    SELECT id FROM policy_profiles WHERE baseline=1 AND id<>?
                )""",
                (self.baseline_id, self.baseline_id),
            )
            previous = db.execute(
                "SELECT * FROM policy_profiles WHERE baseline=0 OR id=?", (self.baseline_id,)
            ).fetchall()
        for row in previous:
            directory = self.files.directory(row["id"])
            if (directory / "deleted.json").exists():
                with store.connect() as db:
                    self.forget(db, row["id"])
            elif not (directory / "latest.json").exists():
                old = self.unpack(row)
                self.files.publish(
                    row["id"], self.bundle(old), expected=0, initial_version=row["revision"]
                )
        for value in self.files.list():
            if "bindings" not in value:
                value = self.files.publish(
                    value["id"],
                    self.bundle({**value, "resolved_domain_lists": value["domain_lists"]}),
                    expected=value["version"],
                )
            self.cache(value)

    def bundle(self, profile: dict[str, Any]) -> dict[str, Any]:
        dns = DnsSettings.model_validate(profile["dns"])
        preview = self.domains.preview(
            DnsPreview(settings=dns), profile.get("resolved_domain_lists")
        )
        snapshots = [
            DomainSnapshot.model_validate(
                {key: item[key] for key in DomainSnapshot.model_fields}
            ).model_dump()
            for item in preview["baselines"]
        ]
        return {
            "format": "straightjacket.profile/v1",
            **{key: profile[key] for key in ("name", "baseline", "source", "policies")},
            "bindings": validate_bindings(
                profile.get("bindings")
                if profile.get("bindings") is not None
                else [binding_for(self.catalog.ensure(text)) for text in profile["policies"]],
                [documents(text)[0] for text in profile["policies"]],
                self.catalog,
            ),
            "dns": dns.model_dump(),
            "domain_lists": snapshots,
            "dns_rules": preview["dns_rules"],
        }

    def cache(self, value: dict[str, Any]) -> dict[str, Any]:
        validated = BundleData.model_validate(
            {key: item for key, item in value.items() if key != "digest"}
        )
        bindings = validate_bindings(value["bindings"], validated.native_documents, self.catalog)
        if value["baseline"] and value["id"] != self.baseline_id:
            raise ValueError("Only development is a built-in baseline profile.")
        with self.store.connect() as db:
            db.execute(
                """INSERT INTO policy_profiles
                (id, name, baseline, source, revision, policies, updated_at, dns)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET name=excluded.name, baseline=excluded.baseline,
                source=excluded.source, revision=excluded.revision, policies=excluded.policies,
                updated_at=excluded.updated_at, dns=excluded.dns""",
                (
                    value["id"],
                    value["name"],
                    int(value["baseline"]),
                    value["source"],
                    value["version"],
                    json.dumps(value["policies"]),
                    value["updated_at"],
                    json.dumps(value["dns"]),
                ),
            )
            row = db.execute("SELECT * FROM policy_profiles WHERE id=?", (value["id"],)).fetchone()
        result = self.unpack(row, validated.native_documents)
        versions = {item["key"]: item for item in bindings}
        result["entries"] = [
            {
                **entry,
                "policy_id": versions[entry["key"]]["id"],
                "version": versions[entry["key"]]["version"],
                "policy_digest": versions[entry["key"]]["digest"],
                "policy_latest": self.catalog.get(versions[entry["key"]]["id"])["semantic_version"],
                "policy_revision": self.catalog.revision(versions[entry["key"]]["id"]),
                "policy_versions": sorted(
                    self.catalog.releases(versions[entry["key"]]["id"]),
                    key=semantic_version,
                    reverse=True,
                ),
            }
            for entry in result["entries"]
        ]
        return {
            **result,
            "bindings": bindings,
            "digest": value["digest"],
            "resolved_domain_lists": value["domain_lists"],
            "dns_rules": value["dns_rules"],
        }

    def unpack(
        self, row: sqlite3.Row, parsed: list[dict[str, Any]] | None = None
    ) -> dict[str, Any]:
        result = {
            **dict(row),
            "baseline": bool(row["baseline"]),
            "policies": json.loads(row["policies"]),
            "dns": (
                DnsSettings.model_validate_json(row["dns"]) if row["dns"] else DnsSettings()
            ).model_dump(),
        }
        result["dns_draft"] = False
        result["version"] = result["revision"]
        result["entries"] = [
            {
                "key": policy_key(document),
                "kind": document["kind"],
                "namespace": identity(document)[1],
                "name": identity(document)[2],
                "technology": technology_for(document["kind"]),
                "platform": policy_key(document) in self.platform,
                "yaml": text,
            }
            for text, document in zip(
                result["policies"],
                parsed if parsed is not None else profile_documents(result["policies"]),
                strict=True,
            )
        ]
        return result

    def list(self) -> list[dict[str, Any]]:
        return sorted(
            (self.cache(value) for value in self.files.list()),
            key=lambda value: (not value["baseline"], value["name"]),
        )

    def get(self, identifier: str) -> dict[str, Any]:
        directory = self.files.directory(identifier)
        if (directory / "latest.json").exists():
            return self.cache(self.files.get(identifier))
        with self.store.connect() as db:
            row = db.execute("SELECT * FROM policy_profiles WHERE id=?", (identifier,)).fetchone()
        if row is None or not row["baseline"] or identifier == self.baseline_id:
            raise HTTPException(404, "Policy profile not found.")
        return self.unpack(row)

    def compare(self, before: str, after: str) -> dict[str, Any]:
        source = self.get(before)
        target = source if before == after else self.get(after)
        previous = {entry["key"]: entry for entry in source["entries"]}
        following = {entry["key"]: entry for entry in target["entries"]}
        summary = dict.fromkeys(("added", "removed", "changed", "unchanged"), 0)
        changes = []
        for key in sorted(previous.keys() | following.keys()):
            old, new = previous.get(key), following.get(key)
            old_lines = old["yaml"].splitlines() if old else []
            new_lines = new["yaml"].splitlines() if new else []
            if old and old.get("version"):
                old_lines.insert(0, "# Policy version: " + old["version"])
            if new and new.get("version"):
                new_lines.insert(0, "# Policy version: " + new["version"])
            change = (
                "added"
                if old is None
                else "removed"
                if new is None
                else "changed"
                if old_lines != new_lines
                else "unchanged"
            )
            summary[change] += 1
            if change == "unchanged":
                continue
            entry = following[key] if new else previous[key]
            changes.append(
                {
                    **{
                        field: entry[field]
                        for field in ("key", "name", "kind", "namespace", "technology")
                    },
                    "change": change,
                    "diff": "\n".join(
                        unified_diff(
                            old_lines,
                            new_lines,
                            fromfile=f"{source['name']}/{key}",
                            tofile=f"{target['name']}/{key}",
                            lineterm="",
                        )
                    ),
                }
            )
        if source["dns"] != target["dns"]:
            summary["changed"] += 1
            changes.append(
                {
                    "key": "DNSAllowlist//dns",
                    "name": "DNS allowlisting",
                    "kind": "DNSAllowlist",
                    "namespace": "",
                    "technology": "cilium",
                    "change": "changed",
                    "diff": "\n".join(
                        unified_diff(
                            yaml.safe_dump(source["dns"], sort_keys=False).splitlines(),
                            yaml.safe_dump(target["dns"], sort_keys=False).splitlines(),
                            fromfile=f"{source['name']}/DNS",
                            tofile=f"{target['name']}/DNS",
                            lineterm="",
                        )
                    ),
                }
            )
        return {
            "before": {field: source[field] for field in ("id", "name", "revision")},
            "after": {field: target[field] for field in ("id", "name", "revision")},
            "summary": summary,
            "changes": changes,
        }

    def selection(self, cluster: str) -> dict[str, Any]:
        self.store.cluster(cluster)
        with self.store.connect() as db:
            row = db.execute(
                """SELECT cluster_id, selected, applied, applied_revision, cluster_uid, loaded_at,
                applied_profile
                FROM workspace_policy_profiles WHERE cluster_id=?""",
                (cluster,),
            ).fetchone()
        result = (
            dict(row)
            if row
            else {
                "cluster_id": cluster,
                "selected": self.baseline_id,
                "applied": None,
                "applied_revision": None,
                "cluster_uid": None,
                "loaded_at": None,
            }
        )
        snapshot = result.pop("applied_profile", None)
        result["last_loaded"] = (
            {
                **json.loads(snapshot),
                "revision": result["applied_revision"],
                "loaded_at": result["loaded_at"],
                "deleted": result["applied"] is None,
            }
            if snapshot is not None
            else None
        )
        return result

    def select(self, cluster: str, identifier: str) -> dict[str, Any]:
        self.store.cluster(cluster)
        self.get(identifier)
        with self.store.connect() as db:
            db.execute(
                """INSERT INTO workspace_policy_profiles(cluster_id, selected) VALUES (?, ?)
                ON CONFLICT(cluster_id) DO UPDATE SET selected=excluded.selected""",
                (cluster, identifier),
            )
        return self.selection(cluster)

    @publication_errors()
    def save(self, value: ProfileInput, identifier: str | None = None) -> dict[str, Any]:
        source = self.get(value.source)
        if source["revision"] != value.revision:
            raise HTTPException(409, "The source profile changed. Reload before saving.")
        if identifier is not None and (
            source["id"] != identifier or source["baseline"] and identifier != self.baseline_id
        ):
            raise HTTPException(409, "The source does not match the profile being updated.")
        if identifier == self.baseline_id and value.name != "development":
            raise HTTPException(409, "The development channel cannot be renamed.")
        target = identifier or str(uuid.uuid4())
        policies = value.policies
        if value.bindings is not None:
            artifacts = [self.catalog.get(item.id, item.version) for item in value.bindings]
            bindings = [binding_for(item) for item in artifacts]
            resolved = [self.catalog.text(item) for item in artifacts]
            if policies:
                if value.publish_changes:
                    if len(policies) != len(artifacts):
                        raise ValueError("Each edited policy needs its selected base release.")
                    bindings = []
                    for text, artifact in zip(policies, artifacts, strict=True):
                        document = documents(text)[0]
                        if policy_key(document) != artifact["name"]:
                            released = self.catalog.ensure(text)
                        elif content_digest(document) == artifact["content_digest"]:
                            released = artifact
                        else:
                            released = self.catalog.publish(
                                PolicyReleaseInput(
                                    yaml=text,
                                    revision=value.policy_revisions.get(
                                        artifact["id"], self.catalog.revision(artifact["id"])
                                    ),
                                    bump=value.policy_bump,
                                )
                            )
                        bindings.append(binding_for(released))
                else:
                    validate_bindings(bindings, [documents(text)[0] for text in policies])
            else:
                policies = resolved
            ProfileInput.valid_policies(policies)
        else:
            previous = {item["key"]: item for item in source.get("bindings", [])}
            bindings = []
            for text in policies:
                document = documents(text)[0]
                bound = previous.get(policy_key(document))
                if bound and bound["digest"] == content_digest(document):
                    bindings.append(bound)
                elif bound:
                    released = self.catalog.publish(
                        PolicyReleaseInput(
                            yaml=text,
                            revision=value.policy_revisions.get(
                                bound["id"], self.catalog.revision(bound["id"])
                            ),
                            bump=value.policy_bump,
                        )
                    )
                    bindings.append(binding_for(released))
                else:
                    bindings.append(binding_for(self.catalog.ensure(text)))
        updated = {
            **source,
            "name": value.name,
            "policies": policies,
            "bindings": bindings,
            "dns": value.dns.model_dump() if value.dns is not None else source["dns"],
            "baseline": target == self.baseline_id,
            "source": source["source"] if identifier else source["id"],
        }
        published = self.files.publish(
            target,
            self.bundle(updated),
            value.revision if identifier else 0,
            source=(source["id"], value.revision),
        )
        return self.cache(published)

    def preview_dns(self, value: DnsPreview) -> dict[str, Any]:
        source = self.files.get(value.profile) if value.profile else None
        if source and source["version"] != value.revision:
            raise HTTPException(409, "The profile changed. Reopen DNS allowlisting.")
        return self.domains.preview(value, source["domain_lists"] if source else None)

    def domain_published(self, identifier: str) -> builtins.list[str]:
        updated = []
        for profile in self.list():
            if any(
                item["id"] == identifier and item["version"] is None
                for item in profile["dns"]["baselines"]
            ):
                self.save(
                    ProfileInput(
                        name=profile["name"],
                        source=profile["id"],
                        revision=profile["revision"],
                        policies=profile["policies"],
                    ),
                    profile["id"],
                )
                updated.append(profile["name"])
        return updated

    def export(self, identifier: str) -> dict[str, Any]:
        value = self.files.get(identifier)
        return {
            "format": "straightjacket.profile-export/v1",
            "digest": value["digest"],
            "bundle": {key: item for key, item in value.items() if key != "digest"},
        }

    @publication_errors()
    def import_profile(self, value: ProfileImport) -> dict[str, Any]:
        raw = (json.dumps(value.bundle, indent=2, sort_keys=True) + "\n").encode()
        if hashlib.sha256(raw).hexdigest() != value.digest:
            raise ValueError("Profile checksum mismatch. Export the bundle again.")
        data = BundleData.model_validate(value.bundle)
        if data.bindings is not None:
            by_key = {policy_key(documents(text)[0]): text for text in data.policies}
            for binding in data.bindings:
                self.catalog.import_binding(binding, by_key[binding["key"]])
        snapshots = [item.model_dump() for item in data.domain_lists]
        versions = {item.id: item.version for item in data.domain_lists}
        if len(versions) != len(snapshots) or set(versions) != {
            item.id for item in data.dns.baselines
        }:
            raise ValueError("Profile domain-list snapshots do not match its selections.")
        settings = data.dns.model_copy(deep=True)
        for item in settings.baselines:
            item.version = versions[item.id]
        profile = {
            "name": value.name,
            "baseline": False,
            "source": data.id,
            "policies": data.policies,
            "bindings": data.bindings,
            "dns": settings.model_dump(),
            "resolved_domain_lists": snapshots,
        }
        payload = self.bundle(profile)
        if payload["dns_rules"] != data.dns_rules:
            raise ValueError("Profile DNS rules do not match its domain-list snapshots.")
        return self.cache(self.files.publish(str(uuid.uuid4()), payload, expected=0))

    def forget(self, db: sqlite3.Connection, identifier: str) -> None:
        db.execute(
            "UPDATE workspace_policy_profiles SET selected=? WHERE selected=?",
            (self.baseline_id, identifier),
        )
        db.execute(
            "UPDATE workspace_policy_profiles SET applied=NULL WHERE applied=?", (identifier,)
        )
        db.execute("DELETE FROM policy_profiles WHERE id=?", (identifier,))

    def delete(self, identifier: str, revision: int) -> None:
        selected = self.get(identifier)
        if selected["baseline"]:
            raise HTTPException(409, "Built-in baseline profiles cannot be deleted.")
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            profile = db.execute(
                "SELECT baseline, revision FROM policy_profiles WHERE id=?", (identifier,)
            ).fetchone()
            if profile is None:
                raise HTTPException(404, "Policy profile not found.")
            if profile["baseline"]:
                raise HTTPException(409, "Built-in baseline profiles cannot be deleted.")
            if profile["revision"] != revision:
                raise HTTPException(409, "The profile changed. Reload before deleting.")
            self.files.delete(identifier, revision)
            self.forget(db, identifier)

    def loaded(self, cluster: str, profile: dict[str, Any], cluster_uid: str) -> None:
        with self.store.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            exists = db.execute(
                "SELECT 1 FROM policy_profiles WHERE id=?", (profile["id"],)
            ).fetchone()
            db.execute(
                """INSERT INTO workspace_policy_profiles
                (cluster_id, selected, applied, applied_revision, cluster_uid, loaded_at,
                applied_policies, applied_profile) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cluster_id) DO UPDATE SET
                selected=CASE WHEN excluded.applied IS NOT NULL THEN excluded.selected
                    ELSE workspace_policy_profiles.selected END,
                applied=excluded.applied, applied_revision=excluded.applied_revision,
                cluster_uid=excluded.cluster_uid, loaded_at=excluded.loaded_at,
                applied_policies=excluded.applied_policies,
                applied_profile=excluded.applied_profile""",
                (
                    cluster,
                    profile["id"] if exists else self.baseline_id,
                    profile["id"] if exists else None,
                    profile["revision"],
                    cluster_uid,
                    self.store.now(),
                    json.dumps(profile["policies"]),
                    json.dumps(
                        {
                            **{key: profile[key] for key in ("id", "name", "baseline")},
                            "digest": profile.get("digest"),
                            **{
                                key: profile[key]
                                for key in ("bindings", "dns_rules")
                                if key in profile
                            },
                        }
                    ),
                ),
            )

    def applied(self, cluster: str) -> dict[str, Any] | None:
        self.store.cluster(cluster)
        with self.store.connect() as db:
            row = db.execute(
                """SELECT w.*, p.policies AS current_policies, p.revision AS current_revision
                FROM workspace_policy_profiles w LEFT JOIN policy_profiles p ON p.id=w.applied
                WHERE w.cluster_id=?""",
                (cluster,),
            ).fetchone()
        if row is None or row["applied_profile"] is None:
            return None
        policies = (
            json.loads(row["applied_policies"])
            if row["applied_policies"] is not None
            else json.loads(row["current_policies"])
            if row["current_revision"] == row["applied_revision"]
            else None
        )
        return {
            **json.loads(row["applied_profile"]),
            "revision": row["applied_revision"],
            "policies": policies,
            "cluster_uid": row["cluster_uid"],
            "loaded_at": row["loaded_at"],
            "deleted": row["applied"] is None,
        }
