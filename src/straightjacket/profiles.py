"""Resolve immutable native-service bundles before registering infrastructure."""

import copy
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from straightjacket_profiles import NativePolicies
from straightjacket_profiles.artifacts import ArtifactFiles
from straightjacket_profiles.dns import dns_rules, effective_domains
from straightjacket_profiles.egress import isolate_scoped_egress
from straightjacket_profiles.namespaces import (
    historical_admission_types,
    historical_namespace_scope,
    validation_policy,
)
from straightjacket_profiles.policies import PolicyReader, stamp, validate_bindings

from straightjacket.assets import ASSET_ROOT, read_yaml
from straightjacket.namespaces import (
    PROCESSING_NAMESPACE,
    SYSTEM_NAMESPACES,
)

PROFILE_NAMESPACE = "straightjacket-system"
PROFILE_CONFIGMAP = "straightjacket-profile"
SERVICES = {
    "cilium": {"CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"},
    "tetragon": {"TracingPolicyNamespaced", "TracingPolicy"},
    "kyverno": {"ValidatingPolicy"},
}
PLATFORM_SOURCES = [
    "policies/workloads/default-deny.yaml",
    "policies/workloads/dns-https-allowlist.yaml",
    "runtime/gvisor-runtimeclass.yaml",
    *[
        f"policies/kyverno/{name}.yaml"
        for name in (
            "default-gvisor",
            "require-gvisor",
            "namespace-security",
            "gvisor-backstop",
            "gvisor-backstop-binding",
            "namespace-backstop",
            "namespace-backstop-binding",
            "workload-trust-generation",
            "workload-trust-mutation",
            "workload-trust-backstop",
            "workload-trust-backstop-binding",
        )
    ],
]


def key(document: dict[str, Any]) -> str:
    metadata = document["metadata"]
    return "/".join((document["kind"], metadata.get("namespace", ""), metadata["name"]))


@dataclass(frozen=True)
class DeploymentProfile:
    id: str
    name: str
    version: int
    digest: str
    policies: dict[str, dict[str, Any]]
    dns: dict[str, Any]
    dns_rules: list[dict[str, str]]
    bindings: dict[str, dict[str, str]]

    @classmethod
    def resolve(
        cls, selector: str, root: Path | None = None, *, processing_enabled: bool = False
    ) -> "DeploymentProfile":
        match = re.fullmatch(r"([a-z0-9][a-z0-9-]{0,99}):(latest|[1-9][0-9]*)", selector)
        if match is None:
            raise ValueError("profile must use a bundle ID followed by :latest or :VERSION.")
        identifier, tag = match.groups()
        files = ArtifactFiles(root or ASSET_ROOT / "profiles")
        value = files.get(identifier, None if tag == "latest" else int(tag))
        version, digest = value["version"], value["digest"]
        if value.get("format") != "straightjacket.profile/v1":
            raise ValueError("Invalid profile bundle format.")
        if (
            not isinstance(value.get("name"), str)
            or not 1 <= len(value["name"]) <= 100
            or any(ord(char) < 32 for char in value["name"])
        ):
            raise ValueError("Profile needs a plain-text name of 1-100 characters.")
        texts = value["policies"]
        if not isinstance(texts, list) or not 1 <= len(texts) <= 100:
            raise ValueError("A deployment profile needs 1-100 native policy documents.")
        policies = {}
        for text in texts:
            if (
                not isinstance(text, str)
                or "PRIVATE KEY-----" in text
                or any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(text))
            ):
                raise ValueError("Policy bundles cannot contain private keys or YAML aliases.")
            document = yaml.safe_load(text)
            identity = key(document)
            if identity in policies:
                raise ValueError("Profile contains duplicate policy identities.")
            policies[identity] = document
        for relative in PLATFORM_SOURCES:
            expected = read_yaml(relative)
            selected = policies.get(key(expected))
            if selected not in (expected, historical_admission_types(expected)):
                legacy = historical_namespace_scope(expected)
                if selected in (legacy, historical_admission_types(legacy)):
                    if processing_enabled:
                        raise ValueError(
                            f"Processing requires profile admission/network policies to exclude "
                            f"{PROCESSING_NAMESPACE}; {relative} uses the historical workload "
                            "scope. Publish/select a processing-compatible profile version."
                        )
                else:
                    raise ValueError(
                        f"Profile must retain the mandatory platform policy: {relative}."
                    )
        known = {key(read_yaml(relative)) for relative in PLATFORM_SOURCES}
        observation = read_yaml("policies/tetragon/development-observation.yaml")
        native = NativePolicies(
            frozenset(SYSTEM_NAMESPACES),
            observations={observation["metadata"]["name"]: observation},
        )
        for identity, document in policies.items():
            if identity in known:
                continue
            metadata = document["metadata"]
            if document["kind"] not in set().union(*SERVICES.values()):
                raise ValueError("This native policy kind is not supported by deployment profiles.")
            if (
                not metadata["name"].startswith("sj-profile-")
                or metadata.get("namespace") in SYSTEM_NAMESPACES
                or metadata.get("ownerReferences")
                or metadata.get("finalizers")
            ):
                raise ValueError("Additional profile policies must be owned workload policies.")
            if document["kind"] in {
                "CiliumNetworkPolicy",
                "TracingPolicyNamespaced",
            } and not metadata.get("namespace"):
                raise ValueError("Namespaced profile policies need an explicit workload namespace.")
            native.validate(validation_policy(document, processing_enabled=processing_enabled))
        bindings = (
            validate_bindings(
                value["bindings"],
                list(policies.values()),
                PolicyReader(files.root.parent / "policy-catalog"),
            )
            if "bindings" in value
            else []
        )
        dns, rules = value["dns"], value["dns_rules"]
        if (
            not isinstance(dns, dict)
            or type(dns.get("enabled")) is not bool
            or dns.get("matcher") != "recursive-subdomains-v1"
            or not isinstance(rules, list)
            or not isinstance(dns.get("baselines"), list)
            or not isinstance(dns.get("additional_domains"), list)
            or len(dns["additional_domains"]) > 1000
        ):
            raise ValueError("Profile needs an explicit DNS setting and compiled DNS rules.")
        snapshots = {item["id"]: item for item in value["domain_lists"]}
        if (
            len(snapshots) != len(value["domain_lists"])
            or len(snapshots) != len(dns["baselines"])
            or len(dns["baselines"]) > 32
            or set(snapshots) != {item["id"] for item in dns["baselines"]}
        ):
            raise ValueError("DNS list snapshots do not match the selected lists.")
        for selected in dns["baselines"]:
            snapshot = snapshots[selected["id"]]
            if (
                type(snapshot["version"]) is not int
                or snapshot["version"] < 1
                or selected["version"] is not None
                and (
                    type(selected["version"]) is not int
                    or selected["version"] != snapshot["version"]
                )
            ):
                raise ValueError("DNS list snapshot version does not match the selected version.")
        domains, _ = effective_domains(
            [domain for item in value["domain_lists"] for domain in item["domains"]]
            + dns["additional_domains"]
        )
        if rules != dns_rules(dns["enabled"], domains):
            raise ValueError("Compiled DNS rules do not match the profile's list snapshots.")
        return cls(
            identifier,
            value["name"],
            version,
            digest,
            policies,
            dns,
            rules,
            {binding["key"]: binding for binding in bindings},
        )

    def metadata(self, document: dict[str, Any]) -> dict[str, Any]:
        binding = self.bindings.get(key(document))
        return (stamp(document, binding) if binding else copy.deepcopy(document))["metadata"]

    def extras(self, service: str) -> list[dict[str, Any]]:
        platform = {key(read_yaml(relative)) for relative in PLATFORM_SOURCES}
        documents = [
            copy.deepcopy(document)
            for identity, document in self.policies.items()
            if identity not in platform and document["kind"] in SERVICES[service]
        ]
        for document in documents:
            document["metadata"] = self.metadata(document)
            document["metadata"]["labels"] = {
                **document["metadata"].get("labels", {}),
                "straightjacket.dev/managed-by": "profile-bundles",
                "straightjacket.dev/policy-profile": self.id,
            }
        documents = [isolate_scoped_egress(document) for document in documents]
        return documents

    def marker(self) -> dict[str, str]:
        return {
            "id": self.id,
            "name": self.name,
            "version": str(self.version),
            "digest": self.digest,
            "format": "straightjacket.profile/v1",
        }
