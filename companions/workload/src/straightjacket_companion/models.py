import re
from typing import Any, Literal, Self
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator
from straightjacket_profiles.policies import Bump

PolicyStage = Literal["draft", "baseline", "reviewed"]
TechnologyStage = Literal["baseline", "research", "blocked", "not-selected"]
MAX_YAML = 1_048_576
GROUPS = {
    "NetworkPolicy": "networking.k8s.io",
    "CiliumNetworkPolicy": "cilium.io",
    "CiliumClusterwideNetworkPolicy": "cilium.io",
    "TracingPolicy": "cilium.io",
    "TracingPolicyNamespaced": "cilium.io",
    "Gateway": "gateway.networking.k8s.io",
    "GatewayClass": "gateway.networking.k8s.io",
    "HTTPRoute": "gateway.networking.k8s.io",
    "GRPCRoute": "gateway.networking.k8s.io",
    "TLSRoute": "gateway.networking.k8s.io",
    "BackendTLSPolicy": "gateway.networking.k8s.io",
    "ReferenceGrant": "gateway.networking.k8s.io",
    "SecretProviderClass": "secrets-store.csi.x-k8s.io",
    "ClusterPolicy": "kyverno.io",
    "Policy": "kyverno.io",
    "RuntimeClass": "node.k8s.io",
    "MutatingPolicy": "policies.kyverno.io",
    "ValidatingPolicy": "policies.kyverno.io",
    "NamespacedMutatingPolicy": "policies.kyverno.io",
    "NamespacedValidatingPolicy": "policies.kyverno.io",
    "GeneratingPolicy": "policies.kyverno.io",
    "ValidatingAdmissionPolicy": "admissionregistration.k8s.io",
    "ValidatingAdmissionPolicyBinding": "admissionregistration.k8s.io",
}
CLUSTER_KINDS = {
    "CiliumClusterwideNetworkPolicy",
    "TracingPolicy",
    "GatewayClass",
    "ClusterPolicy",
    "RuntimeClass",
    "MutatingPolicy",
    "ValidatingPolicy",
    "GeneratingPolicy",
    "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicyBinding",
}


class PolicyInput(BaseModel):
    yaml: str = Field(min_length=1, max_length=MAX_YAML)
    stage: PolicyStage = "draft"
    notes: str = Field(default="", max_length=10000)
    bump: Bump = "patch"
    policy_revision: int | None = Field(default=None, ge=0, strict=True)


class PolicyUpdate(PolicyInput):
    revision: int = Field(ge=1)


class TechnologyUpdate(BaseModel):
    stage: TechnologyStage
    notes: str = Field(max_length=10000)


class ClusterInput(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    environment: str = Field(default="dev", min_length=1, max_length=40)
    notes: str = Field(default="", max_length=10000)
    context: str = Field(default="", max_length=512)

    @field_validator("context")
    @classmethod
    def safe_context(cls, value: str) -> str:
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("Context names must not contain control characters.")
        return value


class ContextInput(BaseModel):
    context: str = Field(min_length=1, max_length=512)

    @field_validator("context")
    @classmethod
    def safe_context(cls, value: str) -> str:
        return ClusterInput.safe_context(value)


class NodeSizingInput(BaseModel):
    initial_nodes: int = Field(ge=1, strict=True)
    min_nodes: int = Field(ge=1, strict=True)
    max_nodes: int = Field(ge=1, strict=True)
    revision: int = Field(ge=0, strict=True)

    @model_validator(mode="after")
    def consistent_bounds(self) -> Self:
        if self.min_nodes > self.max_nodes:
            raise ValueError("The workload minimum must not exceed its maximum.")
        if not self.min_nodes <= self.initial_nodes <= self.max_nodes:
            raise ValueError("Initial workload nodes must be within the minimum and maximum.")
        return self


class ProductConfigInput(BaseModel):
    yaml: str = Field(min_length=1, max_length=MAX_YAML)
    notes: str = Field(default="", max_length=10000)
    revision: int = Field(ge=0)

    @field_validator("yaml")
    @classmethod
    def configuration_mapping(cls, value: str) -> str:
        if "PRIVATE KEY-----" in value:
            raise ValueError("Private key material must not be stored in a cluster profile.")
        try:
            if any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(value)):
                raise ValueError("YAML aliases are not supported.")
            if not isinstance(yaml.safe_load(value), dict):
                raise ValueError("Product configuration must be a YAML mapping.")
        except yaml.YAMLError as error:
            raise ValueError(f"Invalid configuration YAML: {error}") from error
        return value


class LinkInput(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    technology_id: str
    url: str = Field(max_length=2048)
    command: str = Field(default="", max_length=1000)

    @field_validator("url")
    @classmethod
    def valid_url(cls, value: str) -> str:
        parsed = urlsplit(value)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username
            or parsed.password
        ):
            raise ValueError("Links must be HTTP(S) URLs without embedded credentials.")
        if any(ord(char) < 32 for char in value):
            raise ValueError("Links must not contain control characters.")
        return value


def documents(text: str) -> list[dict[str, Any]]:
    if len(text.encode("utf-8")) > MAX_YAML:
        raise ValueError("YAML exceeds the 1 MiB limit.")
    try:
        if "PRIVATE KEY-----" in text:
            raise ValueError("Private key material must not be stored in the catalog.")
        if any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(text)):
            raise ValueError("YAML aliases are not supported in imported policies.")
        parsed = list(yaml.safe_load_all(text))
    except yaml.YAMLError as error:
        raise ValueError(f"Invalid YAML: {error}") from error
    if not parsed or len(parsed) > 100 or any(not isinstance(doc, dict) for doc in parsed):
        raise ValueError("Import 1-100 non-empty YAML mappings.")
    for doc in parsed:
        identity(doc)
    return parsed


def identity(doc: dict[str, Any]) -> tuple[str, str, str]:
    kind, version, metadata = doc.get("kind"), doc.get("apiVersion"), doc.get("metadata")
    if (
        not isinstance(kind, str)
        or kind not in GROUPS
        or not isinstance(version, str)
        or version.split("/")[0] != GROUPS[kind]
    ):
        raise ValueError(
            "Unsupported policy kind/API group. Secret manifests are deliberately excluded."
        )
    if not isinstance(metadata, dict):
        raise ValueError("Policies require a metadata mapping.")
    if kind == "RuntimeClass":
        handler = doc.get("handler")
        if not isinstance(handler, str) or not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", handler
        ):
            raise ValueError("RuntimeClass requires a valid handler, not a spec mapping.")
    elif not isinstance(doc.get("spec"), dict):
        raise ValueError("Policies require a spec mapping.")
    name = metadata.get("name")
    if (
        not isinstance(name, str)
        or len(name) > 253
        or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in name.split(".")
        )
    ):
        raise ValueError("metadata.name must be a Kubernetes DNS name.")
    namespace = "" if kind in CLUSTER_KINDS else metadata.get("namespace", "default")
    if (
        not isinstance(namespace, str)
        or (kind not in CLUSTER_KINDS and not namespace)
        or (namespace and not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", namespace))
    ):
        raise ValueError("metadata.namespace must be a Kubernetes DNS label.")
    if kind in CLUSTER_KINDS and "namespace" in metadata:
        raise ValueError("Cluster-scoped policies must not specify a namespace.")
    return kind, namespace, name
