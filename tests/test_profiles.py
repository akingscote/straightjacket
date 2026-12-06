import copy
import hashlib
import json
from pathlib import Path

import pytest
import yaml
from straightjacket_profiles import NativePolicies
from straightjacket_profiles.artifacts import ArtifactFiles
from straightjacket_profiles.egress import isolate_scoped_egress
from straightjacket_profiles.policies import (
    ANNOTATIONS,
    binding_for,
    content_digest,
    key,
    policy_id,
)

from straightjacket.assets import ASSET_ROOT
from straightjacket.config import ProcessingConfig, Settings
from straightjacket.namespaces import PRE_PROCESSING_SYSTEM_NAMESPACES
from straightjacket.profiles import DeploymentProfile


def publish(root: Path, value: dict, version: int) -> None:
    directory = root / "development"
    directory.mkdir(parents=True, exist_ok=True)
    value = {**value, "version": version}
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    (directory / f"v{version}.json").write_bytes(raw)
    head = directory / "latest.json"
    previous = json.loads(head.read_text()) if head.exists() else {}
    digests = previous.get("digests", {})
    digest = hashlib.sha256(raw).hexdigest()
    digests[str(version)] = digest
    head.write_text(json.dumps({"version": version, "digest": digest, "digests": digests}))


def baseline() -> dict:
    return json.loads((ASSET_ROOT / "profiles/development/v1.json").read_text())


def test_default_development_dns_uses_provider_lists_without_rewriting_history() -> None:
    selected = DeploymentProfile.resolve("development:latest")
    assert {"matchName": "api.openai.com"} in selected.dns_rules
    assert {"matchName": "openrouter.ai"} in selected.dns_rules
    assert {"matchName": "api.fireworks.ai"} in selected.dns_rules
    assert {"matchPattern": "**.azure.com"} in selected.dns_rules
    assert {"matchName": "akingscote.co.uk"} in selected.dns_rules
    assert {"matchName": "akingscote.co.uk"} not in DeploymentProfile.resolve(
        "development:5"
    ).dns_rules
    historical = DeploymentProfile.resolve("development:1")
    assert historical.dns_rules == baseline()["dns_rules"]
    assert historical.version < selected.version


def test_scoped_egress_rendering_preserves_frozen_profile_and_default_deny() -> None:
    selected = DeploymentProfile.resolve("development:latest")
    key = "CiliumClusterwideNetworkPolicy//sj-profile-external-http"
    frozen = copy.deepcopy(selected.policies[key])
    rendered = next(
        policy
        for policy in selected.extras("cilium")
        if policy["metadata"]["name"] == "sj-profile-external-http"
    )
    exclusion = {"key": "k8s:straightjacket.dev/egress-scope", "operator": "DoesNotExist"}
    assert exclusion in rendered["spec"]["endpointSelector"]["matchExpressions"]
    assert selected.policies[key] == frozen
    assert isolate_scoped_egress(rendered) == rendered
    deny = selected.policies["CiliumClusterwideNetworkPolicy//non-system-default-deny"]
    assert isolate_scoped_egress(deny) == deny


def test_development_includes_only_the_bundled_observational_node_policy() -> None:
    selected = DeploymentProfile.resolve("development:latest")
    policies = selected.extras("tetragon")
    assert len(policies) == 1
    policy = policies[0]
    expected = yaml.safe_load(
        (ASSET_ROOT / "policies/tetragon/development-observation.yaml").read_text()
    )
    assert policy["kind"] == "TracingPolicy"
    assert policy["spec"] == expected["spec"]
    assert policy["metadata"]["labels"]["straightjacket.dev/managed-by"] == "profile-bundles"
    assert not DeploymentProfile.resolve("development:5").extras("tetragon")


@pytest.mark.parametrize("change", ["signal", "probe", "namespace", "unregistered"])
def test_cluster_observation_cannot_expand_into_arbitrary_host_control(change: str) -> None:
    expected = yaml.safe_load(
        (ASSET_ROOT / "policies/tetragon/development-observation.yaml").read_text()
    )
    validator = NativePolicies(frozenset(), observations={expected["metadata"]["name"]: expected})
    validator.validate(expected)
    edited = copy.deepcopy(expected)
    if change == "signal":
        edited["spec"]["kprobes"][0]["selectors"][0]["matchActions"][0]["action"] = "Sigkill"
    elif change == "probe":
        edited["spec"]["kprobes"][0]["call"] = "unreviewed_probe"
    elif change == "namespace":
        edited["metadata"]["namespace"] = "workloads"
    else:
        validator = NativePolicies(frozenset())
    with pytest.raises(ValueError, match="bundled, observe-only"):
        validator.validate(edited)


def test_native_external_policies_remain_optional_owned_cilium_resources(
    tmp_path: Path,
) -> None:
    value = baseline()
    for name in ("external-port-deny", "external-http"):
        value["policies"].append((ASSET_ROOT / f"policies/cilium/{name}.yaml").read_text())
    publish(tmp_path, value, 1)
    selected = DeploymentProfile.resolve("development:latest", tmp_path)
    extras = selected.extras("cilium")
    assert {item["metadata"]["name"] for item in extras} == {
        "sj-profile-external-port-deny",
        "sj-profile-external-http",
    }
    assert all(
        item["metadata"]["labels"]["straightjacket.dev/managed-by"] == "profile-bundles"
        for item in extras
    )


def test_latest_resolves_once_and_pinned_versions_remain_reproducible(tmp_path: Path) -> None:
    original = baseline()
    publish(tmp_path, original, 1)
    resolved = DeploymentProfile.resolve("development:latest", tmp_path)
    changed = copy.deepcopy(original)
    changed["dns"]["enabled"] = False
    changed["dns_rules"] = [{"matchPattern": "*"}]
    publish(tmp_path, changed, 2)
    assert resolved.version == 1
    assert DeploymentProfile.resolve("development:latest", tmp_path).version == 2
    pinned = DeploymentProfile.resolve("development:1", tmp_path)
    assert pinned.digest == resolved.digest and pinned.dns_rules == original["dns_rules"]
    assert Settings("test", "subscription", "tenant").profile == "development:latest"
    historical = tmp_path / "development/v1.json"
    historical.write_text(
        historical.read_text().replace('"name": "development"', '"name": "edited"')
    )
    with pytest.raises(ValueError, match="digest mismatch"):
        DeploymentProfile.resolve("development:1", tmp_path)


@pytest.mark.parametrize("change", ["dns", "snapshot", "platform", "uninspected-egress"])
def test_deployment_rejects_inconsistent_or_unsafe_native_bundles(
    tmp_path: Path,
    change: str,
) -> None:
    value = baseline()
    if change == "dns":
        value["dns_rules"] = [{"matchPattern": "*"}]
    elif change == "snapshot":
        value["domain_lists"][0]["version"] = 2
    elif change == "platform":
        document = yaml.safe_load(value["policies"][0])
        document["spec"]["egress"] = [{"toEntities": ["world"]}]
        value["policies"][0] = yaml.safe_dump(document)
    else:
        value["policies"].append(
            yaml.safe_dump(
                {
                    "apiVersion": "cilium.io/v2",
                    "kind": "CiliumNetworkPolicy",
                    "metadata": {"name": "sj-profile-unsafe", "namespace": "workloads"},
                    "spec": {
                        "endpointSelector": {"matchLabels": {"app": "example"}},
                        "egress": [{}],
                    },
                }
            )
        )
    publish(tmp_path, value, 1)
    with pytest.raises(ValueError):
        DeploymentProfile.resolve("development:latest", tmp_path)


@pytest.mark.parametrize("change", [None, "binding-version", "binding-digest", "catalog"])
def test_deployment_resolves_exact_policy_versions_and_rejects_binding_drift(
    tmp_path: Path, change: str | None
) -> None:
    value = baseline()
    files = ArtifactFiles(tmp_path / "policy-catalog")
    bindings = []
    for text in value["policies"]:
        document = yaml.safe_load(text)
        artifact = files.publish(
            policy_id(document),
            {
                "format": "straightjacket.policy/v1",
                "name": key(document),
                "semantic_version": "0.0.1",
                "content_digest": content_digest(document),
                "document": document,
            },
            expected=0,
            release="0.0.1",
        )
        bindings.append(binding_for(artifact))
    value["bindings"] = bindings
    if change == "binding-version":
        bindings[0]["version"] = "9.0.0"
    elif change == "binding-digest":
        bindings[0]["digest"] = "0" * 64
    elif change == "catalog":
        source = files.directory(bindings[0]["id"]) / "v1.json"
        source.write_text(
            source.read_text().replace('"semantic_version": "0.0.1"', '"semantic_version": "9.0.0"')
        )
    publish(tmp_path / "profiles", value, 1)
    if change is not None:
        with pytest.raises(ValueError):
            DeploymentProfile.resolve("development:latest", tmp_path / "profiles")
        return
    selected = DeploymentProfile.resolve("development:latest", tmp_path / "profiles")
    assert len(selected.bindings) == len(value["policies"])
    for document in selected.policies.values():
        annotations = selected.metadata(document)["annotations"]
        binding = selected.bindings[key(document)]
        assert annotations[ANNOTATIONS["id"]] == binding["id"]
        assert annotations[ANNOTATIONS["version"]] == "0.0.1"
        assert annotations[ANNOTATIONS["digest"]] == binding["digest"]
    historical = DeploymentProfile.resolve("development:1")
    assert historical.bindings == {}
    assert all(
        ANNOTATIONS["version"] not in historical.metadata(document).get("annotations", {})
        for document in historical.policies.values()
    )


@pytest.mark.parametrize("version", [1, 2, 3, 4])
def test_historical_profiles_remain_usable_only_without_processing(version: int) -> None:
    selected = Settings("test", "subscription", "tenant", profile=f"development:{version}")
    frozen = ArtifactFiles(ASSET_ROOT / "profiles").get("development", version)
    assert selected.deployment_profile.digest == frozen["digest"]
    assert selected.deployment_profile.policies == {
        key(document): document for document in map(yaml.safe_load, frozen["policies"])
    }
    with pytest.raises(ValueError, match="Processing requires.*historical workload scope"):
        Settings(
            "test",
            "subscription",
            "tenant",
            profile=f"development:{version}",
            processing=ProcessingConfig(enabled=True, vm_size="Standard_D8s_v5"),
        )


@pytest.mark.parametrize("version", [5, 6])
def test_type_correct_guard_keeps_frozen_processing_profiles_readable(version: int) -> None:
    selected = DeploymentProfile.resolve(f"development:{version}", processing_enabled=True)
    frozen = ArtifactFiles(ASSET_ROOT / "profiles").get("development", version)
    assert selected.digest == frozen["digest"]
    assert selected.policies == {
        key(document): document for document in map(yaml.safe_load, frozen["policies"])
    }


@pytest.mark.parametrize("reordered", [False, True])
def test_current_profile_with_historical_network_extra_fails_enabled_processing(
    tmp_path: Path, reordered: bool
) -> None:
    files = ArtifactFiles(ASSET_ROOT / "profiles")
    value = files.get("development")
    value.pop("bindings")
    historical = next(
        text
        for text in files.get("development", 4)["policies"]
        if yaml.safe_load(text)["metadata"]["name"] == "sj-profile-external-http"
    )
    if reordered:
        document = yaml.safe_load(historical)
        document["spec"]["endpointSelector"]["matchExpressions"][1]["values"].reverse()
        historical = yaml.safe_dump(document)
    value["policies"] = [
        historical
        if yaml.safe_load(text)["metadata"]["name"] == "sj-profile-external-http"
        else text
        for text in value["policies"]
    ]
    publish(tmp_path, value, 1)
    selected = DeploymentProfile.resolve("development:latest", tmp_path)
    document = next(
        item
        for item in selected.extras("cilium")
        if item["metadata"]["name"] == "sj-profile-external-http"
    )
    expected = list(PRE_PROCESSING_SYSTEM_NAMESPACES)
    assert document["spec"]["endpointSelector"]["matchExpressions"][1]["values"] == (
        list(reversed(expected)) if reordered else expected
    )
    with pytest.raises(ValueError, match="Processing requires profile network policies"):
        DeploymentProfile.resolve("development:latest", tmp_path, processing_enabled=True)


def test_historical_compatibility_does_not_accept_other_namespace_exemptions(
    tmp_path: Path,
) -> None:
    value = baseline()
    document = yaml.safe_load(value["policies"][0])
    document["spec"]["endpointSelector"]["matchExpressions"][1]["values"].append("application")
    value["policies"][0] = yaml.safe_dump(document)
    publish(tmp_path, value, 1)
    with pytest.raises(ValueError, match="mandatory platform policy"):
        DeploymentProfile.resolve("development:latest", tmp_path)
