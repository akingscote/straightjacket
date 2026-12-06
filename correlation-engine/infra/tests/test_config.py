from dataclasses import replace
from pathlib import Path

import pulumi
import pytest

from straightjacket_engine_infra import config
from straightjacket_engine_infra.config import (
    PROJECT_DIRECTORY,
    NetworkConfig,
    ProcessingPool,
    RegistryConfig,
    Settings,
    VmSize,
)


@pytest.mark.parametrize(
    "changes",
    [
        {"name": "straightjacket-dev"},
        {"name": "sj-engine-test-"},
        {"authorized_api_cidrs": []},
        {"authorized_api_cidrs": [134744072]},
        {"authorized_api_cidrs": ["0.0.0.0/0"]},
        {"authorized_api_cidrs": ["10.0.0.0/24"]},
        {"authorized_api_cidrs": ["8.8.8.1/24"]},
        {"kubernetes_version": "1.29.1"},
        {"system": VmSize("Standard_D2s_v4", 2, 8, "standardDSv4Family")},
        {"system_nodes": 0},
        {"system_nodes": True},
        {"system_nodes": 1.5},
    ],
)
def test_unreviewed_or_lab_shaped_configuration_fails(settings: Settings, changes: dict) -> None:
    with pytest.raises(ValueError):
        replace(settings, **changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"vm_size": ""},
        {"vm_size": None},
        {"vcpus": True},
        {"memory_gib": 0},
        {"quota_family": ""},
        {"min_nodes": 2},
        {"max_nodes": 0},
        {"initial_nodes": 3},
        {"initial_nodes": 1.5},
    ],
)
def test_processing_sizing_and_counts_are_explicit_and_bounded(
    settings: Settings, changes: dict
) -> None:
    with pytest.raises(ValueError):
        replace(settings.processing, **changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"processing_subnet_cidr": "192.168.16.0/24"},
        {"processing_subnet_cidr": "192.168.99.0/24"},
        {"pod_cidr": "192.168.16.0/24"},
        {"dns_service_ip": "10.105.0.1"},
        {"pod_cidr": "172.30.0.0/16"},
        {"pod_cidr": "8.0.0.0/8"},
    ],
)
def test_networks_are_private_disjoint_and_dns_is_not_the_api(changes: dict) -> None:
    with pytest.raises(ValueError):
        NetworkConfig(**changes)


def test_overlay_and_subnet_capacity_include_both_pool_surge_nodes(settings: Settings) -> None:
    with pytest.raises(ValueError, match="Pod CIDR.*surge"):
        replace(settings, network=replace(settings.network, pod_cidr="10.104.0.0/22"))
    small = replace(settings.network, processing_subnet_cidr="192.168.17.0/29")
    assert replace(settings, network=small).processing.max_nodes == 2
    with pytest.raises(ValueError, match="processing subnet.*surge"):
        replace(settings, network=small, processing=replace(settings.processing, max_nodes=3))


def test_budget_uses_both_reviewed_sizes_and_groups_shared_family(settings: Settings) -> None:
    budget = settings.capacity
    assert budget["initial_nodes"] == 3
    assert budget["maximum_nodes_including_surge"] == 6
    assert budget["initial_vcpus"] == 16
    assert budget["maximum_vcpus_including_surge"] == 36
    assert budget["quota_families"] == {
        "standardDSv4Family": {"initial_vcpus": 16, "maximum_with_surge_vcpus": 36}
    }
    assert budget["quota_verified"] is False
    differently_cased = replace(
        settings,
        processing=replace(settings.processing, quota_family="StandardDSv4Family"),
    )
    assert differently_cased.capacity["quota_families"] == budget["quota_families"]
    other = replace(
        settings,
        processing=ProcessingPool("Standard_D8s_v5", 8, 32, "standardDSv5Family"),
    )
    assert len(other.capacity["quota_families"]) == 2


def test_single_system_node_budget_preserves_processing_autoscaling(settings: Settings) -> None:
    single = replace(settings, system_nodes=1)
    budget = single.capacity
    assert budget["initial_nodes"] == 2
    assert budget["maximum_nodes_including_surge"] == 5
    assert budget["initial_vcpus"] == 12
    assert budget["maximum_vcpus_including_surge"] == 32
    assert budget["pools"]["system"]["initial_nodes"] == 1
    assert budget["pools"]["processing"]["maximum_nodes"] == 2


@pytest.mark.parametrize(
    "value",
    [
        {"create_basic": "true"},
        {"existing_resource_id": "/subscriptions/*"},
        {"existing_resource_id": "https://unreviewed.azurecr.io"},
        {
            "create_basic": True,
            "existing_resource_id": (
                "/subscriptions/11111111-1111-4111-8111-111111111111"
                "/resourceGroups/registry-rg/providers/Microsoft.ContainerRegistry/registries/ownedacr"
            ),
        },
    ],
)
def test_registry_creation_and_pull_scope_are_separate_explicit_choices(value: dict) -> None:
    with pytest.raises(ValueError):
        RegistryConfig(**value)


def test_wrong_project_and_backend_fail_before_any_resources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(pulumi, "get_project", lambda: "straightjacket")
    with pytest.raises(ValueError, match="independent"):
        Settings.from_pulumi()
    monkeypatch.setattr(pulumi, "get_project", lambda: "straightjacket-engine")
    monkeypatch.setenv("PULUMI_BACKEND_URL", "azblob://existing-lab-backend")
    with pytest.raises(ValueError, match="backend override"):
        Settings.from_pulumi()
    monkeypatch.setenv("PULUMI_BACKEND_URL", PROJECT_DIRECTORY.parent.as_uri())
    with pytest.raises(ValueError, match="backend override"):
        Settings.from_pulumi()


def test_backend_cannot_alias_another_projects_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "engine"
    project.mkdir()
    target_state = tmp_path / "other-project-state"
    target_state.mkdir()
    (project / ".state").symlink_to(target_state, target_is_directory=True)
    monkeypatch.setattr(pulumi, "get_project", lambda: "straightjacket-engine")
    monkeypatch.setattr(config, "PROJECT_DIRECTORY", project)
    with pytest.raises(ValueError, match="symlinked backend"):
        Settings.from_pulumi()
