import json
import runpy
from pathlib import Path

import pulumi
import pytest
import yaml
from conftest import LabMocks


@pytest.mark.parametrize("monitoring_enabled", [False, True])
@pulumi.runtime.test
def test_program_runs_from_infra_with_example_stack_config(
    mocks: LabMocks, monkeypatch: pytest.MonkeyPatch, monitoring_enabled: bool
) -> pulumi.Output[None]:
    infra = Path(__file__).resolve().parents[1] / "infra"
    config = yaml.safe_load((infra / "Pulumi.dev.yaml.example").read_text())["config"]
    assert config["straightjacket:monitoring"] == {"enabled": False}
    config["straightjacket:monitoring"] = {"enabled": monitoring_enabled}
    pulumi.runtime.set_all_config(
        {
            key: value if isinstance(value, str) else json.dumps(value)
            for key, value in config.items()
        }
    )
    monkeypatch.chdir(infra)
    exports: dict[str, object] = {}
    monkeypatch.setattr(pulumi, "export", lambda name, value: exports.update({name: value}))
    program = runpy.run_path(str(infra / "__main__.py"))
    lab = program["lab"]

    def check(_values: list[object]) -> None:
        assert mocks.resources["aks"].inputs["resourceName"] == "straightjacket"
        assert mocks.resources["aks"].inputs["dnsPrefix"] == "straightjacket"
        assert exports["monitoring_enabled"] is monitoring_enabled
        assert exports["sandbox_controller_enabled"] is False
        assert ("sentinel_workspace_id" in exports) is monitoring_enabled
        assert ("sentinel_workspace_name" in exports) is monitoring_enabled
        if monitoring_enabled:
            assert lab.monitoring is not None
            assert "telemetry-association" in mocks.resources
        else:
            assert lab.monitoring is None
            assert mocks.resources["aks"].inputs["addonProfiles"]["omsagent"] == {"enabled": False}
        assert program["settings"].workload.allowed_domains == ["akingscote.co.uk"]
        assert exports["node_pool_capacity"] == {
            "system": {
                "vm_size": "Standard_D4s_v4",
                "initial": 1,
                "maximum": 1,
                "upgrade_surge": 1,
            },
            "workloads": {
                "vm_size": "Standard_D2s_v4",
                "initial": 1,
                "maximum": 2,
                "upgrade_surge": 1,
            },
        }
        assert lab.dedicated_hosts is None
        assert not any(
            resource.typ.endswith((":DedicatedHost", ":DedicatedHostGroup"))
            for resource in mocks.resources.values()
        )

    return pulumi.Output.all(
        lab.aks.cluster.id,
        lab.certificates.cache.id,
        lab.workloads.allowlist.id,
    ).apply(check)
