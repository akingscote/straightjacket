import pulumi
import pytest
from conftest import LabMocks

from straightjacket.components.monitoring.telemetry import monitoring_principal
from straightjacket.config import MonitoringConfig, Settings
from straightjacket.lab import Lab


@pulumi.runtime.test
def test_opt_in_provisions_the_complete_cloud_monitoring_pipeline(
    mocks: LabMocks,
) -> pulumi.Output[None]:
    lab = Lab(Settings("test", "subscription", "tenant", monitoring=MonitoringConfig(enabled=True)))
    assert lab.monitoring is not None
    assert lab.monitoring.telemetry is not None
    monitoring = lab.monitoring
    assert monitoring.sentinel.shadow_alert is not None
    telemetry = monitoring.telemetry
    assert telemetry is not None

    def check(values: list[object]) -> None:
        cluster = mocks.resources["aks"].inputs
        assert cluster["addonProfiles"]["omsagent"] == {
            "enabled": True,
            "config": {"logAnalyticsWorkspaceResourceID": values[0], "useAADAuth": "true"},
        }
        assert mocks.resources["sentinel-onboarding"].inputs["workspaceName"]
        assert mocks.resources["telemetry-association"].inputs == {
            "associationName": "test-container-insights",
            "resourceUri": values[1],
            "dataCollectionRuleId": values[2],
        }
        rule = mocks.resources["telemetry"].inputs
        assert rule["destinations"]["logAnalytics"][0]["workspaceResourceId"] == values[0]
        assert (
            rule["dataSources"]["extensions"][0]["extensionSettings"]["dataCollectionSettings"][
                "enableContainerLogV2"
            ]
            is True
        )
        assert "Microsoft-ContainerLogV2" in rule["dataFlows"][0]["streams"]
        assert "Microsoft-ContainerLog" not in rule["dataFlows"][0]["streams"]
        configmap = mocks.resources["telemetry-agent-config"].inputs
        assert configmap["metadata"]["namespace"] == "kube-system"
        assert (
            'collect_system_pod_logs = ["kube-system:tetragon"]'
            in configmap["data"]["log-data-collection-settings"]
        )
        assert mocks.resources["telemetry-publisher-role"].inputs["scope"] == values[2]
        query = mocks.resources["sentinel-shadow-alert"].inputs["query"]
        for event in ("process_kprobe", "process_exec", "process_exit"):
            assert f"Event.{event}.process" in query
        assert 'tostring(Event.process_kprobe.args) contains "/etc/shadow"' in query

    return pulumi.Output.all(
        monitoring.workspace.id,
        lab.aks.cluster.id,
        telemetry.rule.id,
        telemetry.agent_config.id,
        telemetry.publisher_role.id,
        monitoring.sentinel.shadow_alert.id,
    ).apply(check)


def test_enabled_monitoring_fails_if_aks_does_not_return_its_agent_identity() -> None:
    with pytest.raises(ValueError, match="no Container Insights add-on"):
        monitoring_principal({})


@pytest.mark.parametrize("level", ["platform", "runtime"])
@pulumi.runtime.test
def test_platform_diagnostics_and_runtime_ingestion_are_independent(
    mocks: LabMocks, level: str
) -> pulumi.Output[None]:
    subscription = "11111111-1111-4111-8111-111111111111"
    storage = (
        f"/subscriptions/{subscription}/resourceGroups/owned/"
        "providers/Microsoft.Storage/storageAccounts/ownedstorage/blobServices/default"
    )
    lab = Lab(
        Settings(
            "test",
            subscription,
            "tenant",
            monitoring=MonitoringConfig(level=level, storage_resource_ids=[storage]),
        )
    )
    monitoring = lab.monitoring
    assert monitoring is not None and monitoring.diagnostics is not None
    assert (monitoring.telemetry is not None) is (level == "runtime")

    def check(_values: list[object]) -> None:
        diagnostics = [r for r in mocks.resources.values() if r.typ.endswith(":DiagnosticSetting")]
        assert len(diagnostics) == 3
        aks = mocks.resources["platform-diagnostics-aks"].inputs
        vault = mocks.resources["platform-diagnostics-keyvault"].inputs
        assert {log["category"] for log in aks["logs"]} == {
            "kube-apiserver",
            "kube-controller-manager",
            "kube-scheduler",
            "cluster-autoscaler",
            "kube-audit-admin",
        }
        assert vault["logs"] == [{"category": "AuditEvent", "enabled": True}]
        assert all(resource.inputs["workspaceId"] == aks["workspaceId"] for resource in diagnostics)
        assert next(r for r in diagnostics if r.inputs["resourceUri"] == storage).inputs[
            "logs"
        ] == [
            {"category": category, "enabled": True}
            for category in ("StorageRead", "StorageWrite", "StorageDelete")
        ]
        assert mocks.resources["aks"].inputs["addonProfiles"]["omsagent"]["enabled"] is (
            level == "runtime"
        )
        assert ("telemetry" in mocks.resources) is (level == "runtime")
        assert ("sentinel-onboarding" in mocks.resources) is (level == "runtime")
        assert not any(
            resource.typ.endswith(":StorageAccount") for resource in mocks.resources.values()
        )

    return pulumi.Output.all(
        lab.aks.cluster.id,
        lab.certificates.cache.id,
        *(resource.id for resource in monitoring.diagnostics.settings),
    ).apply(check)
