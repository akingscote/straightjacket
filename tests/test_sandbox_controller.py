import json

import pulumi
from conftest import LabMocks

from straightjacket.components.sandbox_controller import snapshot_storage_name
from straightjacket.config import SandboxControllerConfig, Settings
from straightjacket.lab import Lab


@pulumi.runtime.test
def test_sandbox_controller_is_node_scoped_and_uses_exact_storage_identity(
    mocks: LabMocks,
) -> pulumi.Output[None]:
    subscription = "11111111-1111-4111-8111-111111111111"
    lab = Lab(
        Settings(
            "test",
            subscription,
            "tenant",
            sandbox_controller=SandboxControllerConfig(
                enabled=True,
                storage_container="forensics",
                grant_deployer_downloads=True,
            ),
        )
    )

    def check(_values: list[object]) -> None:
        assert lab.sandbox_controller is not None
        daemonset = mocks.resources["sandbox-controller-daemonset"].inputs["spec"]["template"]
        assert daemonset["spec"]["nodeSelector"] == {
            "agentpool": "workloads",
            "kubernetes.io/arch": "amd64",
            "kubernetes.io/os": "linux",
            "straightjacket.dev.node-restriction.kubernetes.io/gvisor-ready": "true",
        }
        assert daemonset["metadata"]["labels"]["azure.workload.identity/use"] == "true"
        assert daemonset["spec"]["containers"][0]["securityContext"]["privileged"] is True
        env = {
            item["name"]: item.get("value") for item in daemonset["spec"]["containers"][0]["env"]
        }
        account = snapshot_storage_name(Settings("test", subscription, "tenant"))
        assert env["SNAPSHOT_STORAGE_ENDPOINT"] == f"https://{account}.blob.core.windows.net"
        assert env["SNAPSHOT_STORAGE_CONTAINER"] == "forensics"
        assert "straightjacket-runtime" in json.dumps(env["SYSTEM_NAMESPACES"])
        role = mocks.resources["sandbox-controller-role"].inputs["rules"]
        assert not any("*" in rule.get("verbs", []) for rule in role)
        assignment = mocks.resources["sandbox-controller-storage-role"].inputs
        assert assignment["scope"].endswith("/providers/mock/sandbox-controller-storage-account")
        reader = mocks.resources["sandbox-controller-deployer-reader-role"].inputs
        assert reader["scope"] == assignment["scope"]
        assert reader["principalId"] == "mock-importer"
        assert reader["principalId"] != assignment["principalId"]
        assert reader["principalType"] == "User"
        storage_account = mocks.resources["sandbox-controller-storage-account"].inputs
        assert storage_account["accountName"] == account
        assert storage_account["allowSharedKeyAccess"] is False
        assert storage_account["allowBlobPublicAccess"] is False
        container = mocks.resources["sandbox-controller-storage-container"].inputs
        assert container["containerName"] == "forensics"
        assert container["publicAccess"] == "None"
        assert mocks.resources["sandbox-controller-operations-crd"].inputs["spec"]["versions"][0][
            "schema"
        ]["openAPIV3Schema"]["properties"]["spec"]["properties"]["action"]["enum"] == [
            "pause",
            "resume",
            "snapshot",
        ]

    return pulumi.Output.all(
        lab.sandbox_controller.daemonset.id,
        lab.sandbox_controller.crd.id,
        lab.sandbox_controller.storage_role.id,
    ).apply(check)
