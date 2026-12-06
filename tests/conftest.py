import base64
import uuid
from copy import deepcopy
from typing import Any

import pulumi
import pytest
import yaml
from pulumi.runtime import MockCallArgs, MockResourceArgs, Mocks
from pulumi.runtime.mocks import MockMonitor
from pulumi.runtime.proto import resource_pb2

KUBECONFIG = """\
apiVersion: v1
kind: Config
clusters:
  - name: mock
    cluster:
      server: https://mock.aks.example
contexts: []
users: []
"""


class LabMocks(Mocks):
    def __init__(self) -> None:
        self.resources: dict[str, MockResourceArgs] = {}
        self.calls: list[MockCallArgs] = []
        self.hosts_at_cluster_registration: list[str] = []
        self.ignored_changes: dict[str, list[str]] = {}
        self.dependencies: dict[str, list[str]] = {}

    def new_resource(self, args: MockResourceArgs) -> tuple[str, dict[str, Any]]:
        self.resources[args.name] = args
        state = deepcopy(args.inputs)
        resource_id = f"/subscriptions/mock/resourceGroups/mock/providers/mock/{args.name}"
        state["name"] = state.get("resourceName") or state.get("resourceGroupName") or args.name
        if args.typ.endswith(":StorageAccount"):
            state["name"] = state["accountName"]
        if args.typ.endswith(":DedicatedHostGroup"):
            state["name"] = state["hostGroupName"]
        if args.typ.endswith(":UserAssignedIdentity"):
            state["principalId"] = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{args.name}/principal"))
            state["clientId"] = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{args.name}/client"))
        if args.typ.endswith(":ManagedCluster"):
            self.hosts_at_cluster_registration = [
                resource.name
                for resource in self.resources.values()
                if resource.typ.endswith(":DedicatedHost")
            ]
            state["fqdn"] = "mock.aks.example"
            state["oidcIssuerProfile"] = {
                "enabled": True,
                "issuerURL": "https://mock.issuer.example/",
            }
            state["identity"] = {
                **state["identity"],
                "userAssignedIdentities": {
                    identity_id: {} for identity_id in state["identity"]["userAssignedIdentities"]
                },
            }
            if state["addonProfiles"]["omsagent"]["enabled"]:
                state["addonProfiles"]["omsagent"] = {
                    **state["addonProfiles"]["omsagent"],
                    "identity": {
                        "objectId": str(uuid.uuid5(uuid.NAMESPACE_URL, "monitoring/principal")),
                        "clientId": str(uuid.uuid5(uuid.NAMESPACE_URL, "monitoring/client")),
                        "resourceId": "/mock/monitoring-identity",
                    },
                }
        if args.typ == "command:local:Command":
            state["stdout"] = "Mock PKI bootstrap completed."
        return resource_id, state

    def call(self, args: MockCallArgs) -> dict[str, Any]:
        self.calls.append(args)
        if args.token == "azure-native:authorization:getClientConfig":
            return {
                "objectId": "mock-importer",
                "clientId": "mock-client",
                "subscriptionId": "subscription",
                "tenantId": "tenant",
            }
        if args.token.endswith(":listManagedClusterAdminCredentials"):
            return {
                "kubeconfigs": [
                    {
                        "name": "clusterAdmin",
                        "value": base64.b64encode(KUBECONFIG.encode()).decode(),
                    }
                ]
            }
        if args.token == "kubernetes:yaml:decode":
            return {"result": [doc for doc in yaml.safe_load_all(args.args["text"]) if doc]}
        raise AssertionError(f"Unexpected provider invoke: {args.token}")


class LabMockMonitor(MockMonitor):
    def __init__(self, mocks: LabMocks) -> None:
        super().__init__(mocks)
        self.ignored_changes = mocks.ignored_changes
        self.dependencies = mocks.dependencies

    def RegisterResource(
        self, request: resource_pb2.RegisterResourceRequest
    ) -> resource_pb2.RegisterResourceResponse:
        self.ignored_changes[request.name] = list(request.ignoreChanges)
        self.dependencies[request.name] = list(request.dependencies)
        return super().RegisterResource(request)


@pytest.fixture
def mocks(monkeypatch: pytest.MonkeyPatch) -> LabMocks:
    monkeypatch.setattr(
        "straightjacket.components.pki.public_trust_bundle",
        lambda _: "-----BEGIN CERTIFICATE-----\nMOCK PUBLIC TRUST\n-----END CERTIFICATE-----\n",
    )
    mocks = LabMocks()
    pulumi.runtime.set_mocks(
        mocks,
        project="straightjacket",
        stack="test",
        preview=False,
        monitor=LabMockMonitor(mocks),
    )
    return mocks
