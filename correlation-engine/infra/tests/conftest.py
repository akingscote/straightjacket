import base64
from copy import deepcopy
from uuid import NAMESPACE_URL, uuid5

import pulumi
import pytest
from pulumi.runtime import MockCallArgs, MockResourceArgs, Mocks
from pulumi.runtime.mocks import MockMonitor
from pulumi.runtime.proto import resource_pb2

from straightjacket_engine_infra.config import ProcessingPool, Settings, VmSize

SUBSCRIPTION = "11111111-1111-4111-8111-111111111111"
TENANT = "22222222-2222-4222-8222-222222222222"
CLUSTER_UID = "33333333-3333-4333-8333-333333333333"
KUBECONFIG = """\
apiVersion: v1
kind: Config
clusters:
- name: engine
  cluster:
    server: https://engine.mock.invalid
    certificate-authority-data: ZmFrZQ==
contexts:
- name: engine-admin
  context: {cluster: engine, user: engine-admin}
current-context: engine-admin
users:
- name: engine-admin
  user:
    client-certificate-data: ZmFrZQ==
    client-key-data: ZmFrZQ==
"""


@pytest.fixture
def settings() -> Settings:
    return Settings(
        name="sj-engine-test",
        subscription_id=SUBSCRIPTION,
        tenant_id=TENANT,
        location="uksouth",
        authorized_api_cidrs=["8.8.8.8/32"],
        system=VmSize("Standard_D4s_v4", 4, 16, "standardDSv4Family"),
        processing=ProcessingPool("Standard_D8s_v4", 8, 32, "standardDSv4Family"),
    )


class EngineMocks(Mocks):
    def __init__(self) -> None:
        self.resources: dict[str, MockResourceArgs] = {}
        self.calls: list[MockCallArgs] = []
        self.ignored_changes: dict[str, list[str]] = {}
        self.dependencies: dict[str, list[str]] = {}
        self.reads: dict[str, str] = {}

    def new_resource(self, args: MockResourceArgs) -> tuple[str, dict]:
        self.resources[args.name] = args
        state = deepcopy(args.inputs)
        name = state.get("resourceName") or state.get("resourceGroupName") or args.name
        group = state.get("resourceGroupName", "sj-engine-test-engine-rg")
        resource_id = (
            f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{group}/providers/mock/{args.name}"
        )
        state["name"] = name
        if args.resource_id:
            self.reads[args.name] = args.resource_id
        if args.typ.endswith(":ResourceGroup"):
            resource_id = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{name}"
        if args.typ.endswith(":UserAssignedIdentity"):
            state["principalId"] = str(uuid5(NAMESPACE_URL, args.name + "/principal"))
            state["clientId"] = str(uuid5(NAMESPACE_URL, args.name + "/client"))
        if args.typ.endswith(":ManagedCluster"):
            state["fqdn"] = "engine.mock.invalid"
            state["identity"]["userAssignedIdentities"] = {
                identity: {} for identity in state["identity"]["userAssignedIdentities"]
            }
        if args.typ == "azure-native:containerregistry:Registry":
            state["name"] = state["registryName"]
            state["loginServer"] = state["registryName"] + ".azurecr.io"
        if args.name == "engine-cluster-identity":
            state["metadata"] = {"name": "kube-system", "uid": CLUSTER_UID}
        if args.name == "engine-api-service":
            state["metadata"] = {"name": "kubernetes", "namespace": "default"}
            state["spec"] = {
                "clusterIP": "10.105.0.1",
                "ports": [{"port": 443, "protocol": "TCP", "targetPort": 443}],
            }
        if args.name == "engine-api-endpoints":
            state["metadata"] = {"name": "kubernetes", "namespace": "default"}
            state["subsets"] = [
                {
                    "addresses": [{"ip": "10.106.0.4"}, {"ip": "10.106.0.5"}],
                    "ports": [{"name": "https", "port": 443, "protocol": "TCP"}],
                }
            ]
        return resource_id, state

    def call(self, args: MockCallArgs) -> dict:
        self.calls.append(args)
        if args.token == "azure-native:containerservice:listManagedClusterAdminCredentials":
            return {
                "kubeconfigs": [
                    {
                        "name": "clusterAdmin",
                        "value": base64.b64encode(KUBECONFIG.encode()).decode(),
                    }
                ]
            }
        raise AssertionError(f"Unexpected provider invoke: {args.token}")


class Monitor(MockMonitor):
    def __init__(self, mocks: EngineMocks) -> None:
        super().__init__(mocks)
        self.mocks_record = mocks

    def RegisterResource(
        self, request: resource_pb2.RegisterResourceRequest
    ) -> resource_pb2.RegisterResourceResponse:
        self.mocks_record.ignored_changes[request.name] = list(request.ignoreChanges)
        self.mocks_record.dependencies[request.name] = list(request.dependencies)
        return super().RegisterResource(request)


@pytest.fixture
def mocks() -> EngineMocks:
    value = EngineMocks()
    pulumi.runtime.set_mocks(
        value,
        project="straightjacket-engine",
        stack="test",
        preview=False,
        monitor=Monitor(value),
    )
    return value
