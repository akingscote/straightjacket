import pulumi
import pulumi_kubernetes as k8s

from straightjacket.assets import ASSET_ROOT, read_yaml
from straightjacket.components.aks import Aks
from straightjacket.config import Settings
from straightjacket.host_canaries import CANARIES
from straightjacket.profiles import key


class Addons(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        settings: Settings,
        cluster: Aks,
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        super().__init__("straightjacket:kubernetes:Addons", name, None, opts)
        self.gateway_crds = k8s.yaml.ConfigGroup(
            f"{name}-gateway-crds",
            files=[str(path) for path in sorted((ASSET_ROOT / "gateway-api").glob("*.yaml"))],
            opts=pulumi.ResourceOptions(parent=self, provider=cluster.kubernetes_provider),
        )
        cilium_values = read_yaml("charts/cilium.yaml")
        cilium_values["k8sServiceHost"] = cluster.cluster.fqdn
        cilium_values["ipam"] = {
            "mode": "cluster-pool",
            "operator": {"clusterPoolIPv4PodCIDRList": [settings.network.pod_cidr]},
        }
        self.cilium = k8s.helm.v3.Release(
            f"{name}-cilium",
            name="cilium",
            namespace="kube-system",
            chart="cilium",
            version=settings.addons.cilium_version,
            repository_opts=k8s.helm.v3.RepositoryOptsArgs(repo="https://helm.cilium.io/"),
            values=cilium_values,
            timeout=900,
            opts=pulumi.ResourceOptions(
                parent=self,
                provider=cluster.kubernetes_provider,
                depends_on=self.gateway_crds.resources.apply(
                    lambda resources: list(resources.values())
                ),
            ),
        )
        self.tetragon = k8s.helm.v3.Release(
            f"{name}-tetragon",
            name="tetragon",
            namespace="kube-system",
            chart="tetragon",
            version=settings.addons.tetragon_version,
            repository_opts=k8s.helm.v3.RepositoryOptsArgs(repo="https://helm.cilium.io/"),
            values=read_yaml("charts/tetragon.yaml"),
            timeout=900,
            opts=pulumi.ResourceOptions(
                parent=self,
                provider=cluster.kubernetes_provider,
                depends_on=[self.cilium],
            ),
        )
        policy = read_yaml("policies/tetragon/host-canaries.yaml")
        self.canary_policy_name: str = policy["metadata"]["name"]
        match = policy["spec"]["kprobes"][0]["selectors"][0]["matchArgs"][0]
        match["values"] = list(CANARIES)
        self.canary_policy = k8s.apiextensions.CustomResource(
            f"{name}-host-canaries",
            api_version=policy["apiVersion"],
            kind=policy["kind"],
            metadata=policy["metadata"],
            spec=policy["spec"],
            opts=pulumi.ResourceOptions(
                parent=self, provider=cluster.kubernetes_provider, depends_on=[self.tetragon]
            ),
        )
        self.register_outputs({"cilium": self.cilium.name, "tetragon": self.tetragon.name})

    def install_profile(
        self, settings: Settings, cluster: Aks, dependencies: list[pulumi.Resource]
    ) -> list[pulumi.Resource]:
        return [
            k8s.apiextensions.CustomResource(
                "profile-tetragon-" + key(document),
                api_version=document["apiVersion"],
                kind=document["kind"],
                metadata=document["metadata"],
                spec=document["spec"],
                opts=pulumi.ResourceOptions(
                    parent=self,
                    provider=cluster.kubernetes_provider,
                    depends_on=[self.tetragon, *dependencies],
                ),
            )
            for document in settings.deployment_profile.extras("tetragon")
        ]
