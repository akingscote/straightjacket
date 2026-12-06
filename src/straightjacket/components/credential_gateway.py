"""Optional Kubernetes-native egress credential injection infrastructure."""

from pathlib import Path

import pulumi
import pulumi_kubernetes as k8s

from straightjacket.assets import ASSET_ROOT, read_yaml
from straightjacket.components.aks import Aks
from straightjacket.config import Settings


class CredentialGateway(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        settings: Settings,
        cluster: Aks,
        namespace: k8s.core.v1.Namespace,
        dependencies: list[pulumi.Resource],
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        super().__init__("straightjacket:kubernetes:CredentialGateway", name, None, opts)
        kube = pulumi.ResourceOptions(parent=self, provider=cluster.kubernetes_provider)
        crd_path = Path(ASSET_ROOT / "envoy-gateway/crds.yaml")
        self.crds = k8s.yaml.ConfigGroup(
            f"{name}-crds",
            files=[str(crd_path)],
            opts=kube,
        )
        crd_resources = self.crds.resources.apply(lambda resources: list(resources.values()))
        self.release = k8s.helm.v3.Release(
            f"{name}-controller",
            name="envoy-gateway",
            namespace=namespace.metadata.name,
            chart="oci://docker.io/envoyproxy/gateway-helm",
            version=settings.credential_gateway.version,
            skip_crds=True,
            values=read_yaml("charts/envoy-gateway.yaml"),
            timeout=900,
            opts=pulumi.ResourceOptions.merge(
                kube,
                pulumi.ResourceOptions.merge(
                    pulumi.ResourceOptions(depends_on=[namespace, *dependencies]),
                    pulumi.ResourceOptions(depends_on=crd_resources),  # type: ignore[arg-type]
                ),
            ),
        )
        self.resources = k8s.yaml.ConfigGroup(
            f"{name}-base",
            files=[str(ASSET_ROOT / "envoy-gateway/base.yaml")],
            opts=pulumi.ResourceOptions.merge(
                kube,
                pulumi.ResourceOptions(depends_on=[self.release]),
            ),
        )
        self.register_outputs(
            {
                "enabled": True,
                "version": settings.credential_gateway.version,
                "namespace": namespace.metadata.name,
            }
        )
