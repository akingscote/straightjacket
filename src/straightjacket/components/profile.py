import pulumi
import pulumi_kubernetes as k8s

from straightjacket.components.aks import Aks
from straightjacket.config import Settings
from straightjacket.profiles import PROFILE_CONFIGMAP, PROFILE_NAMESPACE


class ProfileRecord(pulumi.ComponentResource):
    def __init__(self, settings: Settings, cluster: Aks, opts: pulumi.ResourceOptions) -> None:
        super().__init__("straightjacket:kubernetes:ProfileRecord", "profile", None, opts)
        self.record = k8s.core.v1.ConfigMap(
            "deployed-profile",
            metadata={
                "name": PROFILE_CONFIGMAP,
                "namespace": PROFILE_NAMESPACE,
                "labels": {"straightjacket.dev/managed-by": "profile-bundles"},
            },
            data=settings.deployment_profile.marker(),
            opts=pulumi.ResourceOptions.merge(
                opts,
                pulumi.ResourceOptions(parent=self, provider=cluster.kubernetes_provider),
            ),
        )
        self.register_outputs({"version": settings.deployment_profile.version})
