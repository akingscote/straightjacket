from importlib.resources import files

import pulumi
import pulumi_kubernetes as k8s
import yaml

from straightjacket_engine_infra.components.cluster import Cluster
from straightjacket_engine_infra.config import PROCESSING_NAMESPACE


def manifest(name: str) -> dict:
    return yaml.safe_load(
        files("straightjacket_engine_infra").joinpath("assets", name + ".yaml").read_text()
    )


class Security(pulumi.ComponentResource):
    def __init__(self, cluster: Cluster, opts: pulumi.ResourceOptions) -> None:
        super().__init__("straightjacket-engine:kubernetes:Security", "engine-security", None, opts)
        child = pulumi.ResourceOptions(parent=self, provider=cluster.provider)
        self.admission: list[k8s.apiextensions.CustomResource] = []
        for name in ("namespace-guard", "placement-guard"):
            document = manifest(name)
            policy = k8s.apiextensions.CustomResource(
                f"engine-{name}",
                api_version=document["apiVersion"],
                kind=document["kind"],
                metadata=document["metadata"],
                spec=document["spec"],
                opts=child,
            )
            binding = k8s.apiextensions.CustomResource(
                f"engine-{name}-binding",
                api_version="admissionregistration.k8s.io/v1",
                kind="ValidatingAdmissionPolicyBinding",
                metadata=document["metadata"],
                spec={"policyName": document["metadata"]["name"], "validationActions": ["Deny"]},
                opts=pulumi.ResourceOptions.merge(
                    child, pulumi.ResourceOptions(depends_on=[policy])
                ),
            )
            self.admission.extend([policy, binding])
        self.namespace = k8s.core.v1.Namespace(
            "engine-namespace",
            metadata={
                "name": PROCESSING_NAMESPACE,
                "labels": {
                    "pod-security.kubernetes.io/enforce": "restricted",
                    "pod-security.kubernetes.io/enforce-version": "latest",
                    "pod-security.kubernetes.io/audit": "restricted",
                    "pod-security.kubernetes.io/warn": "restricted",
                },
            },
            opts=pulumi.ResourceOptions.merge(
                child, pulumi.ResourceOptions(depends_on=self.admission)
            ),
        )
        self.default_deny = k8s.networking.v1.NetworkPolicy(
            "engine-default-deny",
            metadata=k8s.meta.v1.ObjectMetaArgs(
                name="engine-default-deny", namespace=self.namespace.metadata.name
            ),
            spec=k8s.networking.v1.NetworkPolicySpecArgs(
                pod_selector=k8s.meta.v1.LabelSelectorArgs(),
                policy_types=["Ingress", "Egress"],
                ingress=[],
                egress=[],
            ),
            opts=child,
        )
        self.dns = k8s.networking.v1.NetworkPolicy(
            "engine-cluster-dns",
            metadata=k8s.meta.v1.ObjectMetaArgs(
                name="engine-cluster-dns", namespace=self.namespace.metadata.name
            ),
            spec=k8s.networking.v1.NetworkPolicySpecArgs(
                pod_selector=k8s.meta.v1.LabelSelectorArgs(),
                policy_types=["Egress"],
                egress=[
                    k8s.networking.v1.NetworkPolicyEgressRuleArgs(
                        to=[
                            k8s.networking.v1.NetworkPolicyPeerArgs(
                                namespace_selector=k8s.meta.v1.LabelSelectorArgs(
                                    match_labels={"kubernetes.io/metadata.name": "kube-system"}
                                ),
                                pod_selector=k8s.meta.v1.LabelSelectorArgs(
                                    match_labels={"k8s-app": "kube-dns"}
                                ),
                            )
                        ],
                        ports=[
                            k8s.networking.v1.NetworkPolicyPortArgs(port=53, protocol=protocol)
                            for protocol in ("UDP", "TCP")
                        ],
                    )
                ],
            ),
            opts=pulumi.ResourceOptions.merge(
                child, pulumi.ResourceOptions(depends_on=[self.default_deny])
            ),
        )
        self.dependencies: list[pulumi.Resource] = [
            *self.admission,
            self.namespace,
            self.default_deny,
            self.dns,
            cluster.processing_pool,
        ]
        self.register_outputs({"namespace": self.namespace.metadata.name})
