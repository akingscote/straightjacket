"""Always-on processing reservation and opt-in pool/namespace; no engine service deployment."""

from dataclasses import dataclass

import pulumi
import pulumi_kubernetes as k8s

from straightjacket.assets import read_yaml
from straightjacket.components.addons import Addons
from straightjacket.components.aks import Aks
from straightjacket.config import ProcessingConfig
from straightjacket.namespaces import PROCESSING_NAMESPACE, workload_namespace_selector


def admission_policy(policy_name: str, *, enabled: bool) -> dict:
    document = read_yaml(f"processing/{policy_name}.yaml")
    if policy_name == "workload-placement-backstop":
        document["spec"]["matchConstraints"]["namespaceSelector"] = workload_namespace_selector()
    for variable in document["spec"].get("variables", []):
        if variable["name"] == "processingEnabled":
            variable["expression"] = "true" if enabled else "false"
    return document


@dataclass(frozen=True)
class ProcessingDeployment:
    pool: pulumi.CustomResource
    namespace: k8s.core.v1.Namespace
    policies: list[k8s.apiextensions.CustomResource]
    network_policies: list[k8s.apiextensions.CustomResource]
    dependencies: list[pulumi.Resource]


class Processing(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        cluster: Aks,
        addons: Addons,
        config: ProcessingConfig,
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        if config.enabled and cluster.processing_pool is None:
            raise ValueError("Processing security requires the explicitly enabled processing pool.")
        super().__init__("straightjacket:kubernetes:Processing", name, None, opts)
        kube_opts = pulumi.ResourceOptions(parent=self, provider=cluster.kubernetes_provider)
        self.policies: list[k8s.apiextensions.CustomResource] = []
        for policy_name in (
            "pod-backstop",
            "namespace-backstop",
            "binding-backstop",
            "workload-placement-backstop",
        ):
            document = admission_policy(policy_name, enabled=config.enabled)
            policy = k8s.apiextensions.CustomResource(
                f"{name}-{policy_name}",
                api_version=document["apiVersion"],
                kind=document["kind"],
                metadata=document["metadata"],
                spec=document["spec"],
                opts=kube_opts,
            )
            binding = k8s.apiextensions.CustomResource(
                f"{name}-{policy_name}-binding",
                api_version="admissionregistration.k8s.io/v1",
                kind="ValidatingAdmissionPolicyBinding",
                metadata={"name": document["metadata"]["name"]},
                spec={
                    "policyName": document["metadata"]["name"],
                    "validationActions": ["Deny"],
                },
                opts=pulumi.ResourceOptions.merge(
                    kube_opts, pulumi.ResourceOptions(depends_on=[policy])
                ),
            )
            self.policies.extend([policy, binding])
        document = read_yaml("processing/default-deny.yaml")
        self.network_policy_name: str = document["metadata"]["name"]
        if config.enabled:
            del document["spec"]["ingressDeny"]
            del document["spec"]["egressDeny"]
        self.default_deny = k8s.apiextensions.CustomResource(
            f"{name}-default-deny",
            api_version=document["apiVersion"],
            kind=document["kind"],
            metadata=document["metadata"],
            spec=document["spec"],
            opts=pulumi.ResourceOptions.merge(
                kube_opts,
                pulumi.ResourceOptions(depends_on=[*self.policies, addons.cilium]),
            ),
        )
        self.dependencies: list[pulumi.Resource] = [*self.policies, self.default_deny]
        self.deployment: ProcessingDeployment | None = None
        if config.enabled:
            assert cluster.processing_pool is not None
            namespace = k8s.core.v1.Namespace(
                f"{name}-namespace",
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
                    kube_opts, pulumi.ResourceOptions(depends_on=self.dependencies)
                ),
            )
            document = read_yaml("processing/dns.yaml")
            dns = k8s.apiextensions.CustomResource(
                f"{name}-dns",
                api_version=document["apiVersion"],
                kind=document["kind"],
                metadata=document["metadata"],
                spec=document["spec"],
                opts=pulumi.ResourceOptions.merge(
                    kube_opts,
                    pulumi.ResourceOptions(
                        depends_on=[namespace, self.default_deny, addons.cilium]
                    ),
                ),
            )
            self.deployment = ProcessingDeployment(
                pool=cluster.processing_pool,
                namespace=namespace,
                policies=self.policies,
                network_policies=[self.default_deny, dns],
                dependencies=[*self.dependencies, cluster.processing_pool, namespace, dns],
            )
        self.register_outputs(
            {
                "enabled": config.enabled,
                "namespace": self.deployment.namespace.metadata.name if self.deployment else None,
                "pool_id": self.deployment.pool.id if self.deployment else None,
                "reservation_policy": self.network_policy_name,
            }
        )
