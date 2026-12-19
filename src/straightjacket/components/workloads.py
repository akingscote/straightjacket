import pulumi
import pulumi_kubernetes as k8s
from straightjacket_profiles.inspection import compile_policy

from straightjacket.assets import read_yaml
from straightjacket.components.addons import Addons
from straightjacket.components.aks import Aks
from straightjacket.config import Settings
from straightjacket.inspected_routes import baseline
from straightjacket.namespaces import workload_endpoint_selector
from straightjacket.profiles import key


class Workloads(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        settings: Settings,
        cluster: Aks,
        addons: Addons,
        opts: pulumi.ResourceOptions | None = None,
        *,
        security_dependencies: list[pulumi.Resource] | None = None,
    ) -> None:
        super().__init__("straightjacket:kubernetes:Workloads", name, None, opts)
        kube_opts = pulumi.ResourceOptions(
            parent=self,
            provider=cluster.kubernetes_provider,
            depends_on=security_dependencies,
        )
        self.namespace = k8s.core.v1.Namespace(
            f"{name}-namespace",
            metadata={
                "name": settings.workload.namespace,
                "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
            },
            opts=pulumi.ResourceOptions.merge(
                kube_opts, pulumi.ResourceOptions(depends_on=[addons.cilium])
            ),
        )
        deny = read_yaml("policies/workloads/default-deny.yaml")
        deny["spec"]["endpointSelector"] = workload_endpoint_selector()
        self.default_deny = k8s.apiextensions.CustomResource(
            f"{name}-default-deny",
            api_version=deny["apiVersion"],
            kind=deny["kind"],
            metadata=settings.deployment_profile.metadata(deny),
            spec=deny["spec"],
            opts=pulumi.ResourceOptions.merge(
                kube_opts, pulumi.ResourceOptions(depends_on=[self.namespace])
            ),
        )
        self.shared_egress_denies: k8s.apiextensions.CustomResource | None = None
        if settings.network.shared_egress_denies:
            policy = read_yaml("policies/workloads/shared-egress-denies.yaml")
            policy["spec"]["endpointSelector"] = workload_endpoint_selector()
            self.shared_egress_denies = k8s.apiextensions.CustomResource(
                f"{name}-shared-egress-denies",
                api_version=policy["apiVersion"],
                kind=policy["kind"],
                metadata=policy["metadata"],
                spec=policy["spec"],
                opts=pulumi.ResourceOptions.merge(
                    kube_opts, pulumi.ResourceOptions(depends_on=[self.default_deny])
                ),
            )
        self.settings = settings
        self.kube_opts = kube_opts

    def allow_https(
        self,
        certificate_cache: pulumi.Resource,
        upstream_trust: pulumi.Resource,
        *,
        gate_policies: dict[str, dict] | None = None,
        gate_dependencies: list[pulumi.Resource] | None = None,
    ) -> None:
        self.gate_policies = gate_policies
        allow = baseline(self.settings)
        if gate_policies is not None:
            allow = gate_policies[key(allow)]
        profile = self.settings.deployment_profile
        self.allowlist = k8s.apiextensions.CustomResource(
            "workloads-allowlist",
            api_version=allow["apiVersion"],
            kind=allow["kind"],
            metadata=profile.metadata(allow),
            spec=allow["spec"],
            opts=pulumi.ResourceOptions.merge(
                self.kube_opts,
                pulumi.ResourceOptions(
                    depends_on=[
                        self.default_deny,
                        certificate_cache,
                        upstream_trust,
                        *(gate_dependencies or []),
                    ]
                ),
            ),
        )
        self.register_outputs({"namespace": self.namespace.metadata.name})

    def install_profile(
        self, certificates: dict[str, pulumi.Resource] | None = None
    ) -> list[pulumi.Resource]:
        resources: list[pulumi.Resource] = []
        for document in self.settings.deployment_profile.extras("cilium"):
            dependencies: list[pulumi.Resource] = [self.allowlist, self.namespace]
            if self.gate_policies is not None:
                document = self.gate_policies[key(document)]
            elif certificates is not None:
                document, requests = compile_policy(document)
                dependencies.extend(certificates[item["metadata"]["name"]] for item in requests)
            resources.append(
                k8s.apiextensions.CustomResource(
                    "profile-cilium-" + key(document),
                    api_version=document["apiVersion"],
                    kind=document["kind"],
                    metadata=document["metadata"],
                    spec=document["spec"],
                    opts=pulumi.ResourceOptions.merge(
                        self.kube_opts,
                        pulumi.ResourceOptions(depends_on=dependencies),
                    ),
                )
            )
        return resources
