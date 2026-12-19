import hashlib
import json
from pathlib import Path

import pulumi
import pulumi_kubernetes as k8s
from straightjacket_telemetry import installer_files
from straightjacket_telemetry.policy import CapturePolicy

from straightjacket.assets import read_yaml
from straightjacket.components.addons import Addons
from straightjacket.components.aks import Aks
from straightjacket.config import Settings
from straightjacket.namespaces import (
    SYSTEM_NAMESPACES,
    non_system_namespace_condition,
    workload_namespace_selector,
)

RUNTIME_NAMESPACE = "straightjacket-runtime"


class Sandbox(pulumi.ComponentResource):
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
        super().__init__("straightjacket:kubernetes:Sandbox", name, None, opts)
        kube_opts = pulumi.ResourceOptions(
            parent=self,
            provider=cluster.kubernetes_provider,
            depends_on=security_dependencies,
        )
        self.kube_opts = kube_opts
        self.profile = settings.deployment_profile
        runtime_namespace = k8s.core.v1.Namespace(
            f"{name}-runtime-namespace",
            metadata={
                "name": RUNTIME_NAMESPACE,
                "labels": {"pod-security.kubernetes.io/enforce": "privileged"},
            },
            opts=pulumi.ResourceOptions.merge(
                kube_opts, pulumi.ResourceOptions(depends_on=[addons.cilium])
            ),
        )
        self.runtime_namespace = runtime_namespace
        account = k8s.core.v1.ServiceAccount(
            f"{name}-installer-account",
            metadata={"name": "gvisor-installer", "namespace": runtime_namespace.metadata.name},
            opts=kube_opts,
        )
        role = k8s.rbac.v1.ClusterRole(
            f"{name}-installer-role",
            metadata={"name": "straightjacket-gvisor-installer"},
            rules=[
                k8s.rbac.v1.PolicyRuleArgs(
                    api_groups=[""],
                    resources=["nodes"],
                    verbs=["get", "patch"],
                ),
                k8s.rbac.v1.PolicyRuleArgs(
                    api_groups=["cilium.io"],
                    resources=["ciliumclusterwidenetworkpolicies"],
                    resource_names=["non-system-dns-https-allowlist", "sj-profile-external-http"],
                    verbs=["get"],
                ),
                *(
                    [
                        k8s.rbac.v1.PolicyRuleArgs(
                            api_groups=[""],
                            resources=["namespaces"],
                            resource_names=["kube-system"],
                            verbs=["get"],
                        )
                    ]
                    if settings.inspection_gate.enabled
                    else []
                ),
            ],
            opts=kube_opts,
        )
        binding = k8s.rbac.v1.ClusterRoleBinding(
            f"{name}-installer-binding",
            metadata={"name": "straightjacket-gvisor-installer"},
            role_ref=k8s.rbac.v1.RoleRefArgs(
                api_group="rbac.authorization.k8s.io",
                kind="ClusterRole",
                name=role.metadata.name,
            ),
            subjects=[
                k8s.rbac.v1.SubjectArgs(
                    kind="ServiceAccount",
                    name=account.metadata.name,
                    namespace=runtime_namespace.metadata.name,
                )
            ],
            opts=kube_opts,
        )
        source = Path(__file__).resolve().parents[1]
        scripts = {
            "install.py": (source / "runtime_installer.py").read_text(),
            "host_canaries.py": (source / "host_canaries.py").read_text(),
            **installer_files(inspection=settings.inspection_gate.enabled),
        }
        script = k8s.core.v1.ConfigMap(
            f"{name}-installer-script",
            metadata={"name": "gvisor-installer", "namespace": runtime_namespace.metadata.name},
            data=scripts,
            opts=pulumi.ResourceOptions.merge(
                kube_opts, pulumi.ResourceOptions(delete_before_replace=True)
            ),
        )
        capture_policy = CapturePolicy(read_yaml("runtime/telemetry-policy.yaml"))
        self.telemetry_policy = k8s.core.v1.ConfigMap(
            f"{name}-telemetry-policy",
            metadata={
                "name": "gvisor-telemetry-policy",
                "namespace": runtime_namespace.metadata.name,
            },
            data={"policy.json": json.dumps(capture_policy.document, sort_keys=True)},
            opts=kube_opts,
        )
        installer = read_yaml("runtime/installer-daemonset.yaml")
        template = installer["spec"]["template"]
        if settings.inspection_gate.enabled:
            template["spec"]["containers"][0]["env"].append(
                {"name": "SJ_INSPECTION_REVISION", "value": settings.inspection_revision}
            )
            script_volume = next(v for v in template["spec"]["volumes"] if v["name"] == "script")
            script_volume["configMap"]["items"].append(
                {
                    "key": "telemetry-inspection_identity.py",
                    "path": "straightjacket_telemetry/inspection_identity.py",
                }
            )
        template["metadata"]["annotations"] = {
            "straightjacket.dev/node-pcap-protocol": "1",
            "straightjacket.dev/installer-sha256": hashlib.sha256(
                (
                    json.dumps(scripts, sort_keys=True)
                    + settings.sandbox.release
                    + settings.sandbox.sha512
                ).encode()
            ).hexdigest(),
        }
        template["spec"]["containers"][0]["env"].extend(
            [
                {"name": "GVISOR_RELEASE", "value": settings.sandbox.release},
                {"name": "GVISOR_SHA512", "value": settings.sandbox.sha512},
                {"name": "SYSTEM_NAMESPACES", "value": json.dumps(SYSTEM_NAMESPACES)},
            ]
        )
        self.installer = k8s.apps.v1.DaemonSet(
            f"{name}-installer",
            metadata=installer["metadata"],
            spec=installer["spec"],
            opts=pulumi.ResourceOptions.merge(
                kube_opts,
                pulumi.ResourceOptions(
                    depends_on=[script, self.telemetry_policy, binding, cluster.workload_pool],
                    custom_timeouts=pulumi.CustomTimeouts(create="15m", update="15m"),
                ),
            ),
        )
        runtime = read_yaml("runtime/gvisor-runtimeclass.yaml")
        self.runtime_class = k8s.node.v1.RuntimeClass(
            f"{name}-runtime-class",
            metadata=k8s.meta.v1.ObjectMetaArgs(**self.profile.metadata(runtime)),
            handler=runtime["handler"],
            overhead=runtime["overhead"],
            scheduling=runtime["scheduling"],
            opts=pulumi.ResourceOptions.merge(
                kube_opts, pulumi.ResourceOptions(depends_on=[self.installer])
            ),
        )
        policy_namespace = k8s.core.v1.Namespace(
            f"{name}-admission-namespace",
            metadata={
                "name": "kyverno",
                "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
            },
            opts=pulumi.ResourceOptions.merge(
                kube_opts, pulumi.ResourceOptions(depends_on=[addons.cilium])
            ),
        )
        values = read_yaml("charts/kyverno.yaml")
        values["config"]["webhooks"]["namespaceSelector"] = workload_namespace_selector()
        self.kyverno = k8s.helm.v3.Release(
            f"{name}-kyverno",
            name="kyverno",
            namespace=policy_namespace.metadata.name,
            chart="kyverno",
            version=settings.addons.kyverno_version,
            repository_opts=k8s.helm.v3.RepositoryOptsArgs(
                repo="https://kyverno.github.io/kyverno/"
            ),
            values=values,
            timeout=900,
            opts=kube_opts,
        )
        self.policies: list[k8s.apiextensions.CustomResource] = []
        for policy_name in (
            "gvisor-backstop",
            "gvisor-backstop-binding",
            "security-backstop",
            "security-backstop-binding",
            "namespace-backstop",
            "namespace-backstop-binding",
        ):
            policy = read_yaml(f"policies/kyverno/{policy_name}.yaml")
            if policy_name in ("gvisor-backstop", "security-backstop"):
                policy["spec"]["matchConstraints"]["namespaceSelector"] = (
                    workload_namespace_selector()
                )
            elif policy_name == "namespace-backstop":
                policy["spec"]["matchConditions"][0]["expression"] = (
                    non_system_namespace_condition()
                )
            self.policies.append(
                k8s.apiextensions.CustomResource(
                    f"{name}-{policy_name}",
                    api_version=policy["apiVersion"],
                    kind=policy["kind"],
                    metadata=self.profile.metadata(policy),
                    spec=policy["spec"],
                    opts=pulumi.ResourceOptions.merge(
                        kube_opts,
                        pulumi.ResourceOptions(depends_on=[self.runtime_class, *self.policies]),
                    ),
                )
            )
        for policy_name in (
            "default-gvisor",
            "default-security",
            "require-gvisor",
            "require-security",
            "namespace-security",
        ):
            policy = read_yaml(f"policies/kyverno/{policy_name}.yaml")
            if policy_name == "namespace-security":
                policy["spec"]["matchConditions"][0]["expression"] = (
                    non_system_namespace_condition()
                )
                policy["spec"]["targetMatchConditions"][0]["expression"] = (
                    non_system_namespace_condition()
                )
            else:
                policy["spec"]["matchConstraints"]["namespaceSelector"] = (
                    workload_namespace_selector()
                )
            self.policies.append(
                k8s.apiextensions.CustomResource(
                    f"{name}-{policy_name}",
                    api_version=policy["apiVersion"],
                    kind=policy["kind"],
                    metadata=self.profile.metadata(policy),
                    spec=policy["spec"],
                    opts=pulumi.ResourceOptions.merge(
                        kube_opts,
                        pulumi.ResourceOptions(depends_on=[self.kyverno, self.runtime_class]),
                    ),
                )
            )
        self.register_outputs(
            {
                "runtime_class": self.runtime_class.metadata.name,
                "kyverno_release": self.kyverno.name,
            }
        )

    def install_profile(self, settings: Settings) -> list[pulumi.Resource]:
        return [
            k8s.apiextensions.CustomResource(
                "profile-kyverno-" + document["metadata"]["name"],
                api_version="policies.kyverno.io/v1",
                kind="ValidatingPolicy",
                metadata=document["metadata"],
                spec=document["spec"],
                opts=pulumi.ResourceOptions.merge(
                    self.kube_opts,
                    pulumi.ResourceOptions(depends_on=[self.kyverno, *self.policies]),
                ),
            )
            for document in settings.deployment_profile.extras("kyverno")
        ]

    def configure_trust(self, source: k8s.core.v1.ConfigMap) -> None:
        previous: list[pulumi.Resource] = [source, self.kyverno]
        self.trust_policies: list[k8s.apiextensions.CustomResource] = []
        for policy_name in (
            "workload-trust-generation",
            "workload-trust-mutation",
            "workload-trust-backstop",
            "workload-trust-backstop-binding",
        ):
            policy = read_yaml(f"policies/kyverno/{policy_name}.yaml")
            if policy_name == "workload-trust-generation":
                policy["spec"]["matchConditions"][0]["expression"] = (
                    non_system_namespace_condition()
                )
                policy["spec"]["generate"][0]["expression"] = (
                    f"!(variables.targetNamespace in {json.dumps(SYSTEM_NAMESPACES)}) && "
                    "generator.Apply(variables.targetNamespace, [variables.source])"
                )
            elif policy_name != "workload-trust-backstop-binding":
                policy["spec"]["matchConstraints"]["namespaceSelector"] = (
                    workload_namespace_selector()
                )
            resource = k8s.apiextensions.CustomResource(
                policy_name,
                api_version=policy["apiVersion"],
                kind=policy["kind"],
                metadata=self.profile.metadata(policy),
                spec=policy["spec"],
                opts=pulumi.ResourceOptions.merge(
                    self.kube_opts, pulumi.ResourceOptions(depends_on=previous)
                ),
            )
            self.trust_policies.append(resource)
            previous = [resource]
