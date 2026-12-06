import hashlib
import json
import uuid
from typing import Any

import pulumi
import pulumi_kubernetes as k8s
from pulumi_azure_native import authorization, managedidentity, resources, storage

from straightjacket.assets import ASSET_ROOT, read_yaml
from straightjacket.components.aks import Aks
from straightjacket.components.identities import Identities, assign_role
from straightjacket.components.sandbox import RUNTIME_NAMESPACE, Sandbox
from straightjacket.config import Settings
from straightjacket.namespaces import SYSTEM_NAMESPACES

STORAGE_BLOB_DATA_CONTRIBUTOR = "ba92f5b4-2d11-453d-a403-e96b0029c9fe"
STORAGE_BLOB_DATA_READER = "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
CONTROLLER_ACCOUNT = "sandbox-controller"
COORDINATION_PROTOCOL_ANNOTATION = "sandbox.straightjacket.dev/coordination-protocol"


def snapshot_storage_name(settings: Settings) -> str:
    suffix = uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"{settings.subscription_id.lower()}/{settings.name}/sandbox-snapshots",
    ).hex[:12]
    return "sjsnap" + suffix


def controller_issuer(profile: Any) -> str:
    if profile is None or not profile.issuer_url:
        raise ValueError("AKS must return an OIDC issuer for the sandbox controller.")
    return str(profile.issuer_url)


class SandboxController(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        settings: Settings,
        resource_group: resources.ResourceGroup,
        cluster: Aks,
        sandbox: Sandbox,
        identities: Identities,
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        super().__init__("straightjacket:kubernetes:SandboxController", name, None, opts)
        identity = identities.sandbox_controller
        if identity is None:
            raise ValueError("Sandbox controller identity is required when the feature is enabled.")
        kube_opts = pulumi.ResourceOptions(
            parent=self,
            provider=cluster.kubernetes_provider,
            depends_on=[sandbox.runtime_namespace],
        )
        self.storage_account = storage.StorageAccount(
            f"{name}-storage-account",
            account_name=snapshot_storage_name(settings),
            resource_group_name=resource_group.name,
            location=resource_group.location,
            kind="StorageV2",
            sku=storage.SkuArgs(name="Standard_LRS"),
            allow_blob_public_access=False,
            allow_cross_tenant_replication=False,
            allow_shared_key_access=False,
            default_to_o_auth_authentication=True,
            enable_https_traffic_only=True,
            minimum_tls_version="TLS1_2",
            public_network_access="Enabled",
            opts=pulumi.ResourceOptions(parent=self),
        )
        self.storage_container = storage.BlobContainer(
            f"{name}-storage-container",
            account_name=self.storage_account.name,
            resource_group_name=resource_group.name,
            container_name=settings.sandbox_controller.storage_container,
            public_access=storage.PublicAccess.NONE,
            opts=pulumi.ResourceOptions(parent=self, depends_on=[self.storage_account]),
        )
        self.crd = k8s.apiextensions.CustomResource(
            f"{name}-operations-crd",
            api_version="apiextensions.k8s.io/v1",
            kind="CustomResourceDefinition",
            metadata={
                "name": "sandboxoperations.sandbox.straightjacket.dev",
                "annotations": {COORDINATION_PROTOCOL_ANNOTATION: "1"},
            },
            spec=read_yaml("runtime/sandbox-operation-crd.yaml")["spec"],
            opts=kube_opts,
        )
        self.control_crd = k8s.apiextensions.CustomResource(
            f"{name}-controls-crd",
            api_version="apiextensions.k8s.io/v1",
            kind="CustomResourceDefinition",
            metadata={
                "name": "sandboxcontrols.sandbox.straightjacket.dev",
                "annotations": {COORDINATION_PROTOCOL_ANNOTATION: "1"},
            },
            spec=read_yaml("runtime/sandbox-control-crd.yaml")["spec"],
            opts=kube_opts,
        )
        admission = read_yaml("runtime/sandbox-coordination-admission.yaml")
        self.coordination_policy = k8s.admissionregistration.v1.ValidatingAdmissionPolicy(
            f"{name}-coordination-admission",
            metadata=admission["metadata"],
            spec=admission["spec"],
            opts=pulumi.ResourceOptions.merge(
                kube_opts, pulumi.ResourceOptions(depends_on=[self.crd, self.control_crd])
            ),
        )
        self.coordination_binding = k8s.admissionregistration.v1.ValidatingAdmissionPolicyBinding(
            f"{name}-coordination-admission-binding",
            metadata=k8s.meta.v1.ObjectMetaArgs(name="straightjacket-sandbox-coordination"),
            spec=k8s.admissionregistration.v1.ValidatingAdmissionPolicyBindingSpecArgs(
                policy_name=self.coordination_policy.metadata.name,
                validation_actions=["Deny"],
            ),
            opts=kube_opts,
        )
        self.account = k8s.core.v1.ServiceAccount(
            f"{name}-account",
            metadata={
                "name": CONTROLLER_ACCOUNT,
                "namespace": RUNTIME_NAMESPACE,
                "annotations": {"azure.workload.identity/client-id": identity.client_id},
            },
            opts=kube_opts,
        )
        issuer = cluster.cluster.oidc_issuer_profile.apply(controller_issuer)
        self.federation = managedidentity.FederatedIdentityCredential(
            f"{name}-federation",
            resource_group_name=resource_group.name,
            resource_name_=identity.name,
            federated_identity_credential_resource_name="sandbox-controller",
            audiences=["api://AzureADTokenExchange"],
            issuer=issuer,
            subject=f"system:serviceaccount:{RUNTIME_NAMESPACE}:{CONTROLLER_ACCOUNT}",
            opts=pulumi.ResourceOptions(parent=self),
        )
        self.storage_role = assign_role(
            f"{name}-storage-role",
            settings.subscription_id,
            self.storage_account.id,
            identity.principal_id,
            STORAGE_BLOB_DATA_CONTRIBUTOR,
            pulumi.ResourceOptions(parent=self),
        )
        self.deployer_reader: authorization.RoleAssignment | None = None
        if settings.sandbox_controller.grant_deployer_downloads:
            current = authorization.get_client_config_output(
                opts=pulumi.InvokeOutputOptions(parent=self)
            )
            self.deployer_reader = assign_role(
                f"{name}-deployer-reader-role",
                settings.subscription_id,
                self.storage_account.id,
                current.object_id,
                STORAGE_BLOB_DATA_READER,
                pulumi.ResourceOptions(parent=self),
                principal_type=None,
            )
        role = k8s.rbac.v1.ClusterRole(
            f"{name}-role",
            metadata={"name": "straightjacket-sandbox-controller"},
            rules=[
                k8s.rbac.v1.PolicyRuleArgs(
                    api_groups=[""], resources=["pods"], verbs=["get", "list"]
                ),
                k8s.rbac.v1.PolicyRuleArgs(
                    api_groups=[""],
                    resources=["namespaces"],
                    resource_names=["kube-system"],
                    verbs=["get"],
                ),
                k8s.rbac.v1.PolicyRuleArgs(
                    api_groups=["sandbox.straightjacket.dev"],
                    resources=["sandboxoperations"],
                    verbs=["get", "list"],
                ),
                k8s.rbac.v1.PolicyRuleArgs(
                    api_groups=["sandbox.straightjacket.dev"],
                    resources=["sandboxoperations/status"],
                    verbs=["get", "patch", "update"],
                ),
                k8s.rbac.v1.PolicyRuleArgs(
                    api_groups=["sandbox.straightjacket.dev"],
                    resources=["sandboxcontrols"],
                    verbs=["get", "list", "create", "delete"],
                ),
                k8s.rbac.v1.PolicyRuleArgs(
                    api_groups=["sandbox.straightjacket.dev"],
                    resources=["sandboxcontrols/status"],
                    verbs=["get", "update"],
                ),
            ],
            opts=kube_opts,
        )
        binding = k8s.rbac.v1.ClusterRoleBinding(
            f"{name}-binding",
            metadata={"name": "straightjacket-sandbox-controller"},
            role_ref=k8s.rbac.v1.RoleRefArgs(
                api_group="rbac.authorization.k8s.io",
                kind="ClusterRole",
                name=role.metadata.name,
            ),
            subjects=[
                k8s.rbac.v1.SubjectArgs(
                    kind="ServiceAccount",
                    name=self.account.metadata.name,
                    namespace=RUNTIME_NAMESPACE,
                )
            ],
            opts=kube_opts,
        )
        script_path = (
            ASSET_ROOT.parent
            / "sandbox-controller/src/straightjacket_sandbox_controller/controller.py"
        )
        script_text = script_path.read_text()
        source = k8s.core.v1.ConfigMap(
            f"{name}-source",
            metadata={"name": "sandbox-controller", "namespace": RUNTIME_NAMESPACE},
            data={"controller.py": script_text},
            opts=kube_opts,
        )
        manifest = read_yaml("runtime/sandbox-controller-daemonset.yaml")
        template = manifest["spec"]["template"]
        template["metadata"]["annotations"] = {
            "straightjacket.dev/controller-sha256": hashlib.sha256(
                script_text.encode()
            ).hexdigest(),
            COORDINATION_PROTOCOL_ANNOTATION: "1",
        }
        template["spec"]["containers"][0]["env"].extend(
            [
                {"name": "GVISOR_RELEASE", "value": settings.sandbox.release},
                {"name": "SANDBOX_COORDINATION_PROTOCOL", "value": "1"},
                {"name": "SNAPSHOT_STORAGE_SUBSCRIPTION", "value": settings.subscription_id},
                {"name": "SYSTEM_NAMESPACES", "value": json.dumps(sorted(SYSTEM_NAMESPACES))},
                {
                    "name": "SNAPSHOT_STORAGE_ENDPOINT",
                    "value": self.storage_account.name.apply(
                        lambda account: f"https://{account}.blob.core.windows.net"
                    ),
                },
                {
                    "name": "SNAPSHOT_STORAGE_CONTAINER",
                    "value": settings.sandbox_controller.storage_container,
                },
            ]
        )
        self.daemonset = k8s.apps.v1.DaemonSet(
            f"{name}-daemonset",
            metadata=manifest["metadata"],
            spec=manifest["spec"],
            opts=pulumi.ResourceOptions.merge(
                kube_opts,
                pulumi.ResourceOptions(
                    depends_on=[
                        self.crd,
                        self.control_crd,
                        self.coordination_binding,
                        self.federation,
                        self.storage_role,
                        self.storage_container,
                        binding,
                        source,
                        sandbox.runtime_class,
                    ],
                    custom_timeouts=pulumi.CustomTimeouts(create="15m", update="15m"),
                ),
            ),
        )
        self.register_outputs(
            {
                "daemonset": self.daemonset.metadata.name,
                "storage_container": settings.sandbox_controller.storage_container,
                "storage_account": self.storage_account.name,
                "coordination_protocol": 1,
                "control_resource": "sandboxcontrols.sandbox.straightjacket.dev",
            }
        )
