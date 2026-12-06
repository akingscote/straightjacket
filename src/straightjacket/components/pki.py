import hashlib
import json
import shlex
import sys
from pathlib import Path

import certifi
import pulumi
import pulumi_kubernetes as k8s
import yaml
from pulumi_azure_native import authorization, keyvault, managedidentity, resources
from pulumi_azure_native_containerservice_v20260502preview import containerservice as aks_api
from pulumi_command import local

from straightjacket.assets import ASSET_ROOT
from straightjacket.components.addons import Addons
from straightjacket.components.aks import Aks
from straightjacket.components.identities import (
    KEY_VAULT_CERTIFICATES_OFFICER,
    KEY_VAULT_SECRETS_OFFICER,
    KEY_VAULT_SECRETS_USER,
    Identities,
    assign_role,
)
from straightjacket.config import Settings
from straightjacket.pki import public_trust_bundle, signing_profile_digest

PKI_NAMESPACE = "straightjacket-system"
PROXY_ACCOUNT = "proxy-pki"
TRUST_ACCOUNT = "workload-pki"


def oidc_issuer(profile: aks_api.outputs.ManagedClusterOIDCIssuerProfileResponse | None) -> str:
    if profile is None or not profile.issuer_url:
        raise ValueError("AKS must return an OIDC issuer for certificate workload identity.")
    return profile.issuer_url


class KeyVaultPki(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        settings: Settings,
        resource_group: resources.ResourceGroup,
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        super().__init__("straightjacket:azure:KeyVaultPki", name, None, opts)
        self.vault = keyvault.Vault(
            f"{name}-vault",
            resource_group_name=resource_group.name,
            location=resource_group.location,
            properties=keyvault.VaultPropertiesArgs(
                tenant_id=settings.tenant_id,
                sku=keyvault.SkuArgs(family="A", name=keyvault.SkuName.STANDARD),
                enable_rbac_authorization=True,
                enable_soft_delete=True,
                enable_purge_protection=True,
                soft_delete_retention_in_days=7,
                public_network_access="Enabled",
                access_policies=[],
            ),
            opts=pulumi.ResourceOptions(parent=self),
        )
        current = authorization.get_client_config_output(
            opts=pulumi.InvokeOutputOptions(parent=self)
        )
        officer = assign_role(
            f"{name}-importer",
            settings.subscription_id,
            self.vault.id,
            current.object_id,
            KEY_VAULT_SECRETS_OFFICER,
            pulumi.ResourceOptions(parent=self),
            principal_type=None,
        )
        certificate_officer = assign_role(
            f"{name}-certificate-importer",
            settings.subscription_id,
            self.vault.id,
            current.object_id,
            KEY_VAULT_CERTIFICATES_OFFICER,
            pulumi.ResourceOptions(parent=self),
            principal_type=None,
        )
        self.directory = Path(".local") / "pki" / settings.name
        command = self.vault.name.apply(
            lambda vault: shlex.join(
                [
                    sys.executable,
                    "-m",
                    "straightjacket.pki",
                    "bootstrap",
                    "--directory",
                    str(ASSET_ROOT.parent / self.directory),
                    "--vault-name",
                    vault,
                    "--subscription",
                    settings.subscription_id,
                    "--domains",
                    json.dumps(settings.inspection_certificate_domains),
                    "--revision",
                    str(settings.pki.certificate_revision),
                ]
            )
        )
        self.bootstrap = local.Command(
            f"{name}-bootstrap",
            create=command,
            update=command,
            triggers=[
                str(settings.pki.certificate_revision),
                json.dumps(settings.inspection_certificate_domains),
                signing_profile_digest(),
            ],
            opts=pulumi.ResourceOptions(
                parent=self,
                depends_on=[officer, certificate_officer],
                custom_timeouts=pulumi.CustomTimeouts(create="15m", update="15m"),
            ),
        )
        self.reader = managedidentity.UserAssignedIdentity(
            f"{name}-reader",
            resource_group_name=resource_group.name,
            location=resource_group.location,
            resource_name_=f"{settings.name}-proxy-pki",
            opts=pulumi.ResourceOptions(parent=self),
        )
        self.reader_role = assign_role(
            f"{name}-reader-role",
            settings.subscription_id,
            self.vault.id,
            self.reader.principal_id,
            KEY_VAULT_SECRETS_USER,
            pulumi.ResourceOptions(parent=self),
        )
        self.register_outputs({"vault_name": self.vault.name, "vault_id": self.vault.id})


class CertificateDistribution(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        settings: Settings,
        resource_group: resources.ResourceGroup,
        cluster: Aks,
        addons: Addons,
        identities: Identities,
        pki: KeyVaultPki,
        workload_namespace: k8s.core.v1.Namespace,
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        super().__init__("straightjacket:kubernetes:CertificateDistribution", name, None, opts)
        kube_opts = pulumi.ResourceOptions(parent=self, provider=cluster.kubernetes_provider)
        namespace = k8s.core.v1.Namespace(
            f"{name}-namespace",
            metadata={
                "name": PKI_NAMESPACE,
                "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
            },
            opts=pulumi.ResourceOptions.merge(
                kube_opts, pulumi.ResourceOptions(depends_on=[addons.cilium])
            ),
        )
        self.namespace = namespace
        bundle = pulumi.Output.unsecret(
            pki.bootstrap.stdout.apply(
                lambda _: public_trust_bundle(ASSET_ROOT.parent / pki.directory)
            )
        )
        self.workload_trust = k8s.core.v1.ConfigMap(
            f"{name}-workload-trust",
            metadata={
                "name": "straightjacket-workload-trust",
                "namespace": namespace.metadata.name,
                "annotations": {
                    "straightjacket.dev/bundle-sha256": bundle.apply(
                        lambda text: hashlib.sha256(text.encode()).hexdigest()
                    ),
                    "straightjacket.dev/rotation": "recreate-pods-after-review",
                },
            },
            data={"ca-bundle.crt": bundle},
            opts=pulumi.ResourceOptions.merge(
                kube_opts, pulumi.ResourceOptions(depends_on=[pki.bootstrap])
            ),
        )
        issuer = cluster.cluster.oidc_issuer_profile.apply(oidc_issuer)
        self.proxy_account = k8s.core.v1.ServiceAccount(
            f"{name}-proxy-account",
            metadata={
                "name": PROXY_ACCOUNT,
                "namespace": namespace.metadata.name,
                "annotations": {"azure.workload.identity/client-id": pki.reader.client_id},
            },
            opts=kube_opts,
        )
        self.trust_account = k8s.core.v1.ServiceAccount(
            f"{name}-trust-account",
            metadata={
                "name": TRUST_ACCOUNT,
                "namespace": workload_namespace.metadata.name,
                "annotations": {"azure.workload.identity/client-id": identities.workload.client_id},
            },
            opts=kube_opts,
        )
        federations = []
        for suffix, identity, subject_namespace, account in (
            ("proxy", pki.reader, PKI_NAMESPACE, PROXY_ACCOUNT),
            ("trust", identities.workload, settings.workload.namespace, TRUST_ACCOUNT),
        ):
            federations.append(
                managedidentity.FederatedIdentityCredential(
                    f"{name}-{suffix}-federation",
                    resource_group_name=resource_group.name,
                    resource_name_=identity.name,
                    federated_identity_credential_resource_name=f"{suffix}-pki",
                    audiences=["api://AzureADTokenExchange"],
                    issuer=issuer,
                    subject=f"system:serviceaccount:{subject_namespace}:{account}",
                    opts=pulumi.ResourceOptions(parent=self),
                )
            )
        self.trust_role = assign_role(
            f"{name}-trust-role",
            settings.subscription_id,
            pki.vault.id.apply(lambda value: f"{value}/secrets/lab-root-ca"),
            identities.workload.principal_id,
            KEY_VAULT_SECRETS_USER,
            pulumi.ResourceOptions(parent=self, depends_on=[pki.bootstrap]),
        )
        proxy_objects = [
            {"objectName": "lab-root-ca", "objectType": "secret", "objectAlias": "ca.crt"},
            {
                "objectName": "lab-proxy-tls",
                "objectType": "secret",
                "objectAlias": "proxy.pem",
                "objectFormat": "pem",
            },
        ]
        # Mozilla's public CA bundle exceeds Key Vault's 25 KB secret limit.
        self.origin_trust = k8s.core.v1.Secret(
            f"{name}-origin-trust",
            metadata={"name": "lab-origin-trust", "namespace": namespace.metadata.name},
            type="Opaque",
            string_data={"ca.crt": pulumi.Output.secret(Path(certifi.where()).read_text())},
            opts=kube_opts,
        )
        secret_objects = [
            {
                "secretName": "lab-root-ca",
                "type": "Opaque",
                "data": [{"objectName": "ca.crt", "key": "ca.crt"}],
            },
            {
                "secretName": "lab-proxy-tls",
                "type": "kubernetes.io/tls",
                "data": [
                    {"objectName": "proxy.pem", "key": "tls.crt"},
                    {"objectName": "proxy.pem", "key": "tls.key"},
                ],
            },
        ]
        proxy_class = k8s.apiextensions.CustomResource(
            f"{name}-proxy-class",
            api_version="secrets-store.csi.x-k8s.io/v1",
            kind="SecretProviderClass",
            metadata={"name": "proxy-pki", "namespace": namespace.metadata.name},
            spec={
                "provider": "azure",
                "parameters": {
                    "usePodIdentity": "false",
                    "clientID": pki.reader.client_id,
                    "keyvaultName": pki.vault.name,
                    "tenantId": settings.tenant_id,
                    "objects": yaml.safe_dump(
                        {"array": [yaml.safe_dump(obj) for obj in proxy_objects]}
                    ),
                },
                "secretObjects": secret_objects,
            },
            opts=pulumi.ResourceOptions.merge(
                kube_opts,
                pulumi.ResourceOptions(depends_on=[pki.bootstrap, pki.reader_role, *federations]),
            ),
        )
        self.trust_class = k8s.apiextensions.CustomResource(
            f"{name}-trust-class",
            api_version="secrets-store.csi.x-k8s.io/v1",
            kind="SecretProviderClass",
            metadata={"name": "workload-trust", "namespace": workload_namespace.metadata.name},
            spec={
                "provider": "azure",
                "parameters": {
                    "usePodIdentity": "false",
                    "clientID": identities.workload.client_id,
                    "keyvaultName": pki.vault.name,
                    "tenantId": settings.tenant_id,
                    "objects": yaml.safe_dump({"array": [yaml.safe_dump(proxy_objects[0])]}),
                },
            },
            opts=pulumi.ResourceOptions.merge(
                kube_opts, pulumi.ResourceOptions(depends_on=[self.trust_role, *federations])
            ),
        )
        self.cache = k8s.apps.v1.DaemonSet(
            f"{name}-cache",
            metadata={"name": "certificate-cache", "namespace": namespace.metadata.name},
            spec=k8s.apps.v1.DaemonSetSpecArgs(
                selector=k8s.meta.v1.LabelSelectorArgs(match_labels={"app": "certificate-cache"}),
                template=k8s.core.v1.PodTemplateSpecArgs(
                    metadata=k8s.meta.v1.ObjectMetaArgs(
                        labels={
                            "app": "certificate-cache",
                            "azure.workload.identity/use": "true",
                        },
                        # Rotation patches existing Secrets; new sync objects need a fresh mount.
                        annotations={
                            "straightjacket.dev/secret-sync-sha256": hashlib.sha256(
                                json.dumps(secret_objects, sort_keys=True).encode()
                            ).hexdigest()
                        },
                    ),
                    spec=k8s.core.v1.PodSpecArgs(
                        service_account_name=PROXY_ACCOUNT,
                        node_selector={"kubernetes.io/os": "linux"},
                        tolerations=[k8s.core.v1.TolerationArgs(operator="Exists")],
                        security_context=k8s.core.v1.PodSecurityContextArgs(
                            run_as_non_root=True,
                            run_as_user=65535,
                            seccomp_profile=k8s.core.v1.SeccompProfileArgs(type="RuntimeDefault"),
                        ),
                        containers=[
                            k8s.core.v1.ContainerArgs(
                                name="cache",
                                image="registry.k8s.io/pause:3.10",
                                resources=k8s.core.v1.ResourceRequirementsArgs(
                                    requests={"cpu": "5m", "memory": "8Mi"},
                                    limits={"cpu": "20m", "memory": "32Mi"},
                                ),
                                security_context=k8s.core.v1.SecurityContextArgs(
                                    allow_privilege_escalation=False,
                                    read_only_root_filesystem=True,
                                    capabilities=k8s.core.v1.CapabilitiesArgs(drop=["ALL"]),
                                ),
                                volume_mounts=[
                                    k8s.core.v1.VolumeMountArgs(
                                        name="certificates",
                                        mount_path="/mnt/pki",
                                        read_only=True,
                                    )
                                ],
                            )
                        ],
                        volumes=[
                            k8s.core.v1.VolumeArgs(
                                name="certificates",
                                csi=k8s.core.v1.CSIVolumeSourceArgs(
                                    driver="secrets-store.csi.k8s.io",
                                    read_only=True,
                                    volume_attributes={"secretProviderClass": "proxy-pki"},
                                ),
                            )
                        ],
                    ),
                ),
            ),
            opts=pulumi.ResourceOptions.merge(
                kube_opts,
                pulumi.ResourceOptions(
                    depends_on=[proxy_class, self.proxy_account],
                    custom_timeouts=pulumi.CustomTimeouts(create="15m", update="15m"),
                ),
            ),
        )
        self.register_outputs({"namespace": PKI_NAMESPACE, "trust_class": "workload-trust"})
