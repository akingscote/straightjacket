"""Managed issuance for Cilium/Envoy; the root and online signer have separate custody."""

import hashlib
import json
import shlex
import sys

import pulumi
import pulumi_kubernetes as k8s
import yaml
from pulumi_azure_native import authorization, keyvault, managedidentity, resources
from pulumi_command import local
from straightjacket_profiles.inspection import CONFIGURATION, ISSUER, NAMESPACE, compile_policy

from straightjacket.assets import ASSET_ROOT, read_yaml
from straightjacket.components.aks import Aks
from straightjacket.components.identities import (
    KEY_VAULT_CERTIFICATES_OFFICER,
    KEY_VAULT_SECRETS_OFFICER,
    KEY_VAULT_SECRETS_USER,
    assign_role,
)
from straightjacket.components.pki import CertificateDistribution, KeyVaultPki, oidc_issuer
from straightjacket.config import Settings
from straightjacket.pki import issuer_expiry, issuer_profile_digest


class ManagedInspection(pulumi.ComponentResource):
    def __init__(
        self,
        settings: Settings,
        resource_group: resources.ResourceGroup,
        cluster: Aks,
        pki: KeyVaultPki,
        certificates: CertificateDistribution,
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        super().__init__("straightjacket:kubernetes:ManagedInspection", "inspection", None, opts)
        azure_opts = pulumi.ResourceOptions(parent=self)
        kube_opts = pulumi.ResourceOptions(parent=self, provider=cluster.kubernetes_provider)
        self.vault = keyvault.Vault(
            "inspection-vault",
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
            opts=azure_opts,
        )
        current = authorization.get_client_config_output(
            opts=pulumi.InvokeOutputOptions(parent=self)
        )
        importer_roles = [
            assign_role(
                "inspection-importer-" + suffix,
                settings.subscription_id,
                self.vault.id,
                current.object_id,
                role,
                azure_opts,
                principal_type=None,
            )
            for suffix, role in (
                ("certificates", KEY_VAULT_CERTIFICATES_OFFICER),
                ("secrets", KEY_VAULT_SECRETS_OFFICER),
            )
        ]
        directory = ASSET_ROOT.parent / pki.directory
        command = self.vault.name.apply(
            lambda vault: shlex.join(
                [
                    sys.executable,
                    "-m",
                    "straightjacket.pki",
                    "bootstrap-issuer",
                    "--directory",
                    str(directory),
                    "--vault-name",
                    vault,
                    "--subscription",
                    settings.subscription_id,
                    "--domains",
                    "[]",
                    "--revision",
                    str(settings.pki.certificate_revision),
                ]
            )
        )
        self.bootstrap = local.Command(
            "inspection-bootstrap",
            create=command,
            update=command,
            triggers=[str(settings.pki.certificate_revision), issuer_profile_digest()],
            opts=pulumi.ResourceOptions(
                parent=self,
                depends_on=[pki.bootstrap, *importer_roles],
                custom_timeouts=pulumi.CustomTimeouts(create="15m", update="15m"),
            ),
        )
        reader = managedidentity.UserAssignedIdentity(
            "inspection-reader",
            resource_group_name=resource_group.name,
            location=resource_group.location,
            resource_name_=f"{settings.name}-inspection-pki",
            opts=azure_opts,
        )
        reader_role = assign_role(
            "inspection-reader-role",
            settings.subscription_id,
            self.vault.id.apply(lambda value: value + "/secrets/inspection-issuer"),
            reader.principal_id,
            KEY_VAULT_SECRETS_USER,
            pulumi.ResourceOptions(parent=self, depends_on=[self.bootstrap]),
        )
        federation = managedidentity.FederatedIdentityCredential(
            "inspection-federation",
            resource_group_name=resource_group.name,
            resource_name_=reader.name,
            federated_identity_credential_resource_name="inspection-pki",
            audiences=["api://AzureADTokenExchange"],
            issuer=cluster.cluster.oidc_issuer_profile.apply(oidc_issuer),
            subject=f"system:serviceaccount:{NAMESPACE}:inspection-pki",
            opts=azure_opts,
        )
        account = k8s.core.v1.ServiceAccount(
            "inspection-account",
            metadata={
                "name": "inspection-pki",
                "namespace": certificates.namespace.metadata.name,
                "annotations": {"azure.workload.identity/client-id": reader.client_id},
            },
            opts=kube_opts,
        )
        secret_objects = [
            {
                "secretName": "inspection-issuer",
                "type": "kubernetes.io/tls",
                "data": [
                    {"objectName": "issuer.pem", "key": key} for key in ("tls.crt", "tls.key")
                ],
            }
        ]
        provider_class = k8s.apiextensions.CustomResource(
            "inspection-provider-class",
            api_version="secrets-store.csi.x-k8s.io/v1",
            kind="SecretProviderClass",
            metadata={"name": "inspection-pki", "namespace": certificates.namespace.metadata.name},
            spec={
                "provider": "azure",
                "parameters": {
                    "usePodIdentity": "false",
                    "clientID": reader.client_id,
                    "keyvaultName": self.vault.name,
                    "tenantId": settings.tenant_id,
                    "objects": yaml.safe_dump(
                        {
                            "array": [
                                yaml.safe_dump(
                                    {
                                        "objectName": "inspection-issuer",
                                        "objectType": "secret",
                                        "objectAlias": "issuer.pem",
                                        "objectFormat": "pem",
                                    }
                                )
                            ]
                        }
                    ),
                },
                "secretObjects": secret_objects,
            },
            opts=pulumi.ResourceOptions.merge(
                kube_opts,
                pulumi.ResourceOptions(depends_on=[self.bootstrap, reader_role, federation]),
            ),
        )
        cache = read_yaml("pki/inspection-cache.yaml")
        cache["spec"]["template"]["metadata"]["annotations"] = {
            "straightjacket.dev/secret-sync-sha256": hashlib.sha256(
                json.dumps(secret_objects, sort_keys=True).encode()
            ).hexdigest()
        }
        self.cache = k8s.apps.v1.Deployment(
            "inspection-cache",
            metadata=cache["metadata"],
            spec=cache["spec"],
            opts=pulumi.ResourceOptions.merge(
                kube_opts,
                pulumi.ResourceOptions(
                    depends_on=[account, provider_class],
                    custom_timeouts=pulumi.CustomTimeouts(create="15m", update="15m"),
                ),
            ),
        )
        self.controller = k8s.helm.v3.Release(
            "inspection-cert-manager",
            name="cert-manager",
            namespace=certificates.namespace.metadata.name,
            chart="cert-manager",
            version=settings.addons.cert_manager_version,
            repository_opts=k8s.helm.v3.RepositoryOptsArgs(repo="https://charts.jetstack.io"),
            values=read_yaml("charts/cert-manager.yaml"),
            timeout=900,
            opts=kube_opts,
        )
        self.issuer = k8s.apiextensions.CustomResource(
            "inspection-issuer",
            api_version="cert-manager.io/v1",
            kind="Issuer",
            metadata={
                "name": ISSUER,
                "namespace": NAMESPACE,
                "annotations": {"pulumi.com/waitFor": "condition=Ready"},
            },
            spec={"ca": {"secretName": "inspection-issuer"}},
            opts=pulumi.ResourceOptions.merge(
                kube_opts, pulumi.ResourceOptions(depends_on=[self.controller, self.cache])
            ),
        )
        self.configuration = k8s.core.v1.ConfigMap(
            "inspection-configuration",
            metadata={
                "name": CONFIGURATION,
                "namespace": NAMESPACE,
                "labels": {"straightjacket.dev/managed-by": "pulumi-inspection"},
            },
            data={
                "format": "straightjacket.inspection/v1",
                "issuer": ISSUER,
                "mode": "managed-envoy-commit" if settings.inspected_routes else "managed-envoy",
                "issuer_expires_at": pulumi.Output.unsecret(
                    self.bootstrap.stdout.apply(lambda _: issuer_expiry(directory))
                ),
            },
            opts=pulumi.ResourceOptions.merge(
                kube_opts, pulumi.ResourceOptions(depends_on=[self.issuer])
            ),
        )
        self.certificates: dict[str, pulumi.Resource] = {}
        requests = (
            settings.inspected_routes.certificates
            if settings.inspected_routes
            else {
                item["metadata"]["name"]: item
                for document in settings.deployment_profile.extras("cilium")
                for item in compile_policy(document)[1]
            }
        )
        for name, request in requests.items():
            self.certificates[name] = k8s.apiextensions.CustomResource(
                name,
                api_version=request["apiVersion"],
                kind=request["kind"],
                metadata={
                    **request["metadata"],
                    "annotations": {"pulumi.com/waitFor": "condition=Ready"},
                },
                spec=request["spec"],
                opts=pulumi.ResourceOptions.merge(
                    kube_opts, pulumi.ResourceOptions(depends_on=[self.issuer])
                ),
            )
        self.register_outputs({"issuer": ISSUER, "mode": "managed-envoy"})
