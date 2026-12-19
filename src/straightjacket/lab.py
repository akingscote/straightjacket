import pulumi
import pulumi_azure_native_containerservice_v20260502preview as aks_sdk
from pulumi_azure_native import Provider, resources

from straightjacket.components.addons import Addons
from straightjacket.components.aks import Aks
from straightjacket.components.credential_gateway import CredentialGateway
from straightjacket.components.dedicated_hosts import DedicatedHosts
from straightjacket.components.identities import Identities
from straightjacket.components.inspection import ManagedInspection
from straightjacket.components.inspection_gate import InspectionGate
from straightjacket.components.monitoring import Monitoring
from straightjacket.components.network import Network
from straightjacket.components.pki import CertificateDistribution, KeyVaultPki
from straightjacket.components.processing import Processing
from straightjacket.components.profile import ProfileRecord
from straightjacket.components.sandbox import Sandbox
from straightjacket.components.sandbox_controller import SandboxController
from straightjacket.components.workloads import Workloads
from straightjacket.config import Settings


class Lab(pulumi.ComponentResource):
    def __init__(self, settings: Settings, opts: pulumi.ResourceOptions | None = None) -> None:
        azure = Provider(
            "azure",
            subscription_id=settings.subscription_id,
            tenant_id=settings.tenant_id,
        )
        preview = aks_sdk.Provider(
            "azure-aks-preview",
            subscription_id=settings.subscription_id,
            tenant_id=settings.tenant_id,
        )
        super().__init__(
            "straightjacket:Lab",
            settings.name,
            None,
            pulumi.ResourceOptions.merge(opts, pulumi.ResourceOptions(providers=[azure])),
        )
        child_opts = pulumi.ResourceOptions(parent=self)
        self.resource_group = resources.ResourceGroup(
            "aks-rg",
            resource_group_name=f"{settings.name}-aks-rg",
            location=settings.location,
            opts=child_opts,
        )
        self.network = Network("network", settings, self.resource_group, child_opts)
        self.identities = Identities("identities", settings, self.resource_group, child_opts)
        self.pki = KeyVaultPki("pki", settings, self.resource_group, child_opts)
        self.dedicated_hosts = (
            DedicatedHosts("dedicated-hosts", settings, self.resource_group, child_opts)
            if settings.dedicated_host.enabled
            else None
        )
        self.monitoring = (
            Monitoring("monitoring", settings, child_opts) if settings.monitoring.active else None
        )
        self.aks = Aks(
            "aks",
            settings,
            self.resource_group,
            self.network,
            self.identities,
            preview,
            child_opts,
            dedicated_hosts=self.dedicated_hosts,
            monitoring_workspace_id=(
                self.monitoring.workspace.id
                if self.monitoring is not None and settings.monitoring.runtime_enabled
                else None
            ),
        )
        self.addons = Addons("addons", settings, self.aks, child_opts)
        self.processing_reservation = Processing(
            "processing", self.aks, self.addons, settings.processing, child_opts
        )
        self.processing = self.processing_reservation.deployment
        self.sandbox = Sandbox(
            "sandbox",
            settings,
            self.aks,
            self.addons,
            child_opts,
            security_dependencies=self.processing_reservation.dependencies,
        )
        self.sandbox_controller = (
            SandboxController(
                "sandbox-controller",
                settings,
                self.resource_group,
                self.aks,
                self.sandbox,
                self.identities,
                child_opts,
            )
            if settings.sandbox_controller.enabled
            else None
        )
        if self.monitoring is not None:
            self.monitoring.connect(settings, self.aks, self.addons, self.pki.vault.id)
        self.workloads = Workloads(
            "workloads",
            settings,
            self.aks,
            self.addons,
            pulumi.ResourceOptions(parent=self, depends_on=self.sandbox.policies),
            security_dependencies=self.processing_reservation.dependencies,
        )
        self.certificates = CertificateDistribution(
            "certificates",
            settings,
            self.resource_group,
            self.aks,
            self.addons,
            self.identities,
            self.pki,
            self.workloads.namespace,
            child_opts,
        )
        self.credential_gateway = (
            CredentialGateway(
                "credential-gateway",
                settings,
                self.aks,
                self.certificates.namespace,
                [self.addons.cilium, self.sandbox],
                child_opts,
            )
            if settings.credential_gateway.enabled
            else None
        )
        self.inspection = (
            ManagedInspection(
                settings, self.resource_group, self.aks, self.pki, self.certificates, child_opts
            )
            if settings.pki.managed_inspection
            else None
        )
        self.inspection_gate = None
        if settings.inspected_routes:
            if self.inspection is None:
                raise ValueError("Strict routes require managed inspection.")
            self.inspection_gate = InspectionGate(
                settings, self.aks, self.sandbox, self.workloads, self.inspection, child_opts
            )
        self.workloads.allow_https(
            self.certificates.cache,
            self.certificates.origin_trust,
            gate_policies=settings.inspected_routes.policies if settings.inspected_routes else None,
            gate_dependencies=[self.inspection_gate.envoy] if self.inspection_gate else None,
        )
        self.sandbox.configure_trust(self.certificates.workload_trust)
        policies = [
            *self.workloads.install_profile(
                self.inspection.certificates if self.inspection is not None else None
            ),
            *self.sandbox.install_profile(settings),
            *self.addons.install_profile(settings, self.aks, [self.workloads.namespace]),
        ]
        self.profile = ProfileRecord(
            settings,
            self.aks,
            pulumi.ResourceOptions(
                parent=self,
                depends_on=[
                    self.workloads.allowlist,
                    self.certificates.cache,
                    self.addons.tetragon,
                    *self.sandbox.policies,
                    *([self.sandbox_controller.daemonset] if self.sandbox_controller else []),
                    *self.sandbox.trust_policies,
                    *policies,
                    *([self.credential_gateway] if self.credential_gateway else []),
                    *([self.inspection.configuration] if self.inspection else []),
                ],
            ),
        )
        self.register_outputs(
            {
                "cluster_name": self.aks.cluster.name,
                "vnet_id": self.network.vnet.id,
                **(
                    {"workspace_id": self.monitoring.workspace.id}
                    if self.monitoring is not None
                    else {}
                ),
            }
        )
