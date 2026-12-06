"""Separately selected platform diagnostics and runtime ingestion."""

import pulumi

from straightjacket.components.addons import Addons
from straightjacket.components.aks import Aks
from straightjacket.components.monitoring.diagnostics import PlatformDiagnostics
from straightjacket.components.monitoring.sentinel import Sentinel
from straightjacket.components.monitoring.telemetry import Telemetry
from straightjacket.config import Settings


class Monitoring(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        settings: Settings,
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        super().__init__("straightjacket:monitoring:Monitoring", name, None, opts)
        # Preserve the old resource identities when adopting the new component hierarchy.
        aliases = [pulumi.Alias(parent=opts.parent)] if opts and opts.parent is not None else []
        self.child_opts = pulumi.ResourceOptions(parent=self, aliases=aliases)
        self.sentinel = Sentinel("sentinel", settings, self.child_opts)
        self.workspace = self.sentinel.workspace
        self.telemetry: Telemetry | None = None
        self.diagnostics: PlatformDiagnostics | None = None

    def connect(
        self, settings: Settings, cluster: Aks, addons: Addons, vault_id: pulumi.Input[str]
    ) -> None:
        # AKS needs the workspace first; DCR association needs the resulting cluster.
        if settings.monitoring.runtime_enabled:
            self.telemetry = Telemetry(
                "telemetry", settings, cluster, addons, self.sentinel, self.child_opts
            )
        if settings.monitoring.platform_enabled:
            self.diagnostics = PlatformDiagnostics(
                "platform-diagnostics",
                settings,
                self.workspace.id,
                cluster.cluster.id,
                vault_id,
                pulumi.ResourceOptions(parent=self),
            )
        self.register_outputs(
            {
                "workspace_id": self.workspace.id,
                "workspace_name": self.workspace.name,
                "data_collection_rule_id": self.telemetry.rule.id if self.telemetry else None,
            }
        )
