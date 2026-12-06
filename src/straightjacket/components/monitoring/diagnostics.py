import hashlib

import pulumi
from pulumi_azure_native import monitor

from straightjacket.assets import read_yaml
from straightjacket.config import Settings


class PlatformDiagnostics(pulumi.ComponentResource):
    def __init__(
        self,
        name: str,
        settings: Settings,
        workspace_id: pulumi.Input[str],
        cluster_id: pulumi.Input[str],
        vault_id: pulumi.Input[str],
        opts: pulumi.ResourceOptions | None = None,
    ) -> None:
        super().__init__("straightjacket:monitoring:PlatformDiagnostics", name, None, opts)
        definitions = read_yaml("monitoring/platform-diagnostics.yaml")
        targets: list[tuple[str, pulumi.Input[str], str]] = [
            ("aks", cluster_id, "aks"),
            ("keyvault", vault_id, "keyvault"),
        ]
        for identifier in settings.monitoring.storage_resource_ids:
            key = hashlib.sha256(identifier.lower().encode()).hexdigest()[:12]
            targets.append(
                (
                    f"storage-{key}",
                    identifier,
                    "storage-service" if identifier.endswith("/default") else "storage-account",
                )
            )
        self.settings: list[monitor.DiagnosticSetting] = []
        for target_name, target_id, kind in targets:
            definition = definitions[kind]
            self.settings.append(
                monitor.DiagnosticSetting(
                    f"{name}-{target_name}",
                    name="straightjacket-platform",
                    resource_uri=target_id,
                    workspace_id=workspace_id,
                    log_analytics_destination_type="Dedicated",
                    logs=[
                        monitor.DiagnosticsLogSettingsArgs(**item) for item in definition["logs"]
                    ],
                    metrics=[
                        monitor.DiagnosticsMetricSettingsArgs(**item)
                        for item in definition["metrics"]
                    ],
                    opts=pulumi.ResourceOptions(parent=self),
                )
            )
        self.register_outputs({"diagnostic_setting_ids": [item.id for item in self.settings]})
