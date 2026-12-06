"""Observed Azure monitoring configuration; never enables billable collection."""

import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from straightjacket_companion.live import Connection
from straightjacket_companion.operations import Job, Operations
from straightjacket_companion.processes import OperationError


def resource_url(identifier: str, suffix: str, version: str) -> str:
    if not re.fullmatch(
        r"/subscriptions/[0-9a-fA-F-]+/resourceGroups/[^/?#]+/providers/[^?#]+",
        identifier,
        re.IGNORECASE,
    ):
        raise OperationError("Azure returned an invalid resource identifier.", 502)
    return (
        "https://management.azure.com"
        + quote(identifier + suffix, safe="/")
        + "?api-version="
        + version
    )


def portal_links(workspace: str) -> dict[str, str]:
    parts = workspace.strip("/").split("/")
    if (
        len(parts) != 8
        or parts[5].lower() != "microsoft.operationalinsights"
        or parts[6].lower() != "workspaces"
    ):
        raise OperationError("Azure returned an invalid Log Analytics workspace ID.", 502)
    subscription, group, name = (quote(parts[index], safe="") for index in (1, 3, 7))
    return {
        "workspace": "https://portal.azure.com/#resource" + quote(workspace, safe="/"),
        "sentinel": "https://portal.azure.com/#blade/Microsoft_Azure_Security_Insights/"
        f"MainMenuBlade/0/subscriptionId/{subscription}/resourceGroup/{group}/workspaceName/{name}",
    }


class Monitoring:
    def __init__(self, operations: Operations) -> None:
        self.operations = operations

    async def rest(self, identifier: str, suffix: str, version: str) -> dict[str, Any]:
        value = await self.operations.azure(
            "rest", "--method", "get", "--url", resource_url(identifier, suffix, version)
        )
        if not isinstance(value, dict):
            raise OperationError("Azure monitoring returned an unexpected response.")
        if value.get("nextLink"):
            raise OperationError(
                "Monitoring discovery exceeds one response page; results are incomplete.", 413
            )
        return value

    async def inspect(self, job: Job, connection: Connection) -> dict[str, Any]:
        key = connection.context.removeprefix("sj-aks-")
        cluster = self.operations.clusters.get(key) or self.operations.saved_clusters.get(key)
        if cluster is None:
            raise OperationError(
                "Select an Azure-discovered cluster to inspect its cloud monitoring.", 409
            )
        await self.operations.live.check_identity(connection)
        warnings: list[str] = []
        job.progress("Reading AKS monitoring configuration; no collection is being enabled.")
        aks = await self.operations.azure(
            "aks",
            "show",
            "--subscription",
            cluster["subscription_id"],
            "--resource-group",
            cluster["resource_group"],
            "--name",
            cluster["name"],
            "--query",
            "{id:id,node_resource_group:nodeResourceGroup,addons:addonProfiles,"
            "monitoring:azureMonitorProfile}",
        )
        addon = (aks.get("addons") or {}).get("omsagent") or {}
        container_insights = addon.get("enabled") is True
        managed_metrics = ((aks.get("monitoring") or {}).get("metrics") or {}).get(
            "enabled"
        ) is True
        resources = [{"id": aks["id"], "name": cluster["name"], "type": "AKS"}]
        groups = list(
            dict.fromkeys(filter(None, [cluster["resource_group"], aks.get("node_resource_group")]))
        )
        for group in groups:
            try:
                values = await self.operations.azure(
                    "resource",
                    "list",
                    "--subscription",
                    cluster["subscription_id"],
                    "--resource-group",
                    group,
                    "--query",
                    "[?type=='Microsoft.KeyVault/vaults' || "
                    "type=='Microsoft.Storage/storageAccounts'].{id:id,name:name,type:type}",
                )
                resources.extend(values)
            except OperationError as error:
                warnings.append(f"Resource inventory ({group}): {error.detail}")
        if len(resources) > 30:
            raise OperationError(
                "More than 30 monitoring resources match. Discovery scope must be narrowed.", 413
            )
        workspaces: set[str] = set()
        if workspace := (addon.get("config") or {}).get("logAnalyticsWorkspaceResourceID"):
            workspaces.add(workspace)
        diagnostics = []
        for resource in resources:
            paths = [resource["id"]]
            if resource["type"].lower() == "microsoft.storage/storageaccounts":
                paths.extend(
                    resource["id"] + f"/{service}Services/default"
                    for service in ("blob", "file", "queue", "table")
                )
            for path in paths:
                job.progress("Reading diagnostics: " + path.rsplit("/", 1)[-1])
                try:
                    response = await self.rest(
                        path,
                        "/providers/Microsoft.Insights/diagnosticSettings",
                        "2021-05-01-preview",
                    )
                    settings = [item["properties"] for item in response.get("value", [])]
                    enabled_logs = [
                        category.get("category") or category.get("categoryGroup")
                        for setting in settings
                        for category in setting.get("logs", [])
                        if category.get("enabled")
                    ]
                    enabled_metrics = [
                        category.get("category")
                        for setting in settings
                        for category in setting.get("metrics", [])
                        if category.get("enabled")
                    ]
                    for setting in settings:
                        if setting.get("workspaceId"):
                            workspaces.add(setting["workspaceId"])
                    diagnostics.append(
                        {
                            "resource": path,
                            "name": resource["name"],
                            "type": resource["type"],
                            "logs": enabled_logs,
                            "metrics": enabled_metrics,
                            "enabled": bool(enabled_logs or enabled_metrics),
                            "error": None,
                        }
                    )
                except OperationError as error:
                    warnings.append(f"Diagnostics ({resource['name']}): {error.detail}")
                    diagnostics.append(
                        {
                            "resource": path,
                            "name": resource["name"],
                            "type": resource["type"],
                            "enabled": None,
                            "error": error.detail,
                            "logs": [],
                            "metrics": [],
                        }
                    )
        runtime_routes = []
        try:
            associations = await self.rest(
                aks["id"],
                "/providers/Microsoft.Insights/dataCollectionRuleAssociations",
                "2024-03-11",
            )
            rules = {
                item["properties"]["dataCollectionRuleId"]
                for item in associations.get("value", [])
                if item.get("properties", {}).get("dataCollectionRuleId")
            }
            if len(rules) > 20:
                raise OperationError("More than 20 collection rules are associated.", 413)
            for identifier in rules:
                rule = await self.rest(identifier, "", "2024-03-11")
                properties = rule["properties"]
                destinations = {
                    item["name"]: item["workspaceResourceId"]
                    for item in properties.get("destinations", {}).get("logAnalytics", [])
                }
                extensions = [
                    item
                    for item in properties.get("dataSources", {}).get("extensions", [])
                    if item.get("extensionName") == "ContainerInsights"
                ]
                source_streams = {
                    stream for extension in extensions for stream in extension.get("streams", [])
                }
                for flow in properties.get("dataFlows", []):
                    if (
                        not set(flow.get("streams", []))
                        & source_streams
                        & {
                            "Microsoft-ContainerLogV2",
                            "Microsoft-ContainerLog",
                            "Microsoft-ContainerInsights-Group-Default",
                        }
                    ):
                        continue
                    for destination in flow.get("destinations", []):
                        if destination not in destinations:
                            continue
                        workspaces.add(destinations[destination])
                        runtime_routes.append(
                            {
                                "rule": identifier,
                                "workspace": destinations[destination],
                                "streams": flow["streams"],
                                "transform": flow.get("transformKql"),
                                "extensions": [
                                    {
                                        "extension": item["extensionName"],
                                        "streams": item.get("streams", []),
                                        "collection_settings": item.get(
                                            "extensionSettings", {}
                                        ).get("dataCollectionSettings", {}),
                                    }
                                    for item in extensions
                                ],
                            }
                        )
        except OperationError as error:
            warnings.append("Runtime collection rules: " + error.detail)
        agents_ready = False
        try:
            agents, _ = await self.operations.live.items(
                connection, "/apis/apps/v1/namespaces/kube-system/daemonsets"
            )
            agents_ready = any(
                item["metadata"]["name"] == "ama-logs"
                and item.get("status", {}).get("desiredNumberScheduled", 0) > 0
                and item["status"].get("numberReady") == item["status"]["desiredNumberScheduled"]
                for item in agents
            )
        except OperationError as error:
            warnings.append("Runtime collector health: " + error.detail)
        workspace_details = []
        for identifier in sorted(workspaces)[:10]:
            links = portal_links(identifier)
            try:
                sentinel = await self.rest(
                    identifier,
                    "/providers/Microsoft.SecurityInsights/onboardingStates",
                    "2024-03-01",
                )
                onboarded = bool(sentinel.get("value"))
            except OperationError as error:
                warnings.append("Sentinel discovery: " + error.detail)
                onboarded = None
            workspace_details.append(
                {
                    "id": identifier,
                    "name": identifier.rsplit("/", 1)[-1],
                    "workspace_url": links["workspace"],
                    "sentinel_url": links["sentinel"] if onboarded else None,
                    "sentinel_enabled": onboarded,
                }
            )
        if len(workspaces) > 10:
            warnings.append("Workspace links limited to ten destinations.")
        platform = (
            container_insights or managed_metrics or any(item["enabled"] for item in diagnostics)
        )
        runtime = container_insights and agents_ready and bool(runtime_routes)
        level = (
            "unknown" if warnings else "runtime" if runtime else "platform" if platform else "off"
        )
        return {
            "level": level,
            "observed_at": datetime.now(UTC).isoformat(),
            "platform_enabled": platform,
            "runtime_pipeline_configured": runtime,
            "container_insights": container_insights,
            "managed_metrics": managed_metrics,
            "collector_ready": agents_ready,
            "diagnostics": diagnostics,
            "runtime_routes": runtime_routes,
            "workspaces": workspace_details,
            "warnings": warnings,
            "ingestion_verified": False,
            "note": "Configuration and collector readiness, not proof of log arrival. "
            "Namespace filters/transforms may exclude workload events. Container/host logs "
            "are not gVisor guest syscall telemetry. Azure's built-in resource metrics are "
            "distinct from configured collection/export shown here.",
        }
