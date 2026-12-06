"""Metadata-only links from the selected cluster's CSI references to Azure."""

import asyncio
import re
from typing import Any
from urllib.parse import quote

from straightjacket_companion.live import Connection
from straightjacket_companion.operations import Operations
from straightjacket_companion.processes import OperationError


class Certificates:
    def __init__(self, operations: Operations) -> None:
        self.operations = operations

    async def inspect(self, connection: Connection) -> dict[str, Any]:
        try:
            async with asyncio.timeout(60):
                return await self.references(connection)
        except TimeoutError as error:
            raise OperationError("Azure certificate resource discovery timed out.", 504) from error

    async def references(self, connection: Connection) -> dict[str, Any]:
        key = connection.context.removeprefix("sj-aks-")
        cluster = self.operations.clusters.get(key) or self.operations.saved_clusters.get(key)
        if not connection.context.startswith("sj-aks-") or cluster is None:
            raise OperationError("Select an Azure-discovered cluster to locate its Key Vault.", 409)
        live = self.operations.live
        await live.check_identity(connection)
        source = await live.raw(
            connection,
            "/apis/secrets-store.csi.x-k8s.io/v1/namespaces/straightjacket-system/"
            "secretproviderclasses/proxy-pki",
        )
        specification = source.get("spec") or {}
        parameters = specification.get("parameters") or {}
        name = parameters.get("keyvaultName")
        if (
            specification.get("provider") != "azure"
            or not isinstance(name, str)
            or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9-]{1,22}[a-zA-Z0-9]", name)
        ):
            raise OperationError("The cluster's proxy CSI reference has no valid Azure Key Vault.")
        vault = await self.operations.azure(
            "keyvault",
            "show",
            "--subscription",
            cluster["subscription_id"],
            "--resource-group",
            cluster["resource_group"],
            "--name",
            name,
            "--query",
            "{id:id,name:name}",
            timeout=20,
        )
        expected = (
            f"/subscriptions/{cluster['subscription_id']}/resourceGroups/"
            f"{cluster['resource_group']}/providers/Microsoft.KeyVault/vaults/{name}"
        )
        if not isinstance(vault, dict) or str(vault.get("id", "")).lower() != expected.lower():
            raise OperationError("Azure returned a Key Vault outside the selected cluster binding.")
        synced = {
            item.get("secretName")
            for item in specification.get("secretObjects", [])
            if isinstance(item, dict)
        }
        return {
            "resources": [
                {
                    "reference": "straightjacket-system/" + secret,
                    "url": "https://portal.azure.com/#resource" + quote(vault["id"], safe="/"),
                    "vault": name,
                }
                for secret in ("lab-root-ca", "lab-proxy-tls")
                if secret in synced
            ],
            "local_reference": "straightjacket-system/lab-origin-trust",
            "local_reason": (
                "Public upstream trust is a Kubernetes Secret, not a Key Vault resource."
            ),
        }
