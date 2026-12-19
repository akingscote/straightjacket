"""Reviewed certificate preparation; cert-manager owns issuance and renewal."""

import asyncio
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from straightjacket_profiles.inspection import (
    CONFIGURATION,
    ISSUER,
    MANAGER,
    MAX_CERTIFICATES,
    NAMESPACE,
    compile_policy,
)

from straightjacket_companion.live import Connection, Live
from straightjacket_companion.operations import Job
from straightjacket_companion.policy_workbench import PolicyWorkbench
from straightjacket_companion.processes import OperationError

API = f"/apis/cert-manager.io/v1/namespaces/{NAMESPACE}"


def stamp(document: dict[str, Any]) -> tuple[str, str]:
    metadata = document.get("metadata", {})
    uid, revision = metadata.get("uid"), metadata.get("resourceVersion")
    if not isinstance(uid, str) or not uid or not isinstance(revision, str) or not revision:
        raise OperationError("Inspection resource has no stable identity/revision.", 409)
    return uid, revision


def timestamp(value: Any) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("Missing timezone")
        return parsed
    except (AttributeError, TypeError, ValueError) as error:
        raise OperationError("Inspection certificate expiry is missing or invalid.", 409) from error


def ready(document: dict[str, Any]) -> bool:
    generation = document.get("metadata", {}).get("generation")
    return type(generation) is int and any(
        condition.get("type") == "Ready"
        and condition.get("status") == "True"
        and condition.get("observedGeneration") == generation
        for condition in document.get("status", {}).get("conditions", [])
    )


class InspectionCertificates:
    def __init__(self, live: Live, writer: PolicyWorkbench) -> None:
        self.live, self.writer = live, writer

    async def configuration(self, connection: Connection) -> dict[str, Any] | None:
        items, _ = await self.live.items(
            connection,
            f"/api/v1/namespaces/{NAMESPACE}/configmaps",
            fieldSelector="metadata.name=" + CONFIGURATION,
        )
        if not items:
            return None
        if len(items) != 1:
            raise OperationError("Managed inspection configuration is ambiguous.", 409)
        config = items[0]
        metadata, data = config.get("metadata", {}), config.get("data", {})
        if data.get("mode") == "managed-envoy-commit":
            raise OperationError(
                "Mandatory inspection is configured. Review destination and profile changes "
                "through the workload stack so certificates and blocking listeners stay aligned.",
                409,
            )
        if (
            metadata.get("name") != CONFIGURATION
            or metadata.get("namespace") != NAMESPACE
            or metadata.get("labels", {}).get("straightjacket.dev/managed-by")
            != "pulumi-inspection"
            or metadata.get("ownerReferences")
            or metadata.get("finalizers")
            or data.get("format") != "straightjacket.inspection/v1"
            or data.get("mode") != "managed-envoy"
            or data.get("issuer") != ISSUER
        ):
            raise OperationError("Managed inspection configuration is not owned or supported.", 409)
        stamp(config)
        if timestamp(data.get("issuer_expires_at")) <= datetime.now(UTC) + timedelta(days=2):
            raise OperationError(
                "The inspection intermediate needs reviewed renewal before use.", 409
            )
        issuer = await self.live.raw(connection, API + "/issuers/" + ISSUER)
        if issuer.get("spec") != {"ca": {"secretName": "inspection-issuer"}} or not ready(issuer):
            raise OperationError("The managed inspection issuer is not ready or has changed.", 409)
        return {"configuration": stamp(config), "issuer": stamp(issuer), "data": data}

    async def inventory(self, connection: Connection) -> dict[str, dict[str, Any]]:
        items, _ = await self.live.items(connection, API + "/certificates")
        if len(items) > MAX_CERTIFICATES:
            raise OperationError(
                "Inspection certificate capacity exceeded; review unused certificates.", 409
            )
        return {item["metadata"]["name"]: item for item in items}

    @staticmethod
    def check(actual: dict[str, Any], desired: dict[str, Any]) -> None:
        metadata = actual.get("metadata", {})
        if (
            metadata.get("name") != desired["metadata"]["name"]
            or metadata.get("namespace") != NAMESPACE
            or metadata.get("labels", {}).get("straightjacket.dev/managed-by") != MANAGER
            or metadata.get("ownerReferences")
            or metadata.get("deletionTimestamp")
            or actual.get("spec") != desired["spec"]
        ):
            raise OperationError(
                "A requested inspection certificate is unowned or has drifted.", 409
            )
        stamp(actual)

    async def plan(
        self, connection: Connection, configuration: dict[str, Any], documents: list[dict[str, Any]]
    ) -> dict[str, Any]:
        requested = {}
        for document in documents:
            _, certificates = compile_policy(document)
            for certificate in certificates:
                requested[certificate["metadata"]["name"]] = certificate
        inventory = await self.inventory(connection)
        if len(set(inventory) | set(requested)) > MAX_CERTIFICATES:
            raise OperationError(
                "Inspection certificate capacity exceeded; review unused certificates.", 409
            )
        actions = []
        for name, document in requested.items():
            existing = inventory.get(name)
            if existing is not None:
                self.check(existing, document)
            else:
                await self.writer.invoke(connection, "create", document, True)
            actions.append(
                {
                    "document": document,
                    "stamp": stamp(existing) if existing is not None else None,
                }
            )
        return {"configuration": configuration, "actions": actions}

    async def prepare(
        self, job: Job, connection: Connection, plan: dict[str, Any], deadline: float
    ) -> None:
        result = job.result
        if result is None:
            raise OperationError(
                "Certificate preparation requires an initialized operation result."
            )
        if await self.configuration(connection) != plan["configuration"]:
            raise OperationError("Inspection configuration or issuer changed after review.", 409)
        inventory = await self.inventory(connection)
        requested = {item["document"]["metadata"]["name"] for item in plan["actions"]}
        if len(set(inventory) | requested) > MAX_CERTIFICATES:
            raise OperationError("Inspection certificate capacity changed after review.", 409)
        for item in plan["actions"]:
            document = item["document"]
            name = document["metadata"]["name"]
            existing = inventory.get(name)
            if (stamp(existing) if existing is not None else None) != item["stamp"]:
                raise OperationError(
                    "Inspection certificates changed after review. Review again.", 409
                )
            if existing is not None:
                self.check(existing, document)
        for item in plan["actions"]:
            if time.monotonic() >= deadline:
                raise OperationError(
                    "Certificate preparation exceeded the profile review lifetime.", 409
                )
            await self.live.check_identity(connection)
            if item["stamp"] is None:
                document = item["document"]
                job.progress(
                    "Preparing inspection certificate for "
                    + ", ".join(document["spec"]["dnsNames"])
                )
                await self.writer.invoke(connection, "create", document, False)
                result["certificates_created"].append(document["metadata"]["name"])
        while True:
            await self.live.check_identity(connection)
            if await self.configuration(connection) != plan["configuration"]:
                raise OperationError(
                    "Inspection issuer changed during certificate preparation.", 409
                )
            inventory = await self.inventory(connection)
            pending = []
            for item in plan["actions"]:
                document = item["document"]
                name = document["metadata"]["name"]
                actual = inventory.get(name)
                if actual is None:
                    raise OperationError(
                        "An inspection certificate disappeared during preparation.", 409
                    )
                self.check(actual, document)
                if not ready(actual):
                    pending.append(name)
                elif timestamp(actual.get("status", {}).get("notAfter")) <= datetime.now(
                    UTC
                ) + timedelta(minutes=5):
                    raise OperationError("An inspection certificate is expired or expiring.", 409)
            if not pending:
                return
            if time.monotonic() >= deadline:
                raise OperationError(
                    "Inspection certificates are not ready. No policy grants were applied; "
                    "review again after issuance.",
                    409,
                )
            job.progress("Waiting for cert-manager; no new network access has been granted.")
            await asyncio.sleep(min(2, max(0, deadline - time.monotonic())))
