"""Create-only, fresh-namespace deployment of reviewed Library bundles."""

from typing import TYPE_CHECKING, Any

import yaml

from straightjacket_companion.live import Connection
from straightjacket_companion.operations import Job
from straightjacket_companion.processes import OperationError

if TYPE_CHECKING:
    from straightjacket_companion.workloads import ToolboxInput, Workloads


async def plan_bundle(
    workloads: "Workloads", job: Job, connection: Connection, value: "ToolboxInput"
) -> dict[str, Any]:
    if not value.create_namespace:
        raise OperationError(
            "Library bundles require a new restricted namespace; existing namespaces "
            "and their network permissions are not modified.",
            422,
        )
    entry = workloads.library_entry(value)
    document = workloads.library.deployment_document(entry, value.namespace)
    namespace = workloads.namespace_document(value.namespace)
    await workloads.namespace_absent(connection, value.namespace)
    job.progress("Dry-running the new restricted namespace; bundle admission is deferred.")
    admitted = await workloads.create(connection, namespace, dry_run=True)
    workloads.namespace_restricted(admitted)
    identifier = workloads.save_plan(
        connection,
        "Bundle",
        {"value": value, "document": document, "namespace_document": namespace},
    )
    return {
        "id": identifier,
        "context": connection.context,
        "server": connection.server,
        "yaml": yaml.safe_dump(document, sort_keys=False),
        "namespace_yaml": yaml.safe_dump(admitted, sort_keys=False),
        "admitted_yaml": "",
        "command": workloads.command(connection, value),
        "create_namespace": True,
        "is_bundle": True,
        "expires_seconds": 120,
        "warning": (
            f"Creates a restricted namespace and {len(document['items'])} reviewed resources. "
            "Includes additive network permissions between this bundle's Pods, exact internal "
            "DNS lookups and TCP/8080 to the Envoy credential gateway. It does not open "
            "direct Internet access, install Envoy Gateway or supply provider credentials. All "
            "resources are server-dry-run after namespace creation and before bundle writes. "
            "Creation is sequential, not atomic; partial writes and the namespace remain on "
            "failure or cancellation. No replacement or rollback. Operator-built images must "
            "be pushed to an accessible registry first. Creation is not readiness. Existing "
            "autoscaling can add capacity/cost; model requests can incur provider charges."
        ),
    }


async def apply_bundle(
    workloads: "Workloads", job: Job, connection: Connection, identifier: str
) -> dict[str, Any]:
    plan = workloads.take_plan(connection, identifier, "Bundle")
    value = plan["value"]
    entry = workloads.library_entry(value)
    await workloads.namespace_absent(connection, value.namespace)
    workloads.library.check_revision(entry["id"], entry["revision"])
    job.result = {
        "namespace": value.namespace,
        "namespace_created": None,
        "resources_created": [],
        "resource_in_progress": {"kind": "Namespace", "name": value.namespace},
    }
    try:
        namespace = await workloads.create(connection, plan["namespace_document"], dry_run=False)
        job.result["namespace_created"] = True
        workloads.namespace_restricted(namespace)
        job.result["resource_in_progress"] = None
        uid = namespace["metadata"]["uid"]
        for document in plan["document"]["items"]:
            workloads.library.check_revision(entry["id"], entry["revision"])
            if await workloads.prerequisites(connection, value) != uid:
                raise OperationError("The reviewed namespace was replaced.", 409)
            job.progress("Server dry-run: " + document["kind"] + "/" + document["metadata"]["name"])
            admitted = await workloads.create(connection, document, dry_run=True)
            if document["kind"] == "Pod":
                workloads.admitted_pod(admitted)
            elif document["kind"] == "CiliumNetworkPolicy":
                if admitted.get("spec") != document["spec"]:
                    raise OperationError(
                        "Admission changed the reviewed bundle network permissions.", 409
                    )
            elif (
                admitted.get("spec", {}).get("type", "ClusterIP") != "ClusterIP"
                or admitted.get("spec", {}).get("selector") != document["spec"]["selector"]
                or admitted.get("spec", {}).get("externalIPs")
                or admitted.get("spec", {}).get("externalName")
                or admitted.get("spec", {}).get("loadBalancerIP")
            ):
                raise OperationError("Admission changed the private bundle Service scope.", 409)
        for document in plan["document"]["items"]:
            workloads.library.check_revision(entry["id"], entry["revision"])
            if await workloads.prerequisites(connection, value) != uid:
                raise OperationError("The reviewed namespace was replaced.", 409)
            workloads.library.check_revision(entry["id"], entry["revision"])
            identity = {"kind": document["kind"], "name": document["metadata"]["name"]}
            job.result["resource_in_progress"] = identity
            job.progress("Creating " + identity["kind"] + "/" + identity["name"])
            created = await workloads.create(connection, document, dry_run=False)
            job.result["resources_created"].append({**identity, "uid": created["metadata"]["uid"]})
            job.result["resource_in_progress"] = None
    except OperationError as error:
        raise OperationError(
            "Bundle deployment did not complete. Inspect the reported namespace, completed "
            "resources and in-progress resource before retrying. Completed writes remain; "
            "no replacement or rollback was attempted. " + error.detail,
            error.status,
        ) from error
    return {
        **job.result,
        "name": value.name,
        "is_bundle": True,
        "ready": False,
    }
