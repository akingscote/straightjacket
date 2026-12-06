"""Reviewed local setup and Azure discovery jobs, never arbitrary commands."""

import asyncio
import hashlib
import json
import logging
import os
import secrets
import tempfile
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from straightjacket_companion.live import History, Live
from straightjacket_companion.models import ClusterInput
from straightjacket_companion.processes import OperationError, diagnostic
from straightjacket_companion.store import Store

LOGGER = logging.getLogger(__name__)


class StaleCredentialsError(OperationError):
    def __init__(self, key: str) -> None:
        super().__init__(
            "This cluster's companion credentials point to an outdated AKS API hostname. "
            "Refresh credentials for the selected cluster before connecting. "
            "Your default kubeconfig and saved drafts are unchanged.",
            409,
        )
        self.cluster_key = key


def check_api_hostname(cluster: dict[str, Any], server: str) -> None:
    hostnames = {
        value.lower().rstrip(".")
        for key in ("fqdn", "private_fqdn")
        if isinstance(value := cluster.get(key), str) and value
    }
    if not hostnames:
        raise OperationError(
            "Azure did not return this cluster's API hostname. "
            "Use Get clusters and check Azure permissions before connecting.",
            409,
        )
    if (urlsplit(server).hostname or "").lower().rstrip(".") not in hostnames:
        raise StaleCredentialsError(cluster["key"])


def connection_blocker(cluster: dict[str, Any]) -> str | None:
    power = cluster.get("power_state") or "Unknown"
    provisioning = cluster.get("provisioning_state") or "Unknown"
    if power == "Running" and provisioning == "Succeeded":
        return None
    if power == "Stopped" and provisioning == "Succeeded":
        return f"{cluster['name']} is stopped. Start it, then click Get clusters."
    return f"{cluster['name']} isn't ready ({power} / {provisioning}). Refresh with Get clusters."


@dataclass
class Job:
    id: str
    owner: str
    kind: str
    state: str = "running"
    message: str = "Starting."
    result: dict[str, Any] | None = None
    history: History = field(default_factory=lambda: History(100, 65_536))
    task: asyncio.Task[None] | None = None
    created: float = field(default_factory=time.monotonic)

    def progress(self, message: str) -> None:
        self.message = message[:1500]
        self.history.append({"summary": self.message})

    def snapshot(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "state": self.state,
            "message": self.message,
            "result": self.result,
            "progress": [json.loads(value)["summary"] for _, value in self.history.items],
            "output_evicted": self.history.evicted,
        }


class Operations:
    def __init__(self, live: Live, store: Store) -> None:
        self.live, self.store = live, store
        self.jobs: dict[str, Job] = {}
        self.saved_clusters = store.azure_clusters()
        self.discovery: dict[str, Any] = store.azure_discovery() or {
            "clusters": list(self.saved_clusters.values()),
            "warnings": [],
            "missing_contexts": [],
            "checked_at": None,
            "subscriptions": 0,
        }
        self.clusters = {cluster["key"]: cluster for cluster in self.discovery["clusters"]}
        self.cluster_checked: dict[str, float] = {}
        self.refresh_lock = asyncio.Lock()
        self.import_lock = asyncio.Lock()

    def get(self, identifier: str, owner: str) -> Job:
        job = self.jobs.get(identifier)
        if job is None or job.owner != owner:
            raise OperationError("Operation not found or expired.", 404)
        return job

    def start(
        self, owner: str, kind: str, operation: Callable[[Job], Awaitable[dict[str, Any]]]
    ) -> Job:
        running = [job for job in self.jobs.values() if job.state == "running"]
        if len(running) >= 3 or any(job.kind == kind for job in running):
            raise OperationError(
                "An operation of this type is already running, or the job limit was reached.", 429
            )
        for identifier, job in tuple(self.jobs.items()):
            if job.state != "running" and time.monotonic() - job.created > 1200:
                del self.jobs[identifier]
        if len(self.jobs) >= 20:
            oldest = next((key for key, job in self.jobs.items() if job.state != "running"), None)
            if oldest is None:
                raise OperationError("Operation history is full. Wait for a running job.", 429)
            del self.jobs[oldest]
        job = Job(secrets.token_urlsafe(24), owner, kind)
        self.jobs[job.id] = job

        async def run() -> None:
            try:
                async with asyncio.timeout(900):
                    job.result = await operation(job)
                job.state = "partial" if job.result.get("warnings") else "succeeded"
                if job.state == "partial":
                    job.progress("Discovery is incomplete. Review the subscription errors below.")
                else:
                    job.progress("Completed.")
            except OperationError as error:
                job.state = "error"
                job.progress(error.detail)
            except TimeoutError:
                job.state = "error"
                job.progress("The operation reached its 15-minute limit.")
            except asyncio.CancelledError:
                job.state = "cancelled"
                job.progress(
                    "Cancelled local execution/monitoring. Completed writes are retained; "
                    "an already-started cluster rollout continues."
                )
                raise

        def finished(task: asyncio.Task[None]) -> None:
            if not task.cancelled() and (error := task.exception()) is not None:
                LOGGER.error("Unexpected live operation failure", exc_info=error)
                job.state = "error"
                job.progress("Unexpected operation failure. Check the companion terminal.")

        job.task = asyncio.create_task(run())
        job.task.add_done_callback(finished)
        return job

    async def cancel(self, job: Job) -> None:
        if job.task and not job.task.done():
            job.task.cancel()
            await asyncio.gather(job.task, return_exceptions=True)

    async def close(self) -> None:
        await asyncio.gather(*(self.cancel(job) for job in tuple(self.jobs.values())))

    async def install(self, job: Job, keys: list[str]) -> dict[str, Any]:
        command = self.live.tools.install_command(keys)
        job.progress("Installing only the selected pins from companions/workload/mise.live.toml.")
        try:
            async for line in self.live.processes.lines(
                command,
                env=self.live.tools.environment,
                timeout=850,
                on_stderr=lambda chunk: job.progress(diagnostic(chunk)),
            ):
                if line is None:
                    job.progress("An oversized installer line was discarded.")
                elif message := diagnostic(line):
                    job.progress(message)
        finally:
            self.live.tools.invalidate()
        return {"tools": await self.live.tools.inventory()}

    async def azure(self, *arguments: str, timeout: float = 60) -> Any:
        az = await self.live.tools.resolve("azure")
        try:
            output = await self.live.processes.capture(
                [az, *arguments, "--only-show-errors", "-o", "json"],
                env=self.live.tools.environment,
                timeout=timeout,
            )
        except OperationError as error:
            raise OperationError(
                error.detail + " Check the local Azure login and subscription permissions; "
                "run `mise -C companions/workload -E live exec -- az login` "
                "if authentication expired.",
                error.status,
            ) from error
        try:
            return json.loads(output)
        except json.JSONDecodeError as error:
            raise OperationError(
                "Azure CLI returned invalid JSON. Check your logged-in session."
            ) from error

    async def discover(self, job: Job) -> dict[str, Any]:
        subscriptions = await self.azure(
            "account", "list", "--all", "--query", "[?state=='Enabled'].{id:id,name:name}"
        )
        if not isinstance(subscriptions, list) or not subscriptions:
            raise OperationError(
                "Azure CLI has no enabled subscriptions. "
                "Run the managed az login command in your terminal.",
                409,
            )
        if len(subscriptions) > 100:
            raise OperationError(
                "More than 100 subscriptions are available; this discovery is capped at 100.", 413
            )
        found: dict[str, dict[str, Any]] = {}
        warnings: list[str] = []
        checked: set[str] = set()
        job.progress(
            f"Searching {len(subscriptions)} enabled subscriptions "
            "without changing the selected account."
        )
        for index, subscription in enumerate(subscriptions, 1):
            job.progress(f"Subscription {index}/{len(subscriptions)}: {subscription['name']}")
            try:
                clusters = await self.azure(
                    "aks",
                    "list",
                    "--subscription",
                    subscription["id"],
                    "--query",
                    "[].{id:id,name:name,resource_group:resourceGroup,location:location,"
                    "provisioning_state:provisioningState,power_state:powerState.code,"
                    "kubernetes_version:kubernetesVersion}",
                )
            except OperationError as error:
                warnings.append(f"{subscription['name']}: {error.detail}")
                continue
            checked.add(subscription["id"])
            for cluster in clusters:
                key = hashlib.sha256(cluster["id"].lower().encode()).hexdigest()[:24]
                found[key] = {
                    **cluster,
                    "key": key,
                    "subscription_id": subscription["id"],
                    "subscription_name": subscription["name"],
                }
                if len(found) > 500:
                    raise OperationError(
                        "More than 500 AKS clusters were found. "
                        "Discovery stopped at its safety limit.",
                        413,
                    )
        if len(warnings) == len(subscriptions):
            raise OperationError("No subscription could be queried. " + " ".join(warnings)[:1200])
        self.cluster_checked = dict.fromkeys(found, time.monotonic())
        found.update(
            (key, cluster)
            for key, cluster in self.clusters.items()
            if key not in found and cluster["subscription_id"] not in checked
        )
        if len(found) > 500:
            raise OperationError("Discovery and saved clusters exceed the 500-cluster limit.", 413)
        self.clusters = found
        self.discovery = {
            "clusters": list(found.values()),
            "warnings": warnings,
            "subscriptions": len(subscriptions),
            "missing_contexts": [
                "sj-aks-" + key
                for key, cluster in self.saved_clusters.items()
                if key not in found and cluster["subscription_id"] in checked
            ],
            "checked_at": self.store.now(),
        }
        self.store.save_azure_discovery(self.discovery)
        return self.discovered()

    def freshness(self, key: str) -> float:
        checked = self.cluster_checked.get(key)
        return max(0, 900 - (time.monotonic() - checked)) if checked is not None else 0

    def discovered(self) -> dict[str, Any]:
        remaining = [self.freshness(key) for key in self.clusters if self.freshness(key)]
        return {
            **self.discovery,
            "clusters": [
                {
                    **cluster,
                    "stale": not self.freshness(key),
                    "connection_blocked": connection_blocker(cluster)
                    if self.freshness(key)
                    else None,
                }
                for key, cluster in self.clusters.items()
            ],
            "expires_in": min(remaining, default=0),
        }

    def cluster(self, key: str) -> dict[str, Any]:
        if key not in self.clusters:
            raise OperationError(
                "This cluster is not in the saved Azure inventory. Use Get clusters again.",
                409,
            )
        return self.clusters[key]

    async def connectable_cluster(self, key: str, *, refresh: bool = False) -> dict[str, Any]:
        async with self.refresh_lock:
            cluster = self.cluster(key)
            if self.freshness(key) and (reason := connection_blocker(cluster)):
                raise OperationError(reason, 409)
            if refresh or not self.freshness(key):
                status = await self.azure(
                    "aks",
                    "show",
                    "--subscription",
                    cluster["subscription_id"],
                    "--resource-group",
                    cluster["resource_group"],
                    "--name",
                    cluster["name"],
                    "--query",
                    "{id:id,provisioning_state:provisioningState,power_state:powerState.code,"
                    "fqdn:fqdn,private_fqdn:privateFqdn}",
                    timeout=15,
                )
                if (
                    not isinstance(status, dict)
                    or not isinstance(status.get("id"), str)
                    or status["id"].lower() != cluster["id"].lower()
                ):
                    raise OperationError("Azure returned a different cluster identity.", 409)
                if self.clusters.get(key) != cluster:
                    raise OperationError(
                        "Azure discovery changed. Retry the selected cluster.", 409
                    )
                cluster = {
                    **cluster,
                    "power_state": status.get("power_state"),
                    "provisioning_state": status.get("provisioning_state"),
                    "fqdn": status.get("fqdn"),
                    "private_fqdn": status.get("private_fqdn"),
                    "checked_at": self.store.now(),
                }
                self.clusters[key] = cluster
                self.cluster_checked[key] = time.monotonic()
                self.discovery["clusters"] = list(self.clusters.values())
                self.store.save_azure_discovery(self.discovery)
        if reason := connection_blocker(cluster):
            raise OperationError(reason, 409)
        return cluster

    async def inspect_context(self, context: str) -> dict[str, str]:
        if not context.startswith("sj-aks-"):
            return await self.live.inspect(context)
        key = context[7:]
        cluster = await self.connectable_cluster(key, refresh=True)
        target = await self.live.inspect(context)
        check_api_hostname(cluster, target["server"])
        return target

    async def import_cluster(self, job: Job, key: str) -> dict[str, Any]:
        async with self.import_lock:
            cluster = dict(await self.connectable_cluster(key, refresh=True))
            directory = self.live.directory
            kubeconfig = directory / (key + ".yaml")
            context = "sj-aks-" + key
            if any(c.context == context for c in self.live.connections.values()):
                raise OperationError(
                    "Disconnect this cluster before refreshing its companion credentials.", 409
                )
            if directory.is_symlink() or kubeconfig.is_symlink():
                raise OperationError(
                    "The companion credential location must not be a symbolic link.", 409
                )
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            directory.chmod(0o700)
            az = await self.live.tools.resolve("azure")
            descriptor, pending_name = tempfile.mkstemp(
                prefix=".import-", suffix=".yaml", dir=directory
            )
            os.close(descriptor)
            pending = Path(pending_name)
            job.progress(
                f"Fetching user credentials for {cluster['name']} "
                "into the companion-only kubeconfig."
            )
            try:
                await self.live.processes.capture(
                    [
                        az,
                        "aks",
                        "get-credentials",
                        "--subscription",
                        cluster["subscription_id"],
                        "--resource-group",
                        cluster["resource_group"],
                        "--name",
                        cluster["name"],
                        "--context",
                        context,
                        "--file",
                        str(pending),
                        "--overwrite-existing",
                        "--format",
                        "exec",
                        "--only-show-errors",
                        "--output",
                        "none",
                    ],
                    env=self.live.tools.environment,
                    timeout=90,
                    limit=4096,
                )
                inspected = await self.live.inspect(context, pending)
                check_api_hostname(cluster, inspected["server"])
                pending.chmod(0o600)
                os.replace(pending, kubeconfig)
            finally:
                pending.unlink(missing_ok=True)
            profile = self.store.import_context(context)
            self.store.save_azure_cluster(cluster)
            self.saved_clusters[key] = cluster
            if profile["name"] == context:
                profile = self.store.save_cluster(
                    ClusterInput(
                        name=f"{cluster['name']} [{key[:8]}]"[:100],
                        environment="azure",
                        context=context,
                        notes="Azure-discovered AKS workspace. "
                        "Local drafts are not deployed configuration.",
                    ),
                    profile["id"],
                )
            return {"profile": profile, "target": inspected, "azure": cluster}

    async def azure_status(self, key: str) -> dict[str, Any]:
        cluster = self.clusters.get(key) or self.saved_clusters.get(key)
        if cluster is None:
            raise OperationError(
                "Azure metadata for this workspace is unavailable. Use Get clusters again.", 409
            )
        return await self.azure(
            "aks",
            "show",
            "--subscription",
            cluster["subscription_id"],
            "--resource-group",
            cluster["resource_group"],
            "--name",
            cluster["name"],
            "--query",
            "{provisioning_state:provisioningState,power_state:powerState.code,"
            "pools:agentPoolProfiles[].{name:name,count:count,min:minCount,max:maxCount,"
            "autoscaling:enableAutoScaling,vm_size:vmSize,mode:mode,state:provisioningState}}",
        )
