"""One reviewed runtime override, not a general policy or configuration writer."""

import json
import secrets
import time
from dataclasses import dataclass
from typing import Any

from straightjacket_companion.live import Connection, Live
from straightjacket_companion.operations import Job
from straightjacket_companion.processes import OperationError

CONFIG = "/api/v1/namespaces/kube-system/configmaps/cilium-config"
DAEMONSET = "/apis/apps/v1/namespaces/kube-system/daemonsets/cilium"
REVISION = "straightjacket.dev/hubble-redaction-revision"
SAFE_VALUES = {
    "hubble-redact-enabled": "true",
    "hubble-redact-http-urlquery": "true",
    "hubble-redact-http-userinfo": "true",
    "hubble-redact-http-headers-allow": "traceparent,tracestate",
}


@dataclass
class Plan:
    id: str
    owner: str
    connection: str
    config_uid: str
    config_version: str
    daemon_uid: str
    daemon_version: str
    changes: list[dict[str, Any]]
    enabled: bool
    created: float
    review: dict[str, Any]


class Redaction:
    def __init__(self, live: Live) -> None:
        self.live = live
        self.plans: dict[str, Plan] = {}

    @staticmethod
    def matches(data: dict[str, Any], enabled: bool) -> bool:
        expected = SAFE_VALUES if enabled else {"hubble-redact-enabled": "false"}
        return all(data.get(key) == value for key, value in expected.items()) and (
            not enabled or not data.get("hubble-redact-http-headers-deny")
        )

    @staticmethod
    def healthy(daemon: dict[str, Any]) -> bool:
        status = daemon.get("status", {})
        desired = status.get("desiredNumberScheduled", 0)
        return bool(
            desired > 0
            and status.get("observedGeneration") == daemon["metadata"].get("generation")
            and status.get("updatedNumberScheduled") == desired
            and status.get("numberReady") == desired
            and status.get("numberAvailable") == desired
            and status.get("numberUnavailable", 0) == 0
        )

    async def resources(self, connection: Connection) -> tuple[dict[str, Any], dict[str, Any]]:
        await self.live.check_identity(connection)
        config = await self.live.raw(connection, CONFIG)
        daemon = await self.live.raw(connection, DAEMONSET)
        if not isinstance(config.get("data"), dict):
            raise OperationError("Cilium's ConfigMap has no configuration data.", 409)
        return config, daemon

    async def status(self, connection: Connection) -> dict[str, Any]:
        config, daemon = await self.resources(connection)
        data = config["data"]
        enabled = data.get("hubble-redact-enabled", "false")
        if enabled not in ("true", "false"):
            raise OperationError("Cilium's redaction flag has an unrecognized value.", 409)
        revision = daemon["spec"]["template"]["metadata"].get("annotations", {}).get(REVISION)
        return {
            "enabled": enabled == "true",
            "safe_profile_configured": self.matches(data, True),
            "configured": {
                key: data.get(key) for key in (*SAFE_VALUES, "hubble-redact-http-headers-deny")
            },
            "agents_ready": daemon.get("status", {}).get("numberReady", 0),
            "agents_desired": daemon.get("status", {}).get("desiredNumberScheduled", 0),
            "healthy": self.healthy(daemon),
            "rollout_verified": bool(
                revision == config["metadata"]["resourceVersion"] and self.healthy(daemon)
            ),
            "persistence": "Runtime override. "
            "A subsequent Helm/Pulumi reconciliation may replace it.",
        }

    async def require_no_transparent_credentials(self, connection: Connection) -> None:
        policies, _ = await self.live.items(
            connection,
            "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies",
            labelSelector="straightjacket.dev/credential-route=transparent-default",
        )
        if policies:
            raise OperationError(
                "Retire transparent credential bindings before disabling Hubble redaction. "
                "Rewritten authorization headers must not enter telemetry.",
                409,
            )

    async def plan(self, connection: Connection, enabled: bool) -> dict[str, Any]:
        config, daemon = await self.resources(connection)
        if not enabled:
            await self.require_no_transparent_credentials(connection)
        if not self.healthy(daemon):
            raise OperationError(
                "Cilium is not fully ready or is already rolling out. "
                "Resolve that before changing redaction.",
                409,
            )
        if daemon["spec"].get("updateStrategy", {}).get("type", "RollingUpdate") != "RollingUpdate":
            raise OperationError("Only Cilium's RollingUpdate strategy is supported.", 409)
        data = config["data"]
        desired = SAFE_VALUES if enabled else {"hubble-redact-enabled": "false"}
        changes: list[dict[str, Any]] = [
            {"op": "add", "path": "/data/" + key, "value": value}
            for key, value in desired.items()
            if data.get(key) != value
        ]
        if enabled and "hubble-redact-http-headers-deny" in data:
            changes.append({"op": "remove", "path": "/data/hubble-redact-http-headers-deny"})
        revision = daemon["spec"]["template"]["metadata"].get("annotations", {}).get(REVISION)
        if not changes and revision == config["metadata"]["resourceVersion"]:
            raise OperationError(
                "The requested redaction configuration is already saved. No rollout was scheduled.",
                409,
            )
        now = time.monotonic()
        self.plans = {key: value for key, value in self.plans.items() if now - value.created < 120}
        if len(self.plans) >= 20:
            raise OperationError("Too many pending redaction reviews. Wait two minutes.", 429)
        identifier = secrets.token_urlsafe(24)
        review = {
            "id": identifier,
            "context": connection.context,
            "server": connection.server,
            "enabled": enabled,
            "changes": changes,
            "previous": {
                key: data.get(key) for key in (*SAFE_VALUES, "hubble-redact-http-headers-deny")
            },
            "requires_rollout": True,
            "configuration_already_matches": not changes,
            "affected": f"All {daemon['status']['desiredNumberScheduled']} Cilium agents",
            "warning": "Cilium agents will roll on all nodes. Network connections and live flows "
            "may be interrupted. AKS, node VMs and application Pods "
            "are not deliberately restarted.",
            "redaction_scope": "When enabled: redact HTTP URL queries, user-info, and all HTTP "
            "headers except traceparent/tracestate. Paths, DNS and other protocols may still "
            "contain sensitive information.",
            "persistence": "Runtime override only. It does not update Helm values or Pulumi "
            "source; later reconciliation may replace it.",
            "expires_seconds": 120,
        }
        self.plans[identifier] = Plan(
            identifier,
            connection.owner,
            connection.id,
            config["metadata"]["uid"],
            config["metadata"]["resourceVersion"],
            daemon["metadata"]["uid"],
            daemon["metadata"]["resourceVersion"],
            changes,
            enabled,
            now,
            review,
        )
        return review

    def take(self, connection: Connection, identifier: str) -> Plan:
        plan = self.plans.get(identifier)
        if (
            plan is None
            or plan.owner != connection.owner
            or plan.connection != connection.id
            or time.monotonic() - plan.created > 120
        ):
            raise OperationError(
                "This review expired or belongs to another connection. Review the change again.",
                409,
            )
        del self.plans[identifier]
        return plan

    async def apply(self, job: Job, connection: Connection, plan: Plan) -> dict[str, Any]:
        config, daemon = await self.resources(connection)
        if not plan.enabled:
            await self.require_no_transparent_credentials(connection)
        if (
            config["metadata"]["uid"] != plan.config_uid
            or config["metadata"]["resourceVersion"] != plan.config_version
            or daemon["metadata"]["uid"] != plan.daemon_uid
            or daemon["metadata"]["resourceVersion"] != plan.daemon_version
            or not self.healthy(daemon)
        ):
            raise OperationError(
                "Cilium changed after review. Nothing was written; review a fresh plan.", 409
            )
        patch = [
            {"op": "test", "path": "/metadata/uid", "value": plan.config_uid},
            {"op": "test", "path": "/metadata/resourceVersion", "value": plan.config_version},
            *plan.changes,
        ]
        base = await self.live.base(connection, request_timeout="0")
        environment = self.live.environment_for(connection.context)
        job.progress(
            f"Target {connection.context}: saving the reviewed Hubble redaction fields "
            "with resource-version checks."
        )
        if plan.changes:
            await self.live.processes.capture(
                [
                    *base,
                    "-n",
                    "kube-system",
                    "patch",
                    "configmap",
                    "cilium-config",
                    "--type=json",
                    "--patch=" + json.dumps(patch),
                    "-o",
                    "name",
                ],
                env=environment,
            )
        else:
            job.progress("Configuration already matches; retrying only the reviewed agent rollout.")
        job.result = {"config_saved": True, "rollout_started": False}
        updated = await self.live.raw(connection, CONFIG)
        if updated["metadata"]["uid"] != plan.config_uid or not self.matches(
            updated["data"], plan.enabled
        ):
            raise OperationError(
                "Redaction changed during application. The agent rollout was not started.", 409
            )
        revision = updated["metadata"]["resourceVersion"]
        metadata = daemon["spec"]["template"]["metadata"]
        annotation_path = "/spec/template/metadata/annotations"
        rollout_patch: list[dict[str, Any]] = [
            {"op": "test", "path": "/metadata/uid", "value": plan.daemon_uid},
            {"op": "test", "path": "/metadata/resourceVersion", "value": plan.daemon_version},
        ]
        if "annotations" not in metadata:
            rollout_patch.append({"op": "add", "path": annotation_path, "value": {}})
        rollout_patch.append(
            {
                "op": "add",
                "path": annotation_path + "/straightjacket.dev~1hubble-redaction-revision",
                "value": revision,
            }
        )
        job.progress(
            "Starting the confirmed Cilium-agent rollout. This is not an AKS/node restart."
        )
        try:
            await self.live.processes.capture(
                [
                    *base,
                    "-n",
                    "kube-system",
                    "patch",
                    "daemonset",
                    "cilium",
                    "--type=json",
                    "--patch=" + json.dumps(rollout_patch),
                    "-o",
                    "name",
                ],
                env=environment,
            )
        except OperationError as error:
            raise OperationError(
                "Redaction configuration was saved, but the agent rollout did not start. "
                "No rollback was attempted. " + error.detail
            ) from error
        job.result["rollout_started"] = True
        job.progress("Waiting up to five minutes for all Cilium agents to finish rolling.")
        try:
            await self.live.processes.capture(
                [
                    *base,
                    "-n",
                    "kube-system",
                    "rollout",
                    "status",
                    "daemonset/cilium",
                    "--timeout=300s",
                ],
                env=environment,
                timeout=330,
            )
        except OperationError as error:
            raise OperationError(
                "Configuration was saved and rollout started, but completion was not verified. "
                + error.detail
            ) from error
        status = await self.status(connection)
        if (
            not status["rollout_verified"]
            or status["enabled"] != plan.enabled
            or not self.matches(status["configured"], plan.enabled)
        ):
            raise OperationError(
                "The rollout finished, but its redaction revision changed "
                "or could not be verified.",
                409,
            )
        return {"config_saved": True, "rollout_started": True, "redaction": status}
