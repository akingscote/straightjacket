"""Read-only, explicit-context live sources with bounded history and lifetimes."""

import asyncio
import json
import logging
import re
import secrets
import shlex
import time
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlencode, urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator
from straightjacket_telemetry.session import Session

from straightjacket_companion.commands import dns_label
from straightjacket_companion.contexts import ContextDiscovery, discover_contexts
from straightjacket_companion.processes import MAX_RECORD, OperationError, Processes
from straightjacket_companion.tools import Tools

LOGGER = logging.getLogger(__name__)
Source = Literal[
    "nodes",
    "logs",
    "flows",
    "inspection",
    "capture",
    "tetragon",
    "kyverno",
    "admission",
    "events",
    "metrics",
    "gvisor",
    "gvisor-runtime",
    "network",
    "dns",
    "http",
    "packets",
]
SOURCE_NAMES = {
    "nodes": "Nodes",
    "logs": "Application logs",
    "flows": "Network flows",
    "inspection": "TLS inspection HTTP events",
    "capture": "Full HTTP capture to local files",
    "tetragon": "Tetragon host events",
    "kyverno": "Kyverno policies and native guards",
    "admission": "Kyverno admission logs",
    "events": "Kubernetes Events",
    "metrics": "Node CPU / memory",
    "gvisor": "gVisor guest syscalls",
    "gvisor-runtime": "gVisor runtime diagnostics",
    "network": "Network monitoring controller",
    "dns": "DNS controller",
    "http": "Decrypted HTTP controller",
    "packets": "Raw packet controller",
}
KYVERNO_APIS = (
    "/apis/policies.kyverno.io/v1/mutatingpolicies",
    "/apis/policies.kyverno.io/v1/validatingpolicies",
    "/apis/policies.kyverno.io/v1/generatingpolicies",
    "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
    "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings",
)
SEVERITIES = ("trace", "debug", "info", "warn", "error", "critical")


def inspection_metadata(flow: dict[str, Any]) -> dict[str, Any]:
    """Project HTTP observations without retaining URLs, headers, bodies or Summary."""
    layer = flow.get("l7")
    if not isinstance(layer, dict) or not isinstance(layer.get("http"), dict):
        raise ValueError("Expected an HTTP observation from Hubble.")
    http = layer["http"]
    method, protocol, url = http.get("method"), http.get("protocol"), http.get("url")
    if method is not None and (not isinstance(method, str) or len(method) > 64):
        raise ValueError("Invalid HTTP method metadata.")
    if protocol is not None and (
        not isinstance(protocol, str) or not re.fullmatch(r"HTTP/[0-9](?:\.[0-9])?", protocol)
    ):
        raise ValueError("Invalid HTTP protocol metadata.")
    host = scheme = None
    if url is not None:
        if not isinstance(url, str):
            raise ValueError("Invalid HTTP URL metadata.")
        parsed = urlsplit(url)
        if parsed.scheme in ("http", "https"):
            scheme, host = parsed.scheme, parsed.hostname
            if host and (len(host) > 253 or not re.fullmatch(r"[a-zA-Z0-9.:-]+", host)):
                raise ValueError("Invalid HTTP host metadata.")
    code = http.get("code")
    if code is not None and (type(code) is not int or (code != 0 and not 100 <= code <= 599)):
        raise ValueError("Invalid HTTP status metadata.")
    latency = layer.get("latency_ns")
    if latency is not None:
        if (
            not isinstance(latency, (int, str))
            or isinstance(latency, bool)
            or not re.fullmatch(r"[0-9]{1,20}", str(latency))
            or int(latency) > (1 << 64) - 1
        ):
            raise ValueError("Invalid HTTP latency metadata.")
        latency = int(latency)
    event_type = layer.get("type", "UNKNOWN")
    if event_type not in ("UNKNOWN", "REQUEST", "RESPONSE", "SAMPLE"):
        raise ValueError("Invalid HTTP observation type.")
    return {
        "event_type": event_type,
        "method": method
        if method
        in (None, "GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE")
        else "OTHER",
        "host": host,
        "scheme": scheme,
        "protocol": protocol,
        "status_code": code or None,
        "latency_ns": str(latency) if latency is not None else None,
        "latency_ms": round(latency / 1_000_000, 6) if latency is not None else None,
        "tls_handshake": "not reported by this HTTP event",
    }


def log_severity(text: str) -> str | None:
    aliases = {"warning": "warn", "fatal": "critical", "panic": "critical", "err": "error"}
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        value = None
    candidate = ""
    if isinstance(value, dict):
        candidate = str(value.get("level", value.get("severity", ""))).lower()
    if not isinstance(value, dict):
        match = re.search(
            r"(?:^|\s)(?:level[=:]\s*|severity[=:]\s*)"
            r"(trace|debug|info|warn(?:ing)?|error|err|critical|fatal|panic)(?:\s|$)",
            text,
            re.IGNORECASE,
        )
        if match is None:
            match = re.match(
                r"^\[?(trace|debug|info|warn(?:ing)?|error|err|critical|fatal|panic)"
                r"(?:\s|:|\]|$)",
                text,
                re.IGNORECASE,
            )
        if match:
            candidate = match.group(1).lower()
        elif re.match(r"^[IWEF]\d{4}\s", text):
            candidate = {"I": "info", "W": "warn", "E": "error", "F": "critical"}[text[0]]
    candidate = aliases.get(candidate, candidate)
    return candidate if candidate in SEVERITIES else None


class StreamInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: Source
    namespace: str = Field(default="", max_length=63)
    pod: str = Field(default="", max_length=253)
    container: str = Field(default="", max_length=63)
    pod_uid: str = Field(default="", max_length=100)
    verdict: Literal["", "DROPPED", "FORWARDED"] = ""
    acknowledge_loopback: bool = Field(default=False, strict=True)
    minimum_severity: Literal["trace", "debug", "info", "warn", "error", "critical"] = "trace"
    detail: Literal["summary", "detailed"] = "detailed"
    capture_policy_revision: str = Field(default="", pattern=r"^(?:[a-f0-9]{64})?$")
    acknowledge_guest_capture: bool = Field(default=False, strict=True)
    capture_plan: str = Field(default="", max_length=100)
    acknowledge_full_capture: bool = Field(default=False, strict=True)
    acknowledge_network_payloads: bool = Field(default=False, strict=True)

    @model_validator(mode="after")
    def targets(self) -> "StreamInput":
        for key in ("namespace", "container"):
            if value := getattr(self, key):
                dns_label(value, key.title())
        if self.pod and not re.fullmatch(
            r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?"
            r"(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*",
            self.pod,
        ):
            raise ValueError("Pod names must be Kubernetes DNS subdomains.")
        if self.pod and not self.namespace:
            raise ValueError("Choose a namespace when filtering by Pod.")
        if self.source == "logs" and not all(
            (self.namespace, self.pod, self.container, self.pod_uid)
        ):
            raise ValueError("Choose a namespace, Pod instance and container for application logs.")
        if self.source not in (
            "logs",
            "flows",
            "inspection",
            "capture",
            "tetragon",
            "gvisor",
            "gvisor-runtime",
            "network",
            "dns",
            "http",
            "packets",
        ) and (self.pod or self.container or self.pod_uid):
            raise ValueError("This source does not accept a Pod or container target.")
        if self.source not in ("flows", "inspection") and self.verdict:
            raise ValueError("Verdict filtering is only available for Hubble sources.")
        if self.source not in ("flows", "inspection") and self.acknowledge_loopback:
            raise ValueError("Loopback forwarding acknowledgement is only for Hubble sources.")
        if self.source in ("network", "dns", "http", "packets") and (
            self.container or (self.pod and not self.pod_uid) or (self.pod_uid and not self.pod)
        ):
            raise ValueError("Controller filters require an exact Pod instance, not a container.")
        if self.source not in (
            "logs",
            "gvisor",
            "capture",
            "gvisor-runtime",
            "network",
            "dns",
            "http",
            "packets",
        ) and (self.container or self.pod_uid):
            raise ValueError("Container/Pod-instance targets are only for application logs.")
        if (
            self.source
            not in (
                "logs",
                "flows",
                "inspection",
                "capture",
                "tetragon",
                "events",
                "gvisor",
                "gvisor-runtime",
                "network",
                "dns",
                "http",
                "packets",
            )
            and self.namespace
        ):
            raise ValueError("This source is cluster-scoped and does not accept a namespace.")
        if self.source not in ("logs", "admission", "gvisor-runtime") and (
            self.minimum_severity != "trace"
        ):
            raise ValueError("Severity filtering is supported only for application/admission logs.")
        if self.source in ("gvisor", "gvisor-runtime"):
            if not self.namespace or not self.pod or not self.pod_uid or self.container:
                raise ValueError(
                    "Guest capture requires a Pod instance, not a single-container target."
                )
        if self.source != "gvisor" and (
            self.capture_policy_revision or self.acknowledge_guest_capture
        ):
            raise ValueError("Guest capture controls apply only to gVisor.")
        if self.source == "capture":
            if not self.namespace or not self.pod or not self.pod_uid or self.container:
                raise ValueError("Full capture requires a selected Pod instance.")
        elif self.capture_plan or self.acknowledge_full_capture:
            raise ValueError("Full-capture review fields apply only to full capture.")
        if self.acknowledge_network_payloads and self.source not in ("http", "packets"):
            raise ValueError("Sensitive controller acknowledgement is only for HTTP and packets.")
        return self


class History:
    def __init__(self, count: int = 2000, byte_limit: int = 8 * 1024 * 1024) -> None:
        self.count, self.byte_limit = count, byte_limit
        self.items: deque[tuple[int, bytes]] = deque()
        self.size = self.sequence = self.evicted = self.oversized = self.invalid = 0
        self.truncated = 0
        self.filtered = self.unclassified = 0

    def append(self, value: dict[str, Any]) -> None:
        encoded = json.dumps(
            {**value, "sequence": self.sequence + 1}, separators=(",", ":")
        ).encode()
        if len(encoded) > min(MAX_RECORD, self.byte_limit):
            self.oversized += 1
            return
        self.sequence += 1
        self.items.append((self.sequence, encoded))
        self.size += len(encoded)
        while len(self.items) > self.count or self.size > self.byte_limit:
            self.size -= len(self.items.popleft()[1])
            self.evicted += 1

    def batch(self, after: int) -> tuple[list[tuple[int, bytes]], int]:
        oldest = self.items[0][0] if self.items else self.sequence + 1
        skipped = max(0, oldest - after - 1)
        result: list[tuple[int, bytes]] = []
        size = 0
        for sequence, value in self.items:
            if sequence > after:
                if result and (len(result) >= 50 or size + len(value) > 131_072):
                    break
                result.append((sequence, value))
                size += len(value)
        return result, skipped

    def counters(self) -> dict[str, int]:
        return {
            "received": self.sequence,
            "retained": len(self.items),
            "bytes": self.size,
            "evicted": self.evicted,
            "oversized": self.oversized,
            "invalid": self.invalid,
            "truncated": self.truncated,
            "filtered": self.filtered,
            "unclassified": self.unclassified,
        }

    def discard(self) -> None:
        self.evicted += len(self.items)
        self.items.clear()
        self.size = 0


@dataclass
class Connection:
    id: str
    owner: str
    profile: str
    context: str
    server: str
    cluster_uid: str
    touched: float = field(default_factory=time.monotonic)
    nodes: list[dict[str, Any]] = field(default_factory=list)
    stream: "Stream | None" = None
    control: asyncio.Lock = field(default_factory=asyncio.Lock)


@dataclass
class Stream:
    id: str
    connection: Connection
    selection: StreamInput
    command: str
    history: History = field(default_factory=History)
    state: str = "starting"
    message: str = "Opening the selected source."
    task: asyncio.Task[None] | None = None
    readers: int = 0
    last_reader: float = field(default_factory=time.monotonic)
    coverage: dict[str, str] = field(default_factory=dict)
    changed: asyncio.Event = field(default_factory=asyncio.Event)
    guest_control: dict[str, Any] | None = None
    telemetry_session: Session | None = None
    telemetry_position: dict[str, Any] = field(default_factory=dict)
    guest_status: dict[str, Any] = field(default_factory=dict)
    runtime_status: dict[str, Any] = field(default_factory=dict)
    cleanup_error: str | None = None
    capture_control: dict[str, Any] | None = None
    capture_status: dict[str, Any] = field(default_factory=dict)

    def emit(self, kind: str, summary: str, details: dict[str, Any], **target: str) -> None:
        native_time = details.get("time", details.get("timestamp"))
        native_format = "rfc3339" if kind == "runtime-log" else "source"
        context_data = details.get("context_data")
        if isinstance(context_data, dict) and "time_ns" in context_data:
            native_time = context_data["time_ns"]
            native_format = "unix_nanoseconds"
        if kind in ("log", "runtime-log"):
            severity = (
                {"warning": "warn", "info": "info", "debug": "debug"}.get(details.get("level", ""))
                if kind == "runtime-log"
                else log_severity(summary)
            )
            if severity is None:
                self.history.unclassified += 1
            elif SEVERITIES.index(severity) < SEVERITIES.index(self.selection.minimum_severity):
                self.history.filtered += 1
                self.changed.set()
                return
            details = {**details, "severity": severity or "unclassified"}
        if self.selection.detail == "summary" and kind not in (
            "gap",
            "upstream-loss",
            "collector-loss",
            "replay-loss",
            "control-error",
            "reconnect",
            "coverage",
        ):
            summary_fields = {
                "time",
                "timestamp",
                "namespace",
                "pod",
                "container",
                "severity",
                "name",
            }
            if kind == "guest-syscall":
                summary_fields.update(("sysno", "syscall_name", "phase", "exit"))
            details = {key: value for key, value in details.items() if key in summary_fields}
        if len(summary) > 4000:
            summary = summary[:3970] + " [truncated in viewer]"
            details = {**details, "viewer_truncated": True}
            self.history.truncated += 1
        self.history.append(
            {
                "kind": kind,
                "schema_version": 1,
                "stream_id": self.id,
                "cluster_uid": self.connection.cluster_uid,
                "native_timestamp": native_time,
                "native_timestamp_format": native_format if native_time is not None else None,
                "source": self.selection.source,
                "context": self.connection.context,
                "time": datetime.now(UTC).isoformat(),
                "summary": summary[:4000],
                "details": details,
                **self.telemetry_position,
                **target,
            }
        )
        self.changed.set()

    def status(self, state: str, message: str) -> None:
        self.state, self.message = state, message
        self.changed.set()

    def snapshot(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "state": self.state,
            "message": self.message,
            "source": self.selection.source,
            "counters": self.history.counters(),
            "coverage": self.coverage,
            "command": self.command,
            "guest": self.guest_status,
            "runtime": self.runtime_status,
            "capture": dict(self.capture_status),
        }


def node_summary(value: dict[str, Any]) -> dict[str, Any]:
    metadata, status = value["metadata"], value.get("status", {})
    labels = metadata.get("labels", {})
    return {
        "name": metadata["name"],
        "uid": metadata["uid"],
        "pool": labels.get("agentpool", "Not labelled"),
        "ready": next(
            (c["status"] for c in status.get("conditions", []) if c["type"] == "Ready"), "Unknown"
        ),
        "gvisor_ready": labels.get("straightjacket.dev.node-restriction.kubernetes.io/gvisor-ready")
        == "true",
        "vm_size": labels.get("node.kubernetes.io/instance-type", "Unknown"),
        "cpu": status.get("allocatable", {}).get("cpu", "Unknown"),
        "memory": status.get("allocatable", {}).get("memory", "Unknown"),
    }


def pod_summary(value: dict[str, Any]) -> dict[str, Any]:
    metadata, spec, status = value["metadata"], value["spec"], value.get("status", {})
    containers = []
    for kind, field_name, status_name in (
        ("application", "containers", "containerStatuses"),
        ("init", "initContainers", "initContainerStatuses"),
        ("ephemeral", "ephemeralContainers", "ephemeralContainerStatuses"),
    ):
        statuses = {c["name"]: c for c in status.get(status_name, [])}
        for container in spec.get(field_name, []):
            state = statuses.get(container["name"], {})
            containers.append(
                {
                    "name": container["name"],
                    "kind": kind,
                    "image": container["image"] if "image" in container else "Unknown",
                    "ready": state.get("ready", False),
                    "restarts": state.get("restartCount", 0),
                    "state": state.get("state", {}),
                    "last_state": state.get("lastState", {}),
                    "resources": container.get("resources", {}),
                    "ports": container.get("ports", []),
                }
            )
    owner = next((o for o in metadata.get("ownerReferences", []) if o.get("controller")), None)
    return {
        "name": metadata["name"],
        "uid": metadata["uid"],
        "namespace": metadata["namespace"],
        "created": metadata.get("creationTimestamp"),
        "deleting": metadata.get("deletionTimestamp"),
        "phase": status.get("phase", "Unknown"),
        "node": spec.get("nodeName", ""),
        "ip": status.get("podIP", ""),
        "runtime": spec.get("runtimeClassName", "default"),
        "service_account": spec.get("serviceAccountName", "default"),
        "owner": {"kind": owner["kind"], "name": owner["name"]} if owner else None,
        "ready": next(
            (c["status"] for c in status.get("conditions", []) if c["type"] == "Ready"), "Unknown"
        ),
        "conditions": status.get("conditions", []),
        "containers": [c["name"] for c in containers],
        "container_details": containers,
    }


class Live:
    def __init__(self, tools: Tools, processes: Processes, directory: Path) -> None:
        from straightjacket_companion.http_capture import HttpCapture

        self.tools, self.processes, self.directory = tools, processes, directory
        self.connections: dict[str, Connection] = {}
        self.connecting = 0
        self.readers = 0
        self.system_namespaces: frozenset[str] | None = None
        self.pending_connections: dict[tuple[str, str], asyncio.Task[Connection]] = {}
        self.cancelled_connections: dict[tuple[str, str], float] = {}
        self.http_capture = HttpCapture(self)

    async def cancel_connection(self, owner: str, attempt: str) -> None:
        now = time.monotonic()
        self.cancelled_connections = {
            key: timestamp
            for key, timestamp in self.cancelled_connections.items()
            if now - timestamp < 120
        }
        key = (owner, attempt)
        if key not in self.cancelled_connections and len(self.cancelled_connections) >= 256:
            raise OperationError("Too many cancelled connection attempts. Wait two minutes.", 429)
        self.cancelled_connections[key] = now
        task = self.pending_connections.get(key)
        if task:
            task.cancel()
            results = await asyncio.gather(task, return_exceptions=True)
            if isinstance(results[0], Connection):
                await self.disconnect(results[0])

    @property
    def environment(self) -> dict[str, str]:
        return dict(self.tools.environment)

    def credential_file(self, context: str) -> Path | None:
        if not re.fullmatch(r"sj-aks-[0-9a-f]{24}", context):
            return None
        path = self.directory / (context[7:] + ".yaml")
        if path.is_symlink() or self.directory.is_symlink():
            raise OperationError("Companion kubeconfig paths must not be symbolic links.", 409)
        if not path.is_file():
            raise OperationError(
                "This workspace's companion credentials are missing. "
                "Reimport through Get clusters.",
                409,
            )
        return path

    def environment_for(self, context: str) -> dict[str, str]:
        path = self.credential_file(context)
        return {**self.environment, **({"KUBECONFIG": str(path)} if path else {})}

    async def contexts(self) -> ContextDiscovery:
        discovery = await discover_contexts(self.tools, self.processes, self.environment)
        managed = [
            "sj-aks-" + path.stem
            for path in self.directory.glob("*.yaml")
            if re.fullmatch(r"[0-9a-f]{24}", path.stem) and not path.is_symlink()
        ]
        if discovery["status"] == "unavailable":
            if not managed:
                return discovery
            return {
                "status": "partial",
                "contexts": managed,
                "error": "The default kubeconfig could not be read; only companion contexts "
                "are listed. " + (discovery["error"] or ""),
            }
        return {
            "status": "available",
            "contexts": list(dict.fromkeys([*discovery["contexts"], *managed])),
            "error": None,
        }

    async def inspect(self, context: str, kubeconfig: Path | None = None) -> dict[str, str]:
        if (
            not context
            or len(context) > 512
            or any(ord(char) < 32 or ord(char) == 127 for char in context)
        ):
            raise OperationError("Choose an available, explicitly linked context.", 409)
        managed = self.credential_file(context) if kubeconfig is None else None
        if kubeconfig is None and managed is None:
            discovery = await self.contexts()
            if discovery["status"] == "unavailable" or context not in discovery["contexts"]:
                raise OperationError(
                    "The linked context is unavailable. "
                    "Refresh contexts or import Azure credentials.",
                    409,
                )
        kubectl = await self.tools.resolve("kubectl")
        output = await self.processes.capture(
            [
                kubectl,
                "--context",
                context,
                "config",
                "view",
                "--minify",
                "-o",
                'jsonpath={.clusters[0].cluster.server}{"\\n"}'
                '{.clusters[0].cluster.insecure-skip-tls-verify}{"\\n"}'
                '{.users[0].user.exec.command}{"\\n"}{.users[0].user.auth-provider.name}',
            ],
            env=(
                {**self.environment, "KUBECONFIG": str(kubeconfig)}
                if kubeconfig
                else self.environment_for(context)
            ),
            timeout=5,
            limit=4096,
        )
        parts = output.decode().split("\n")
        server = parts[0]
        insecure = parts[1] if len(parts) > 1 else ""
        parsed = urlsplit(server)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or insecure.strip() == "true"
            or any(ord(char) < 32 for char in server)
        ):
            raise OperationError(
                "Cluster access requires an HTTPS API server with TLS verification enabled.", 409
            )
        if len(parts) > 2 and parts[2] == "kubelogin":
            await self.tools.resolve("kubelogin")
            await self.tools.resolve("azure")
        if len(parts) > 3 and parts[3] == "azure":
            raise OperationError(
                "This context uses the removed legacy Azure auth provider. "
                "Reimport it through Get clusters to use the managed kubelogin helper.",
                409,
            )
        return {"context": context, "server": server}

    async def base(self, connection: Connection, request_timeout: str = "40s") -> list[str]:
        return [
            await self.tools.resolve("kubectl"),
            "--context",
            connection.context,
            "--server",
            connection.server,
            "--request-timeout=" + request_timeout,
        ]

    async def raw(self, connection: Connection, path: str) -> dict[str, Any]:
        output = await self.processes.capture(
            [*await self.base(connection), "get", "--raw=" + path],
            env=self.environment_for(connection.context),
            timeout=45,
        )
        try:
            value = json.loads(output)
        except json.JSONDecodeError as error:
            raise OperationError("The Kubernetes API returned invalid JSON.") from error
        if not isinstance(value, dict):
            raise OperationError("The Kubernetes API returned an unexpected response.")
        return value

    async def connect(self, owner: str, profile: str, context: str, server: str) -> Connection:
        if len(self.connections) + self.connecting >= 4:
            raise OperationError(
                "Four live connections are already open. Disconnect one first.", 429
            )
        self.connecting += 1
        try:
            async with asyncio.timeout(20):
                return await self._connect(owner, profile, context, server)
        except TimeoutError as error:
            raise OperationError(
                "Kubernetes connection timed out after 20s. Check local authentication/network "
                "access, or use Get clusters to refresh credentials for a recreated cluster.",
                504,
            ) from error
        finally:
            self.connecting -= 1

    async def _connect(self, owner: str, profile: str, context: str, server: str) -> Connection:
        inspected = await self.inspect(context)
        if inspected["server"] != server:
            raise OperationError(
                "The kubeconfig target changed. Inspect and confirm it again.", 409
            )
        connection = Connection(secrets.token_urlsafe(24), owner, profile, context, server, "")
        identity = await self.raw(connection, "/api/v1/namespaces/kube-system")
        connection.cluster_uid = identity["metadata"]["uid"]
        connection.nodes = await self.nodes(connection)
        self.connections[connection.id] = connection
        return connection

    def get(self, identifier: str, owner: str) -> Connection:
        connection = self.connections.get(identifier)
        if connection is None or connection.owner != owner:
            raise OperationError(
                "Live connection not found. Connect the selected workspace again.", 404
            )
        connection.touched = time.monotonic()
        return connection

    async def check_identity(self, connection: Connection) -> None:
        inspected = await self.inspect(connection.context)
        if inspected["server"] != connection.server:
            raise OperationError(
                "The linked context changed. Disconnect and confirm the new target.", 409
            )
        identity = await self.raw(connection, "/api/v1/namespaces/kube-system")
        if identity["metadata"]["uid"] != connection.cluster_uid:
            raise OperationError(
                "The cluster identity changed. Disconnect and confirm the new cluster.", 409
            )

    async def items(
        self, connection: Connection, path: str, **filters: str
    ) -> tuple[list[dict[str, Any]], str]:
        items: list[dict[str, Any]] = []
        continuation = ""
        for _ in range(10):
            query = {**filters, "limit": "200"}
            if continuation:
                query["continue"] = continuation
            page = await self.raw(connection, path + "?" + urlencode(query))
            kind = page.get("kind", "")
            for item in page["items"]:
                if (
                    "kind" not in item
                    and isinstance(kind, str)
                    and kind.endswith("List")
                    and kind != "List"
                ):
                    item = {**item, "kind": kind[:-4]}
                items.append(item)
            metadata = page["metadata"]
            continuation = metadata.get("continue", "")
            if not continuation:
                return items, metadata["resourceVersion"]
        raise OperationError(
            "More than 2,000 resources match. Narrow the namespace or selector.", 413
        )

    async def nodes(self, connection: Connection) -> list[dict[str, Any]]:
        items, _ = await self.items(connection, "/api/v1/nodes")
        return [node_summary(item) for item in items]

    async def pods(self, connection: Connection, namespace: str = "") -> list[dict[str, Any]]:
        if namespace:
            dns_label(namespace, "Namespace")
        path = f"/api/v1/namespaces/{namespace}/pods" if namespace else "/api/v1/pods"
        items, _ = await self.items(connection, path)
        return [self.summarize_pod(item) for item in items]

    def summarize_pod(self, value: dict[str, Any]) -> dict[str, Any]:
        result = pod_summary(value)
        result["guest_eligible"] = bool(
            self.system_namespaces is not None
            and result["namespace"] not in self.system_namespaces
            and result["runtime"] == "gvisor"
            and result["phase"] == "Running"
            and result["node"]
            and not result["deleting"]
            and not any(value["spec"].get(flag) for flag in ("hostNetwork", "hostPID", "hostIPC"))
        )
        return result

    async def pod(
        self, connection: Connection, namespace: str, name: str, uid: str
    ) -> dict[str, Any]:
        StreamInput(source="logs", namespace=namespace, pod=name, pod_uid=uid, container="validate")
        await self.check_identity(connection)
        value = await self.raw(connection, f"/api/v1/namespaces/{namespace}/pods/{name}")
        if value["metadata"]["uid"] != uid:
            raise OperationError("This Pod was replaced. Refresh the resource list.", 409)
        return self.summarize_pod(value)

    async def pod_logs(
        self,
        connection: Connection,
        namespace: str,
        name: str,
        uid: str,
        container: str,
        previous: bool,
    ) -> dict[str, Any]:
        value = await self.pod(connection, namespace, name, uid)
        if container not in value["containers"]:
            raise OperationError("The selected container is no longer present.", 409)
        arguments = [
            "-n",
            namespace,
            "logs",
            name,
            "-c",
            container,
            "--timestamps=true",
            "--tail=200",
            "--limit-bytes=262144",
        ]
        if previous:
            arguments.append("--previous=true")
        output = await self.processes.capture(
            [*await self.base(connection), *arguments],
            env=self.environment_for(connection.context),
            limit=300_000,
        )
        return {
            "text": output.decode("utf-8", errors="replace"),
            "namespace": namespace,
            "pod": name,
            "uid": uid,
            "container": container,
            "previous": previous,
            "tail": 200,
            "limit_bytes": 262_144,
        }

    async def start(self, connection: Connection, value: StreamInput) -> Stream:
        async with connection.control:
            if self.connections.get(connection.id) is not connection:
                raise OperationError("This connection was closed. Connect it again.", 409)
            return await self._start(connection, value)

    async def _start(self, connection: Connection, value: StreamInput) -> Stream:
        await self.check_identity(connection)
        if value.source in ("http", "packets") and not value.acknowledge_network_payloads:
            raise OperationError(
                "Acknowledge sensitive controller payloads before subscribing.", 409
            )
        capture_plan = None
        if value.source == "capture":
            if not value.acknowledge_full_capture:
                raise OperationError(
                    "Review and confirm sensitive local capture and routing changes first.", 409
                )
            capture_plan = self.http_capture.take(connection, value)
        if value.source == "gvisor" and not value.acknowledge_guest_capture:
            raise OperationError("Confirm the privileged, sandbox-wide guest capture first.", 409)
        if value.source in ("flows", "inspection"):
            if not value.acknowledge_loopback:
                raise OperationError(
                    "Confirm the temporary loopback Relay tunnel first. "
                    "Other OS users may reach it, just as they can reach this localhost app.",
                    409,
                )
            await self.tools.resolve("hubble")
        if value.source == "logs":
            pods = await self.pods(connection, value.namespace)
            if not any(
                p["name"] == value.pod
                and p["uid"] == value.pod_uid
                and value.container in p["containers"]
                for p in pods
            ):
                raise OperationError(
                    "The Pod instance or container changed. Reload the Pod list.", 409
                )
        await self._stop_stream(connection)
        if connection.stream:
            connection.stream.history.discard()
        stream = Stream(
            secrets.token_urlsafe(24), connection, value, self.recipe(connection, value)
        )
        stream.capture_control = capture_plan
        connection.stream = stream
        stream.task = asyncio.create_task(self._run(stream))
        stream.task.add_done_callback(lambda task: self._finished(stream, task))
        return stream

    @staticmethod
    def _finished(stream: Stream, task: asyncio.Task[None]) -> None:
        if not task.cancelled() and (error := task.exception()) is not None:
            LOGGER.error("Unexpected live source failure", exc_info=error)
            stream.status("error", "Unexpected live source failure. Check the companion terminal.")

    async def stop_stream(self, connection: Connection) -> None:
        async with connection.control:
            await self._stop_stream(connection)

    async def _stop_stream(self, connection: Connection) -> None:
        if stream := connection.stream:
            if stream.task and not stream.task.done():
                stream.task.cancel()
                await asyncio.gather(stream.task, return_exceptions=True)
            if stream.cleanup_error:
                stream.status("error", stream.cleanup_error)
            elif stream.selection.source in ("network", "dns", "http", "packets"):
                stream.status(
                    "stopped",
                    "Viewer unsubscribed. Independent collection and other consumers continue.",
                )
            else:
                stream.status("stopped", "Stopped. No source process is running.")

    async def disconnect(self, connection: Connection) -> None:
        async with connection.control:
            await self._stop_stream(connection)
            cleanup_error = connection.stream.cleanup_error if connection.stream else None
            if connection.stream:
                connection.stream.history.discard()
            self.connections.pop(connection.id, None)
            if cleanup_error:
                raise OperationError(cleanup_error)

    async def close(self) -> None:
        pending = tuple(self.pending_connections.values())
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        results = await asyncio.gather(
            *(self.disconnect(c) for c in tuple(self.connections.values())),
            return_exceptions=True,
        )
        for result in results:
            if isinstance(result, OperationError):
                LOGGER.error("Connection cleanup needs attention: %s", result.detail)
            elif isinstance(result, BaseException):
                raise result

    async def reap(self) -> None:
        now = time.monotonic()
        for connection in tuple(self.connections.values()):
            if now - connection.touched > 120:
                try:
                    await self.disconnect(connection)
                except OperationError as error:
                    LOGGER.error("Expired connection cleanup needs attention: %s", error.detail)
            elif (
                (stream := connection.stream)
                and not stream.readers
                and now - stream.last_reader > 20
            ):
                await self.stop_stream(connection)

    async def _run(self, stream: Stream) -> None:
        try:
            async with asyncio.timeout(1800):
                source = stream.selection.source
                if source == "gvisor":
                    from straightjacket_companion.guest import GuestMonitor

                    await GuestMonitor(self).run(stream)
                elif source == "gvisor-runtime":
                    from straightjacket_companion.runtime_logs import RuntimeMonitor

                    await RuntimeMonitor(self).run(stream)
                elif source == "capture":
                    await self.http_capture.run(stream)
                elif source in ("network", "dns", "http", "packets"):
                    from straightjacket_companion.network_streams import run

                    await run(self, stream)
                elif source in ("flows", "inspection"):
                    await self._flows(stream)
                elif source in ("tetragon", "admission", "logs"):
                    await self._logs(stream)
                elif source == "metrics":
                    await self._metrics(stream)
                elif source == "kyverno":
                    tasks = [
                        asyncio.create_task(self._watch(stream, path, self._policy))
                        for path in KYVERNO_APIS
                    ]
                    try:
                        await asyncio.gather(*tasks)
                    finally:
                        for task in tasks:
                            if not task.cancelling():
                                task.cancel()
                        await asyncio.gather(*tasks, return_exceptions=True)
                else:
                    namespace = stream.selection.namespace
                    path = (
                        "/api/v1/nodes"
                        if source == "nodes"
                        else (
                            f"/api/v1/namespaces/{namespace}/events"
                            if namespace
                            else "/api/v1/events"
                        )
                    )
                    await self._watch(
                        stream, path, self._node if source == "nodes" else self._event
                    )
        except OperationError as error:
            stream.status("error", error.detail)
        except TimeoutError:
            stream.status("stopped", "The 30-minute stream lease ended. Start again to continue.")

    async def _watch(
        self,
        stream: Stream,
        path: str,
        handler: Callable[[Stream, str, dict[str, Any]], Awaitable[None]],
        **filters: str,
    ) -> None:
        version = ""
        failures = 0
        while True:
            try:
                if not version:
                    items, version = await self.items(stream.connection, path, **filters)
                    for item in items:
                        await handler(stream, "ADDED", item)
                    stream.status("streaming", "Connected. Waiting for changes is normal.")
                query = {
                    **filters,
                    "watch": "true",
                    "resourceVersion": version,
                    "allowWatchBookmarks": "true",
                    "timeoutSeconds": "30",
                }
                async for line in self.processes.lines(
                    [
                        *await self.base(stream.connection),
                        "get",
                        "--raw=" + path + "?" + urlencode(query),
                    ],
                    env=self.environment_for(stream.connection.context),
                    timeout=45,
                ):
                    if line is None:
                        stream.history.oversized += 1
                        raise OperationError(
                            "A watch record exceeded 64 KiB. Narrow the selection.", 413
                        )
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError as error:
                        stream.history.invalid += 1
                        raise OperationError(
                            "Kubernetes returned a malformed watch record."
                        ) from error
                    if not isinstance(event, dict) or not isinstance(event.get("object"), dict):
                        stream.history.invalid += 1
                        raise OperationError("Kubernetes returned a malformed watch object.")
                    item = event.get("object", {})
                    if event.get("type") == "ERROR":
                        if item.get("code") == 410:
                            version = ""
                            stream.emit(
                                "gap", "Watch history expired; rebuilding the current snapshot.", {}
                            )
                            break
                        raise OperationError(
                            str(item.get("message", "The API watch failed."))[:1000]
                        )
                    version = item.get("metadata", {}).get("resourceVersion", version)
                    if event.get("type") != "BOOKMARK":
                        await handler(stream, event["type"], item)
                    stream.status("streaming", "Connected. Waiting for changes is normal.")
                failures = 0
                await asyncio.sleep(0.25)
            except OperationError as error:
                failures += 1
                if failures >= 4 or error.status in (409, 413, 429):
                    raise
                stream.status("reconnecting", error.detail + " Retrying the pinned target.")
                await asyncio.sleep(min(2**failures, 8))

    @staticmethod
    async def _node(stream: Stream, action: str, value: dict[str, Any]) -> None:
        node = node_summary(value)
        current = {item["uid"]: item for item in stream.connection.nodes}
        if action == "DELETED":
            current.pop(node["uid"], None)
        else:
            current[node["uid"]] = node
        stream.connection.nodes = list(current.values())
        stream.emit(
            "node", f"{action}: {node['name']} · {node['pool']} · Ready={node['ready']}", node
        )

    @staticmethod
    async def _policy(stream: Stream, action: str, value: dict[str, Any]) -> None:
        metadata = value["metadata"]
        spec = value.get("spec", {})
        details = {
            "action": action,
            "kind": value["kind"],
            "name": metadata["name"],
            "uid": metadata["uid"],
            "generation": metadata.get("generation"),
            "status": value.get("status", {}),
            "validation_actions": spec.get("validationActions", []),
            "policy_name": spec.get("policyName"),
        }
        stream.emit("policy", f"{action}: {value['kind']} / {metadata['name']}", details)

    @staticmethod
    async def _event(stream: Stream, action: str, value: dict[str, Any]) -> None:
        involved = value.get("involvedObject", {})
        details = {
            "action": action,
            "reason": value.get("reason"),
            "type": value.get("type"),
            "count": value.get("count"),
            "first_timestamp": value.get("firstTimestamp"),
            "last_timestamp": value.get("lastTimestamp"),
            "event_time": value.get("eventTime"),
            "message": value.get("message", "")[:4000],
            "object": {"kind": involved.get("kind"), "name": involved.get("name")},
            "namespace": value["metadata"].get("namespace", ""),
        }
        stream.emit(
            "event",
            f"{details['reason']}: {details['message']}",
            details,
            namespace=details["namespace"],
        )

    def flow_arguments(self, connection: Connection, value: StreamInput) -> list[str]:
        args = [
            "--config=/dev/null",
            "observe",
            "--port-forward",
            "--port-forward-port=0",
            "--kube-context",
            connection.context,
            "--follow",
            "--last=20",
            "--output=json",
        ]
        if value.namespace:
            args.extend(["--namespace", value.namespace])
        if value.pod:
            args.extend(["--pod", value.namespace + "/" + value.pod])
        if value.verdict:
            args.extend(["--verdict", value.verdict])
        if value.source == "inspection":
            args.extend(["--protocol", "http"])
        return args

    async def _flows(self, stream: Stream) -> None:
        hubble = await self.tools.resolve("hubble")
        failures = 0
        while True:
            try:
                await self.check_identity(stream.connection)
                stream.status(
                    "starting",
                    "Opening an ephemeral, context-qualified Hubble Relay tunnel."
                    + (
                        " Waiting for HTTP inspection events; generate an allowed HTTPS request."
                        if stream.selection.source == "inspection"
                        else ""
                    ),
                )
                async for line in self.processes.lines(
                    [hubble, *self.flow_arguments(stream.connection, stream.selection)],
                    env=self.environment_for(stream.connection.context),
                ):
                    if line is None:
                        stream.history.oversized += 1
                        continue
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        stream.history.invalid += 1
                        continue
                    if not isinstance(event, dict):
                        stream.history.invalid += 1
                        continue
                    if loss := event.get("lost_events"):
                        stream.emit("upstream-loss", "Hubble reported lost events.", loss)
                    elif node := event.get("node_status"):
                        stream.emit("coverage", "Hubble node coverage changed.", node)
                    elif flow := event.get("flow"):
                        if not isinstance(flow, dict):
                            stream.history.invalid += 1
                            stream.changed.set()
                            continue
                        source, destination = flow.get("source", {}), flow.get("destination", {})
                        if not isinstance(source, dict) or not isinstance(destination, dict):
                            stream.history.invalid += 1
                            stream.changed.set()
                            continue

                        def peer(item: dict[str, Any]) -> dict[str, Any]:
                            return {
                                key: item[key]
                                for key in ("namespace", "pod_name", "identity")
                                if key in item
                            }

                        details = {
                            "time": flow.get("time", event.get("time")),
                            "node": flow.get("node_name", event.get("node_name")),
                            "uuid": flow.get("uuid"),
                            "verdict": flow.get("verdict"),
                            "drop_reason": flow.get("drop_reason_desc"),
                            "source": peer(source),
                            "destination": peer(destination),
                            "ip": flow.get("IP", {}),
                            "transport": flow.get("l4", {}),
                            "direction": flow.get("traffic_direction"),
                        }
                        if stream.selection.source == "inspection":
                            try:
                                http = inspection_metadata(flow)
                            except ValueError:
                                stream.history.invalid += 1
                                stream.changed.set()
                                continue
                            details["http"] = http
                            summary = (
                                f"{http['event_type']} {http['method'] or '?'} "
                                f"{http['scheme'] + '://' if http['scheme'] else ''}"
                                f"{http['host'] or '[host unavailable]'}"
                                + (f" · {http['status_code']}" if http["status_code"] else "")
                                + (f" · {http['protocol']}" if http["protocol"] else "")
                                + (
                                    f" · {http['latency_ms']:g} ms"
                                    if http["latency_ms"] is not None
                                    else ""
                                )
                                + f" · {details['verdict']}"
                            )
                            stream.emit("http-inspection", summary, details)
                        else:
                            stream.emit(
                                "flow",
                                f"{details['verdict']}: "
                                f"{source.get('namespace', '')}/{source.get('pod_name', '?')} -> "
                                f"{destination.get('namespace', '')}/"
                                f"{destination.get('pod_name', '?')}",
                                details,
                            )
                    stream.status(
                        "streaming",
                        (
                            "Receiving HTTP inspection metadata. Generate an allowed HTTPS request "
                            "to see new events. Scheme is source-reported, "
                            "not TLS handshake proof. "
                            if stream.selection.source == "inspection"
                            else "Receiving Hubble metadata. "
                        )
                        + "HTTP headers, full URLs and payloads are not retained.",
                    )
                    failures = 0
                raise OperationError(
                    "Hubble closed its stream; events during reconnect may be unavailable."
                )
            except OperationError as error:
                failures += 1
                if failures >= 4 or error.status in (408, 409, 429):
                    raise
                stream.status("reconnecting", error.detail)
                stream.emit(
                    "gap", "Hubble reconnect: gaps or duplicate recent flows are possible.", {}
                )
                await asyncio.sleep(min(2**failures, 8))

    async def _logs(self, stream: Stream) -> None:
        value = stream.selection
        namespace = (
            value.namespace
            if value.source == "logs"
            else ("kyverno" if value.source == "admission" else "kube-system")
        )
        selector = (
            {"fieldSelector": "metadata.name=" + value.pod}
            if value.source == "logs"
            else {
                "labelSelector": "app.kubernetes.io/component=admission-controller"
                if value.source == "admission"
                else "app.kubernetes.io/name=tetragon"
            }
        )
        tasks: dict[str, tuple[int, asyncio.Task[None]]] = {}

        async def pod_changed(_stream: Stream, action: str, pod: dict[str, Any]) -> None:
            uid, name = pod["metadata"]["uid"], pod["metadata"]["name"]
            if value.source == "logs" and uid != value.pod_uid:
                raise OperationError(
                    "The selected Pod was replaced. Reload Pods and select its new instance.", 409
                )
            container = (
                value.container
                if value.source == "logs"
                else (
                    "export-stdout"
                    if value.source == "tetragon"
                    else pod["spec"]["containers"][0]["name"]
                )
            )
            all_statuses = [
                *pod.get("status", {}).get("containerStatuses", []),
                *pod.get("status", {}).get("initContainerStatuses", []),
                *pod.get("status", {}).get("ephemeralContainerStatuses", []),
            ]
            status = next(
                (c for c in all_statuses if c["name"] == container),
                None,
            )
            running = (
                action != "DELETED" and status is not None and "running" in status.get("state", {})
            )
            restarts = status["restartCount"] if status else -1
            previous = tasks.get(uid)
            if previous and (not running or previous[0] != restarts):
                previous[1].cancel()
                await asyncio.gather(previous[1], return_exceptions=True)
                del tasks[uid]
                stream.emit(
                    "gap", f"{name}/{container} changed; previous output may be unavailable.", {}
                )
            if not running:
                if action == "DELETED":
                    stream.coverage.pop(name, None)
                else:
                    stream.coverage[name] = "waiting"
            elif uid not in tasks:
                if len(tasks) >= 10:
                    raise OperationError(
                        "More than ten log producers match. Narrow the source.", 413
                    )
                task = asyncio.create_task(
                    self._follow_log(stream, namespace, name, container, uid)
                )
                tasks[uid] = (restarts, task)
                stream.coverage[name] = "following"
            stream.changed.set()

        watcher = asyncio.create_task(
            self._watch(stream, f"/api/v1/namespaces/{namespace}/pods", pod_changed, **selector)
        )
        try:
            while not watcher.done():
                for _, task in tuple(tasks.values()):
                    if task.done():
                        await task
                await asyncio.sleep(0.25)
            await watcher
        finally:
            if not watcher.cancelling():
                watcher.cancel()
            for _, task in tasks.values():
                if not task.cancelling():
                    task.cancel()
            await asyncio.gather(
                watcher, *(task for _, task in tasks.values()), return_exceptions=True
            )

    async def _follow_log(
        self, stream: Stream, namespace: str, pod: str, container: str, pod_uid: str
    ) -> None:
        cursor = ""
        failures = 0
        while True:
            args = ["-n", namespace, "logs", pod, "-c", container, "--follow", "--timestamps=true"]
            args.append("--since-time=" + cursor if cursor else "--tail=20")
            try:
                async for line in self.processes.lines(
                    [*await self.base(stream.connection, request_timeout="0"), *args],
                    env=self.environment_for(stream.connection.context),
                ):
                    if line is None:
                        stream.history.oversized += 1
                        continue
                    timestamp, _, payload = line.partition(b" ")
                    if re.fullmatch(rb"\d{4}-\d\d-\d\dT[0-9:.]+Z", timestamp):
                        cursor = timestamp.decode()
                    else:
                        payload = line
                    if stream.selection.source == "tetragon":
                        try:
                            event = json.loads(payload)
                        except json.JSONDecodeError:
                            stream.history.invalid += 1
                            continue
                        if not isinstance(event, dict):
                            stream.history.invalid += 1
                            continue
                        if "rate_limit_info" in event:
                            stream.emit(
                                "upstream-loss",
                                "Tetragon reported export rate limiting.",
                                event["rate_limit_info"],
                            )
                            continue
                        key = next((key for key in event if key.startswith("process_")), "")
                        process = event.get(key, {}).get("process", {})
                        target = process.get("pod", {})
                        selection = stream.selection
                        if selection.namespace and target.get("namespace") != selection.namespace:
                            continue
                        if selection.pod and target.get("name") != selection.pod:
                            continue
                        details = {
                            "event": key or "unknown",
                            "time": event.get("time"),
                            "node": event.get("node_name"),
                            "binary": process.get("binary"),
                            "pid": process.get("pid"),
                            "namespace": target.get("namespace"),
                            "pod": target.get("name"),
                        }
                        probe = event.get("process_kprobe")
                        if (
                            isinstance(probe, dict)
                            and probe.get("policy_name") == "sj-host-canaries-v1"
                        ):
                            arguments = probe.get("args")
                            file = (
                                arguments[0].get("file_arg")
                                if (
                                    isinstance(arguments, list)
                                    and arguments
                                    and isinstance(arguments[0], dict)
                                )
                                else None
                            )
                            canary = file.get("path") if isinstance(file, dict) else None
                            if not isinstance(canary, str) or not canary.startswith("/"):
                                stream.history.invalid += 1
                                continue
                            details.update(
                                policy=probe["policy_name"],
                                path=canary,
                                operation="open",
                                exporter_pod_uid=pod_uid,
                            )
                            stream.emit(
                                "host_canary_access", f"Host canary opened: {canary}", details
                            )
                        else:
                            stream.emit(
                                "host-event",
                                f"{details['event']}: {details['binary']} · "
                                f"{details['namespace']}/{details['pod']}",
                                details,
                            )
                    else:
                        text = payload.decode("utf-8", errors="replace")
                        stream.emit(
                            "log",
                            text,
                            {"timestamp": cursor, "pod": pod, "container": container},
                            namespace=namespace,
                        )
                    failures = 0
                    stream.status("streaming", "Following the selected log producers.")
                raise OperationError(f"{pod}/{container} closed its log stream.")
            except OperationError as error:
                failures += 1
                if failures >= 4 or error.status in (408, 429):
                    raise
                stream.status("reconnecting", error.detail)
                stream.emit(
                    "gap",
                    f"Reconnecting {pod}/{container}; boundary duplicates or gaps are possible.",
                    {},
                )
                await asyncio.sleep(min(2**failures, 8))

    async def _metrics(self, stream: Stream) -> None:
        while True:
            result = await self.raw(stream.connection, "/apis/metrics.k8s.io/v1beta1/nodes")
            for item in result["items"]:
                details = {
                    "name": item["metadata"]["name"],
                    "timestamp": item["timestamp"],
                    "window": item["window"],
                    "usage": item["usage"],
                }
                stream.emit(
                    "metric",
                    f"{details['name']}: CPU {details['usage'].get('cpu')} · "
                    f"memory {details['usage'].get('memory')}",
                    details,
                )
            stream.status(
                "streaming",
                "Node metrics are sampled every five seconds; they are not historical monitoring.",
            )
            await asyncio.sleep(5)

    def kubectl_recipe(self, connection: Connection, arguments: list[str]) -> str:
        command = self.tools.recipe(
            "kubectl", ["--context", connection.context, "--server", connection.server, *arguments]
        )
        path = self.credential_file(connection.context)
        return (shlex.join(["env", "KUBECONFIG=" + str(path)]) + " " if path else "") + command

    def recipe(self, connection: Connection, value: StreamInput) -> str:
        if value.source in ("gvisor", "gvisor-runtime"):
            arguments = [
                "mise",
                "run",
                "telemetry",
                "--",
                "--context",
                connection.context,
                "--server",
                connection.server,
                "--namespace",
                value.namespace,
                "--pod",
                value.pod,
                "--pod-uid",
                value.pod_uid,
                "--source",
                "runtime" if value.source == "gvisor-runtime" else "activity",
            ]
            if path := self.credential_file(connection.context):
                arguments += ["--kubeconfig", str(path)]
            return (
                "# Run from the repository root. "
                "Guest subscribers share the installed capture policy.\n" + shlex.join(arguments)
            )
        if value.source in ("network", "dns", "http", "packets"):
            return shlex.join(
                [
                    "mise",
                    "run",
                    "network-telemetry",
                    "--",
                    "follow",
                    "--cluster-uid",
                    connection.cluster_uid,
                    "--source",
                    value.source,
                    *(["--namespace", value.namespace] if value.namespace else []),
                    *(["--pod-uid", value.pod_uid] if value.pod_uid else []),
                ]
            )
        if value.source == "capture":
            return ""
        args = ["--context", connection.context, "--server", connection.server]
        if value.source in ("flows", "inspection"):
            command = self.tools.recipe("hubble", self.flow_arguments(connection, value))
        else:
            if value.source in ("tetragon", "admission"):
                namespace = "kube-system" if value.source == "tetragon" else "kyverno"
                label = (
                    "app.kubernetes.io/name=tetragon"
                    if value.source == "tetragon"
                    else "app.kubernetes.io/component=admission-controller"
                )
                args.extend(
                    [
                        "-n",
                        namespace,
                        "logs",
                        "-l",
                        label,
                        "--tail=20",
                        "--follow",
                        "--max-log-requests=10",
                    ]
                )
                if value.source == "tetragon":
                    args.extend(["-c", "export-stdout"])
            elif value.source == "logs":
                args.extend(
                    [
                        "-n",
                        value.namespace,
                        "logs",
                        value.pod,
                        "-c",
                        value.container,
                        "--tail=20",
                        "--follow",
                    ]
                )
            elif value.source == "kyverno":
                args.extend(
                    [
                        "get",
                        "mutatingpolicies.policies.kyverno.io,validatingpolicies.policies.kyverno.io,generatingpolicies.policies.kyverno.io,validatingadmissionpolicies,validatingadmissionpolicybindings",
                        "-o",
                        "json",
                    ]
                )
            elif value.source == "metrics":
                args.extend(["top", "nodes"])
            elif value.source == "nodes":
                args.extend(["get", "nodes", "-L", "agentpool", "--watch"])
            else:
                args.extend(["get", "events"])
                args.extend(["-n", value.namespace] if value.namespace else ["-A"])
                args.extend(["--watch", "--output-watch-events", "-o", "json"])
            command = self.tools.recipe("kubectl", args)
            if value.source == "tetragon":
                tetra = ["getevents", "-o", "compact"]
                if value.namespace:
                    tetra.extend(["--namespace", value.namespace])
                if value.pod:
                    tetra.extend(["--pod", "^" + re.escape(value.pod) + "$"])
                command += " |\n" + self.tools.recipe("tetra", tetra)
        path = self.credential_file(connection.context)
        result = (shlex.join(["env", "KUBECONFIG=" + str(path)]) + " " if path else "") + command
        if value.source == "inspection":
            return (
                "# Raw Hubble HTTP events may expose URLs/headers omitted by the companion.\n"
                "# Source-reported HTTPS is not a certificate/handshake audit.\n" + result
            )
        return (
            "# Snapshot of all five kinds; the viewer watches each API separately.\n" + result
            if value.source == "kyverno"
            else (
                "# Raw source; companion record-detail and severity filters are not applied here.\n"
                + result
                if value.minimum_severity != "trace" or value.detail == "summary"
                else result
            )
        )

    def claim_reader(self, stream: Stream) -> Callable[[], None]:
        if stream.readers >= 4 or self.readers >= 16:
            raise OperationError("The live viewer connection limit was reached.", 429)
        stream.readers += 1
        self.readers += 1
        closed = False

        def release() -> None:
            nonlocal closed
            if not closed:
                closed = True
                stream.readers -= 1
                self.readers -= 1
                stream.last_reader = time.monotonic()

        return release

    async def events(
        self, stream: Stream, after: int, release: Callable[[], None] | None = None
    ) -> AsyncIterator[bytes]:
        if after > stream.history.sequence:
            raise OperationError("The replay cursor belongs to a different stream.", 409)
        release = release or self.claim_reader(stream)
        try:
            while True:
                stream.connection.touched = time.monotonic()
                stream.changed.clear()
                batch, skipped = stream.history.batch(after)
                if skipped:
                    yield (
                        b"event: gap\ndata: " + json.dumps({"skipped": skipped}).encode() + b"\n\n"
                    )
                    if not batch:
                        after = stream.history.sequence
                for sequence, value in batch:
                    yield b"id: " + str(sequence).encode() + b"\ndata: " + value + b"\n\n"
                    after = sequence
                yield (
                    b"event: state\ndata: "
                    + json.dumps(stream.snapshot(), separators=(",", ":")).encode()
                    + b"\n\n"
                )
                if stream.state in ("error", "stopped") and after >= stream.history.sequence:
                    break
                if batch:
                    await asyncio.sleep(0.1)
                else:
                    try:
                        await asyncio.wait_for(stream.changed.wait(), 10)
                    except TimeoutError:
                        pass
        finally:
            release()
