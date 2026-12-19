"""Reader-side selectors. Workload membership does not prove which container sent traffic."""

import argparse
import re
from dataclasses import dataclass
from typing import Any

from .client import validate_target

HTTP_TOPIC = "sj.http.v1"
SIGNALS_TOPIC = "sj.signals.v1"
SIGNALS = (
    "http",
    "network",
    "dns",
    "packets",
    "activity",
    "runtime",
    "application",
    "tetragon",
    "admission",
    "events",
    "metrics",
)


def container_id(value: Any) -> str | None:
    if isinstance(value, str):
        raw = value.removeprefix("containerd://")
        if re.fullmatch("[0-9a-f]{64}", raw):
            return raw
    return None


def signal_name(frame: dict[str, Any]) -> str:
    if (
        not isinstance(frame, dict)
        or type(frame.get("schema_version")) is not int
        or frame["schema_version"] != 1
    ):
        raise ValueError("Unsupported signal schema.")
    if isinstance(frame.get("source"), dict) and "exchange_id" in frame:
        return "http"
    name = frame.get("signal")
    if (
        not isinstance(name, str)
        or name not in SIGNALS[1:]
        or not isinstance(frame.get("source"), dict)
    ):
        raise ValueError("Unknown signal or missing source binding.")
    return name


def identities(frame: dict[str, Any]) -> list[dict[str, Any]]:
    """Project identifiers and sandbox membership without any event payload."""
    source = frame["source"]
    fields = (
        "namespace",
        "pod",
        "pod_uid",
        "node",
        "node_uid",
        "sandbox_id",
        "container",
        "container_id",
        "containers",
        "scope",
        "side",
    )
    return [
        {
            "cluster_uid": source["cluster_uid"],
            **{field: item[field] for field in fields if field in item},
            **({"scope": "sandbox"} if "exchange_id" in frame else {}),
        }
        for item in frame.get("targets", [source])
    ]


def coverage(frame: dict[str, Any]) -> dict[str, Any]:
    """Surface source gaps and counters even when the reader does not request raw data."""
    event = frame.get("event", {})
    if not isinstance(event, dict):
        raise ValueError("Invalid signal event.")
    if frame.get("signal") in ("network", "dns", "packets"):
        event = event.get("event", event)
    elif frame.get("signal") in ("runtime", "activity"):
        event = event.get("message", event)
    if event.get("kind") not in (
        "coverage",
        "gap",
        "error",
        "health",
        "reconnect",
        "upstream-loss",
        "collector-loss",
        "control-error",
        "replay-loss",
    ):
        return {}
    counters = (
        "count",
        "first",
        "last",
        "dropped",
        "kernel_socket_drops",
        "collector_dropped",
        "truncated_packets",
        "through_sequence",
        "upstream_dropped_total",
    )
    return {
        "kind": event["kind"],
        **{key: str(event[key]) for key in counters if type(event.get(key)) is int},
    }


@dataclass(frozen=True)
class Selector:
    """AND across constraints on the same endpoint. Empty selects every record."""

    signals: tuple[str, ...] = ()
    scheme: str | None = None
    cluster_uid: str | None = None
    namespace: str | None = None
    workload: str | None = None
    pod_uid: str | None = None
    sandbox_id: str | None = None
    container: str | None = None
    container_id: str | None = None
    include_sandbox: bool = False

    def __post_init__(self) -> None:
        if not all(name in SIGNALS for name in self.signals):
            raise ValueError("Unknown signal selector.")
        if self.scheme is not None and (
            self.scheme not in ("http", "https") or (self.signals and "http" not in self.signals)
        ):
            raise ValueError("Scheme requires the HTTP signal and http or https.")
        namespace, pod = self.namespace, "pod"
        if self.workload is not None:
            ns, _, pod = self.workload.partition("/")
            if not ns or not pod or (namespace is not None and ns != namespace):
                raise ValueError("Use a matching namespace and workload NAMESPACE/POD.")
            namespace = ns
        validate_target(
            "default" if namespace is None else namespace,
            pod,
            "uid" if self.pod_uid is None else self.pod_uid,
        )
        if self.cluster_uid is not None and not re.fullmatch(
            r"[a-zA-Z0-9][a-zA-Z0-9-]{0,99}", self.cluster_uid
        ):
            raise ValueError("Expected an exact cluster UID.")
        if self.sandbox_id is not None and not re.fullmatch("[0-9a-f]{64}", self.sandbox_id):
            raise ValueError("Use the full 64-character gVisor sandbox ID.")
        if self.container_id is not None and container_id(self.container_id) is None:
            raise ValueError("Use the full containerd container ID.")
        if self.container is not None and (
            not self.workload
            or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", self.container)
        ):
            raise ValueError("A container name requires --workload NAMESPACE/POD.")
        if self.include_sandbox and not (self.container or self.container_id):
            raise ValueError("--include-sandbox requires a container selector.")

    def matches(self, frame: dict[str, Any]) -> bool:
        name = signal_name(frame)
        if self.signals and name not in self.signals:
            return False
        if self.scheme and (name != "http" or frame.get("scheme") != self.scheme):
            return False
        source = frame["source"]
        if self.cluster_uid is not None and source.get("cluster_uid") != self.cluster_uid:
            return False
        if not any(
            (
                self.namespace,
                self.workload,
                self.pod_uid,
                self.sandbox_id,
                self.container,
                self.container_id,
            )
        ):
            return True
        targets = frame.get("targets", [source])
        if not isinstance(targets, list):
            raise ValueError("Invalid signal targets.")
        return any(isinstance(item, dict) and self._target(item, name) for item in targets)

    def _target(self, item: dict[str, Any], signal: str) -> bool:
        if self.namespace and item.get("namespace") != self.namespace:
            return False
        if self.workload and (item.get("namespace"), item.get("pod")) != tuple(
            self.workload.split("/")
        ):
            return False
        if self.pod_uid and item.get("pod_uid") != self.pod_uid:
            return False
        if self.sandbox_id and item.get("sandbox_id") != self.sandbox_id:
            return False
        if not self.container and not self.container_id:
            return True
        wanted = container_id(self.container_id)
        if signal in ("application", "activity") and item.get("scope") == "container":
            actual = container_id(item.get("container_id"))
            return bool(
                actual
                and (not wanted or wanted == actual)
                and (not self.container or self.container == item.get("container"))
            )
        if not self.include_sandbox or not item.get("sandbox_id"):
            return False
        members = item.get("containers")
        return isinstance(members, dict) and any(
            (not self.container or member == self.container)
            and container_id(identifier) is not None
            and (not wanted or container_id(identifier) == wanted)
            for member, identifier in members.items()
        )

    @classmethod
    def arguments(cls, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--all", action="store_true", help="All records (default)")
        parser.add_argument("--signal", choices=SIGNALS, action="append", help="Repeat for a union")
        parser.add_argument(
            "--scheme", choices=("http", "https"), help="Filter web exchanges by downstream scheme"
        )
        parser.add_argument("--cluster-uid")
        parser.add_argument("--namespace")
        parser.add_argument("--workload", metavar="NAMESPACE/POD")
        parser.add_argument("--pod-uid", help="Pin a particular Pod incarnation")
        parser.add_argument("--sandbox-id", "--gvisor", help="Full gVisor sandbox ID")
        parser.add_argument("--container", help="Container name within --workload")
        parser.add_argument("--container-id", help="Full containerd ID")
        parser.add_argument(
            "--include-sandbox",
            action="store_true",
            help="Also include shared sandbox signals for this container",
        )

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> "Selector":
        selected = cls(
            signals=tuple(args.signal or ()),
            scheme=args.scheme,
            cluster_uid=args.cluster_uid,
            namespace=args.namespace,
            workload=args.workload,
            pod_uid=args.pod_uid,
            sandbox_id=args.sandbox_id,
            container=args.container,
            container_id=args.container_id,
            include_sandbox=args.include_sandbox,
        )
        if args.all and selected != cls(cluster_uid=args.cluster_uid):
            raise ValueError("--all cannot be combined with filters.")
        return selected
