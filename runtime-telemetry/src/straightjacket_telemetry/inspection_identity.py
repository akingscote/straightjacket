"""Publish private node-local gVisor identity metadata, never payloads or CRI manifests."""

import ipaddress
import json
import logging
import os
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from . import node
from .packet import CRICTL
from .wire import TelemetryError, target

DIRECTORY = Path("/host/run/straightjacket-inspection")
ID = re.compile(r"[a-f0-9]{64}")


def inventory(
    previous: dict[str, dict[str, Any]], excluded: frozenset[str]
) -> dict[str, dict[str, Any]]:
    if not excluded:
        raise ValueError("Missing platform namespace exclusions.")
    running = json.loads(node.host_command([*CRICTL, "ps", "-o", "json"]))["containers"]
    if not isinstance(running, list) or len(running) > 4096:
        raise ValueError("Invalid or over-budget CRI inventory.")
    by_sandbox: dict[str, dict[str, Any]] = {}
    for container in running:
        labels = container["labels"]
        namespace = labels["io.kubernetes.pod.namespace"]
        if namespace in excluded or container["state"] != "CONTAINER_RUNNING":
            continue
        pod, uid = labels["io.kubernetes.pod.name"], labels["io.kubernetes.pod.uid"]
        name = container["metadata"]["name"]
        sandbox, cid = container["podSandboxId"], container["id"]
        target({"namespace": namespace, "pod": pod, "pod_uid": uid, "container_id": cid}, uid)
        if (
            not ID.fullmatch(sandbox)
            or not ID.fullmatch(cid)
            or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", name)
        ):
            raise ValueError("Invalid sandbox or container identity.")
        identity = {"namespace": namespace, "pod": pod, "pod_uid": uid, "sandbox_id": sandbox}
        entry = by_sandbox.setdefault(sandbox, {**identity, "containers": {}})
        if (
            any(entry[key] != value for key, value in identity.items())
            or name in entry["containers"]
        ):
            raise ValueError("Ambiguous sandbox membership.")
        entry["containers"][name] = cid

    # CRI container IDs and sandbox network namespaces are immutable. Only reuse verified
    # mappings while exactly the same running members are still reported on this node.
    cached = {row["sandbox_id"]: (ip, row) for ip, row in previous.items()}
    result: dict[str, dict[str, Any]] = {}
    for sandbox, entry in by_sandbox.items():
        old = cached.get(sandbox)
        if old and old[1] == entry:
            ip = old[0]
        else:
            for cid in entry["containers"].values():
                if node.verified_identity({**entry, "container_id": cid}) != (cid, sandbox):
                    raise ValueError("Container no longer belongs to the selected sandbox.")
            status = json.loads(node.host_command([*CRICTL, "inspectp", sandbox]))["status"]
            meta = status["metadata"]
            if (
                status["id"] != sandbox
                or status["state"] != "SANDBOX_READY"
                or meta["name"] != entry["pod"]
                or meta["namespace"] != entry["namespace"]
                or meta["uid"] != entry["pod_uid"]
            ):
                raise ValueError("CRI Pod and sandbox identities disagree.")
            ip = str(ipaddress.IPv4Address(status["network"]["ip"]))
        if ip in result:
            raise ValueError("Multiple sandboxes have the same source address.")
        result[ip] = entry
    return result


def reconcile(
    stop: threading.Event, node_uid: str, cluster_uid: str, revision: str, excluded: frozenset[str]
) -> None:
    DIRECTORY.mkdir(mode=0o700, exist_ok=True)
    if DIRECTORY.is_symlink() or DIRECTORY.stat().st_uid != 0:
        raise ValueError("Unsafe node inspection directory.")
    DIRECTORY.chmod(0o700)
    destination = DIRECTORY / "bindings.json"
    previous: dict[str, dict[str, Any]] = {}
    destination.unlink(missing_ok=True)
    try:
        while not stop.is_set():
            try:
                started = time.time_ns()
                previous = inventory(previous, excluded)
                snapshot = {
                    "schema_version": 1,
                    "cluster_uid": cluster_uid,
                    "node_uid": node_uid,
                    "node": os.environ["NODE_NAME"],
                    "policy_revision": revision,
                    "observed_ns": started,
                    "pods": previous,
                }
                with tempfile.NamedTemporaryFile(dir=DIRECTORY, mode="w", delete=False) as fh:
                    try:
                        json.dump(snapshot, fh, separators=(",", ":"))
                        fh.close()
                        os.replace(fh.name, destination)
                    finally:
                        Path(fh.name).unlink(missing_ok=True)
            except (
                KeyError,
                TypeError,
                ValueError,
                OSError,
                RuntimeError,
                TelemetryError,
                subprocess.SubprocessError,
            ) as error:
                destination.unlink(missing_ok=True)
                logging.error("Inspection identity refresh failed: %s", type(error).__name__)
                previous = {}
            stop.wait(1)
    finally:
        destination.unlink(missing_ok=True)
