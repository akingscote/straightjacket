"""Independent operator-owned node capture sessions and offline PCAP export."""

import argparse
import asyncio
import contextlib
import json
import os
import re
import shutil
import signal
import stat
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import urlencode

from . import kubernetes
from .network_client import default_directory
from .network_pcap import Export, packet
from .network_sources import Toolchain
from .node_packet import IDENTITY_FIELDS, LINK_TYPE, PROTOCOL_ANNOTATION, READY_LABEL
from .packet import MAX_RECORD, SNAPLEN
from .packet_source import timestamp_ns
from .readiness import controller_counts

RUNTIME_NAMESPACE = "straightjacket-runtime"


def directory(cluster_uid: str) -> Path:
    replay = default_directory(cluster_uid)
    return replay.parent.parent / "node-pcap" / replay.name


def session_path(cluster_uid: str, session_id: str) -> Path:
    if not re.fullmatch(r"[a-f0-9]{32}", session_id):
        raise ValueError("An exact node capture session ID is required.")
    return directory(cluster_uid) / session_id


def private(path: Path, *, is_directory: bool = True) -> None:
    info = path.lstat()
    expected = stat.S_ISDIR(info.st_mode) if is_directory else stat.S_ISREG(info.st_mode)
    if not expected or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Node capture state must be private, owned and not a symbolic link.")


def save(path: Path, value: dict[str, Any]) -> None:
    private(path)
    value["updated_at"] = datetime.now(UTC).isoformat()
    with tempfile.NamedTemporaryFile(mode="w", dir=path, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path / "session.json")
            descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        finally:
            temporary.unlink(missing_ok=True)


def load(cluster_uid: str, session_id: str) -> tuple[Path, dict[str, Any]]:
    path = session_path(cluster_uid, session_id)
    private(path.parent)
    private(path)
    private(path / "session.json", is_directory=False)
    with (path / "session.json").open() as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("Capture session metadata exceeded its bound.")
    value = json.loads(raw)
    if (
        not isinstance(value, dict)
        or value.get("cluster_uid") != cluster_uid
        or value.get("session_id") != session_id
        or value.get("capture_scope") != "node"
    ):
        raise ValueError("Node capture identity does not match the selected cluster/session.")
    return path, value


async def target(
    kube: kubernetes.Kubernetes,
    name: str,
    expected_uid: str | None = None,
    *,
    require_rollout: bool = True,
) -> dict[str, str]:
    if not 1 <= len(name) <= 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", part) for part in name.split(".")
    ):
        raise ValueError("Provide one exact workload node name.")
    await kube.check_identity()
    node = await kube.raw("/api/v1/nodes/" + name)
    metadata = node["metadata"]
    labels = metadata.get("labels", {})
    if (
        metadata.get("name") != name
        or not metadata.get("uid")
        or (expected_uid is not None and metadata["uid"] != expected_uid)
        or metadata.get("deletionTimestamp")
        or labels.get("agentpool") != "workloads"
        or labels.get("kubernetes.io/os") != "linux"
        or labels.get("kubernetes.io/arch") != "amd64"
        or labels.get(READY_LABEL) != "true"
        or not any(
            c.get("type") == "Ready" and c.get("status") == "True"
            for c in node.get("status", {}).get("conditions", [])
        )
    ):
        raise ValueError("Select the exact ready, gVisor-enabled Linux amd64 workload node.")
    daemon = await kube.raw(
        f"/apis/apps/v1/namespaces/{RUNTIME_NAMESPACE}/daemonsets/gvisor-installer"
    )
    if (require_rollout and controller_counts(daemon)["state"] != "ready") or (
        daemon["spec"]["template"]["metadata"].get("annotations", {}).get(PROTOCOL_ANNOTATION)
        != "1"
    ):
        raise ValueError("Node-PCAP protocol 1 requires a complete reviewed installer rollout.")
    query = urlencode(
        {
            "labelSelector": "app=gvisor-installer",
            "fieldSelector": "spec.nodeName=" + name,
            "limit": 100,
        }
    )
    page = await kube.raw(f"/api/v1/namespaces/{RUNTIME_NAMESPACE}/pods?" + query)
    owned = [
        pod
        for pod in page["items"]
        if pod["metadata"].get("namespace") == RUNTIME_NAMESPACE
        and pod["spec"].get("nodeName") == name
        and any(
            owner.get("uid") == daemon["metadata"]["uid"] and owner.get("kind") == "DaemonSet"
            for owner in pod["metadata"].get("ownerReferences", [])
        )
    ]
    if page.get("metadata", {}).get("continue") or len(owned) != 1:
        raise ValueError("No unique owned installer is available on the selected node.")
    pod = owned[0]
    if (
        pod["metadata"].get("deletionTimestamp")
        or pod["metadata"].get("annotations", {}).get(PROTOCOL_ANNOTATION) != "1"
        or pod["status"].get("phase") != "Running"
        or not pod["spec"].get("hostNetwork")
        or not pod["spec"].get("hostPID")
        or not any(
            c.get("type") == "Ready" and c.get("status") == "True"
            for c in pod["status"].get("conditions", [])
        )
    ):
        raise ValueError("The exact installer is not ready for host-network capture.")
    return {
        "node": name,
        "node_uid": metadata["uid"],
        "installer": pod["metadata"]["name"],
        "installer_uid": pod["metadata"]["uid"],
        "daemon_uid": daemon["metadata"]["uid"],
    }


def command(
    kube: kubernetes.Kubernetes, selected: dict[str, Any], operation: str, options: dict[str, Any]
) -> list[str]:
    return [
        *kube.base,
        "--request-timeout=0",
        "exec",
        "-n",
        RUNTIME_NAMESPACE,
        selected["installer"],
        "-c",
        "installer",
        "--",
        "python",
        "/installer/telemetry_node_packet.py",
        operation,
        json.dumps(options, separators=(",", ":")),
    ]


async def request_stop(kube: kubernetes.Kubernetes, state: dict[str, Any]) -> None:
    await kube.check_identity()
    selected = state["target"]
    pod = await kube.raw(f"/api/v1/namespaces/{RUNTIME_NAMESPACE}/pods/{selected['installer']}")
    if (
        pod["metadata"]["uid"] != selected["installer_uid"]
        or pod["spec"].get("nodeName") != selected["node"]
    ):
        raise ValueError("Installer identity changed; refusing to stop a replacement.")
    options = {
        "schema_version": 1,
        "session_id": state["session_id"],
        "node": selected["node"],
        "node_uid": selected["node_uid"],
    }
    reply = json.loads(
        await kubernetes.capture(command(kube, selected, "stop", options), timeout=10)
    )
    if reply != {"stopping": state["session_id"]}:
        raise RuntimeError("The exact node capture did not acknowledge Stop.")


def validate(value: dict[str, Any], options: dict[str, Any], attached: bool) -> None:
    if (
        type(value.get("schema_version")) is not int
        or value["schema_version"] != 1
        or value.get("source") != "node-packets"
        or value.get("capture_scope") != "node"
        or any(value.get(key) != options[key] for key in IDENTITY_FIELDS)
    ):
        raise ValueError("Node capture record identity mismatch.")
    kind = value.get("kind")
    if not attached and kind != "capture":
        raise ValueError("Node capture omitted its capture-point acknowledgement.")
    if kind == "capture":
        if (
            attached
            or value.get("link_type") != LINK_TYPE
            or value.get("capture_point")
            != "host-network-namespace-all-interfaces-af_packet-cooked"
            or value.get("duration") != options["duration"]
            or type(value.get("duration")) is not int
            or value.get("max_packet_record_bytes") != options["max_bytes"]
            or type(value.get("max_packet_record_bytes")) is not int
            or not isinstance(value.get("limitations"), list)
            or not value["limitations"]
            or not all(isinstance(item, str) for item in value["limitations"])
        ):
            raise ValueError("Unexpected node capture point or budget.")
    elif kind == "packet":
        if (
            value.get("link_type") != LINK_TYPE
            or type(value.get("captured_length")) is not int
            or not 17 <= value["captured_length"] <= SNAPLEN
            or type(value.get("sequence")) is not int
            or value["sequence"] < 1
        ):
            raise ValueError("Invalid cooked node packet.")
        packet(value, link_type=LINK_TYPE)
        timestamp_ns(value)
    elif kind == "health":
        if any(
            type(value.get(key)) is not int or value[key] < 0
            for key in (
                "received",
                "kernel_packets",
                "kernel_socket_drops",
                "collector_dropped",
                "truncated_packets",
                "malformed_packets",
                "budget_excluded_packets",
                "control_errors",
            )
        ):
            raise ValueError("Invalid node capture loss counters.")
        if "final" in value and (
            value["final"] is not True
            or value.get("stop_reason")
            not in {"requested", "duration", "byte-limit", "cancelled", "failed"}
        ):
            raise ValueError("Invalid node capture completion.")
        if value.get("error") is not None and not isinstance(value["error"], str):
            raise ValueError("Invalid node capture error field.")
    else:
        raise ValueError("Unknown node capture record.")


async def start(
    kube: kubernetes.Kubernetes,
    name: str,
    expected_uid: str | None,
    duration: int,
    max_mib: int,
    stopping: asyncio.Event,
) -> dict[str, Any]:
    if not 1 <= duration <= 900 or not 1 <= max_mib <= 1024:
        raise ValueError("Capture requires 1..900 seconds and 1..1024 MiB.")
    preflight = asyncio.create_task(target(kube, name, expected_uid))
    cancelled = asyncio.create_task(stopping.wait())
    try:
        done, _ = await asyncio.wait((preflight, cancelled), return_when=asyncio.FIRST_COMPLETED)
        if cancelled in done:
            result = {"state": "cancelled-before-start", "cluster_uid": kube.cluster_uid}
            print(json.dumps(result), flush=True)
            return result
        selected = preflight.result()
    finally:
        preflight.cancel()
        cancelled.cancel()
        await asyncio.gather(preflight, cancelled, return_exceptions=True)
    if stopping.is_set():
        result = {"state": "cancelled-before-start", "cluster_uid": kube.cluster_uid}
        print(json.dumps(result), flush=True)
        return result
    session_id = uuid.uuid4().hex
    parent = directory(kube.cluster_uid)
    parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    private(parent)
    path = session_path(kube.cluster_uid, session_id)
    path.mkdir(mode=0o700)
    max_record_bytes = max_mib * 1_048_576
    options = {
        "schema_version": 1,
        "session_id": session_id,
        "node": selected["node"],
        "node_uid": selected["node_uid"],
        "duration": duration,
        "max_bytes": max_record_bytes,
    }
    state: dict[str, Any] = {
        "schema_version": 1,
        "capture_scope": "node",
        "cluster_uid": kube.cluster_uid,
        "session_id": session_id,
        "target": selected,
        "options": options,
        "state": "starting",
        "cleanup_confirmed": False,
        "final_health": None,
    }
    save(path, state)
    print(json.dumps(state), flush=True)
    attached, final, last_sequence = False, False, 0
    attachment = asyncio.Event()
    descriptor = os.open(
        path / "records.jsonl.partial", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
    )
    output: TextIO = os.fdopen(descriptor, "w")

    async def consume() -> None:
        nonlocal attached, final, last_sequence
        async with contextlib.aclosing(
            kubernetes.lines(command(kube, selected, "start", options))
        ) as lines:
            async for line in lines:
                if len(line) > MAX_RECORD or final:
                    raise ValueError("Oversized node record or data after final health.")
                value = json.loads(line)
                if not isinstance(value, dict):
                    raise ValueError("Expected a node capture record.")
                validate(value, options, attached)
                if output.tell() + len(line) > 2 * max_record_bytes + 8 * 1_048_576:
                    raise RuntimeError("Node capture exceeded its bounded local file budget.")
                if shutil.disk_usage(path).free < 512 * 1_048_576:
                    raise RuntimeError("Node capture stopped to preserve the disk reserve.")
                record = {
                    "schema_version": 1,
                    "cluster_uid": kube.cluster_uid,
                    "source": "node-packets",
                    "session_id": session_id,
                    "event": value,
                }
                output.write(json.dumps(record, separators=(",", ":")) + "\n")
                if value["kind"] == "capture":
                    attached = True
                    state["state"], state["capture"] = "capturing", value
                    save(path, state)
                    print(
                        json.dumps(
                            {
                                "session_id": session_id,
                                "state": "capturing",
                                "capture_scope": "node",
                                "capture": value,
                            }
                        ),
                        flush=True,
                    )
                    attachment.set()
                elif value["kind"] == "packet":
                    if value["sequence"] <= last_sequence:
                        raise ValueError("Node packet sequence regressed.")
                    last_sequence = value["sequence"]
                elif value.get("final"):
                    final = True
                    state["final_health"] = value
            if (
                not attached
                or not final
                or state["final_health"].get("error")
                or state["final_health"]["stop_reason"] == "failed"
            ):
                raise RuntimeError(
                    "Node capture lacks successful final health; cleanup/coverage is uncertain."
                )
            state["cleanup_confirmed"] = True

    async def guard() -> None:
        while True:
            await asyncio.sleep(5)
            current = await target(kube, name, selected["node_uid"], require_rollout=False)
            if current != selected:
                raise RuntimeError("Node/installer binding changed during capture.")
            save(path, state)

    reader = asyncio.create_task(consume())
    watcher = asyncio.create_task(guard())
    stop_waiter = asyncio.create_task(stopping.wait())
    requested = False
    try:
        done, _ = await asyncio.wait(
            (reader, watcher, stop_waiter), return_when=asyncio.FIRST_COMPLETED
        )
        if watcher in done:
            watcher.result()
        if not reader.done():
            if not attached:
                ready = asyncio.create_task(attachment.wait())
                try:
                    await asyncio.wait(
                        (reader, ready), timeout=10, return_when=asyncio.FIRST_COMPLETED
                    )
                finally:
                    ready.cancel()
                    await asyncio.gather(ready, return_exceptions=True)
                if not attached and not reader.done():
                    raise RuntimeError(
                        "Capture startup was not acknowledged; cleanup is uncertain."
                    )
            if not reader.done():
                requested = True
                try:
                    await request_stop(kube, state)
                except Exception as stop_error:
                    # Final health plus a successful helper exit can reconcile a lost stop reply.
                    await asyncio.wait_for(asyncio.shield(reader), 15)
                    state["stop_request_error"] = str(stop_error)
        await asyncio.wait_for(asyncio.shield(reader), 30)
        output.flush()
        os.fsync(output.fileno())
        output.close()
        os.link(path / "records.jsonl.partial", path / "records.jsonl")
        (path / "records.jsonl.partial").unlink()
        state["state"] = "completed"
        save(path, state)
        print(json.dumps(state), flush=True)
        return state
    except BaseException as error:
        cleanup_error = None
        if not requested and not state["cleanup_confirmed"]:
            try:
                await request_stop(kube, state)
            except Exception as failure:
                cleanup_error = str(failure)
        if not reader.done():
            try:
                await asyncio.wait_for(asyncio.shield(reader), 15)
            except Exception as failure:
                cleanup_error = str(failure)
        state.update(state="failed", error=str(error), cleanup_error=cleanup_error)
        save(path, state)
        raise
    finally:
        for task in (reader, watcher, stop_waiter):
            task.cancel()
        await asyncio.gather(reader, watcher, stop_waiter, return_exceptions=True)
        output.close()


async def stop_capture(kube: kubernetes.Kubernetes, session_id: str) -> dict[str, Any]:
    _, state = load(kube.cluster_uid, session_id)
    if state["state"] == "completed":
        return state
    if state["state"] != "capturing":
        raise ValueError(
            "Wait for capture attachment; failed/unknown sessions require explicit inspection."
        )
    stop_error = None
    try:
        await request_stop(kube, state)
    except Exception as failure:
        stop_error = str(failure)
    async with asyncio.timeout(30):
        while True:
            _, state = load(kube.cluster_uid, session_id)
            if state["state"] == "failed":
                raise RuntimeError(
                    "Node capture failed; retain partial evidence and inspect cleanup."
                )
            if state["state"] == "completed":
                return {**state, **({"stop_request_error": stop_error} if stop_error else {})}
            await asyncio.sleep(0.2)


def export(cluster_uid: str, session_id: str, destination: Path, metadata: Path) -> dict[str, Any]:
    path, state = load(cluster_uid, session_id)
    if state["state"] != "completed" or state.get("cleanup_confirmed") is not True:
        raise ValueError("Only completed node captures with final health can be exported.")
    private(path / "records.jsonl", is_directory=False)
    identity = {
        "cluster_uid": cluster_uid,
        "session_id": session_id,
        "capture_scope": "node",
        "node": state["target"]["node"],
        "node_uid": state["target"]["node_uid"],
    }
    with Export(destination, metadata, identity, link_type=LINK_TYPE) as output:
        attached, final, last_sequence = False, False, 0
        with (path / "records.jsonl").open() as source:
            for line in source:
                if len(line) > MAX_RECORD + 2048 or final:
                    raise ValueError("Invalid retained node capture framing.")
                record = json.loads(line)
                if (
                    record.get("cluster_uid") != cluster_uid
                    or record.get("session_id") != session_id
                ):
                    raise ValueError("Retained node capture identity mismatch.")
                validate(record["event"], state["options"], attached)
                if record["event"]["kind"] == "packet":
                    if record["event"]["sequence"] <= last_sequence:
                        raise ValueError("Retained node packet sequence regressed.")
                    last_sequence = record["event"]["sequence"]
                attached |= record["event"]["kind"] == "capture"
                final = record["event"].get("final", False)
                if final and (
                    record["event"].get("error")
                    or record["event"].get("stop_reason") == "failed"
                    or record["event"] != state["final_health"]
                ):
                    raise ValueError("Retained final health differs from the completed session.")
                output.append(record)
        if not attached or not final:
            raise ValueError("Retained node capture is incomplete.")
        return output.commit()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    for operation in ("start", "stop", "status", "export"):
        command_parser = commands.add_parser(operation)
        command_parser.add_argument("--cluster-uid", required=True)
        if operation in {"start", "stop"}:
            command_parser.add_argument("--context", required=True)
            command_parser.add_argument("--kubeconfig")
            command_parser.add_argument("--server", required=True)
        if operation == "start":
            command_parser.add_argument("--node", required=True)
            command_parser.add_argument("--node-uid")
            command_parser.add_argument("--duration", type=int, default=300)
            command_parser.add_argument("--max-mib", type=int, default=128)
            command_parser.add_argument("--acknowledge-node-wide", action="store_true")
            command_parser.add_argument("--acknowledge-sensitive", action="store_true")
        else:
            command_parser.add_argument("--session", required=True)
        if operation == "export":
            command_parser.add_argument("--output", type=Path, required=True)
            command_parser.add_argument("--metadata-output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)

    async def execute() -> None:
        if args.operation == "export":
            print(
                json.dumps(
                    export(args.cluster_uid, args.session, args.output, args.metadata_output)
                )
            )
            return
        if args.operation == "status":
            state = load(args.cluster_uid, args.session)[1]
            age = (datetime.now(UTC) - datetime.fromisoformat(state["updated_at"])).total_seconds()
            if state["state"] in {"starting", "capturing"} and not -5 <= age <= 30:
                print(
                    json.dumps(
                        {**state, "recorded_state": state["state"], "state": "unknown"}, indent=2
                    )
                )
                raise RuntimeError(
                    "Saved capture observation is stale; inspect or explicitly stop this session."
                )
            print(json.dumps(state, indent=2))
            return
        if args.operation == "start" and not (
            args.acknowledge_node_wide and args.acknowledge_sensitive
        ):
            raise ValueError(
                "Node-wide capture requires both scope and sensitive-data acknowledgements."
            )
        kube = kubernetes.Kubernetes(
            await Toolchain().resolve("kubectl"), args.context, args.kubeconfig, args.server
        )
        await kube.connect()
        if kube.cluster_uid != args.cluster_uid:
            raise ValueError("Cluster identity changed before node capture.")
        if args.operation == "stop":
            print(json.dumps(await stop_capture(kube, args.session), indent=2))
            return
        stopping = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stopping.set)
        try:
            await start(kube, args.node, args.node_uid, args.duration, args.max_mib, stopping)
        finally:
            for sig in (signal.SIGINT, signal.SIGTERM):
                loop.remove_signal_handler(sig)

    try:
        asyncio.run(execute())
    except (ValueError, RuntimeError, OSError, TimeoutError) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
