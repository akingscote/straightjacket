"""Fixed on-demand host-network capture; no caller-supplied path, command or filter."""

import base64
import contextlib
import ctypes
import fcntl
import ipaddress
import json
import os
import re
import select
import signal
import socket
import ssl
import stat
import struct
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

from straightjacket_telemetry import node, packet

PROTOCOL_ANNOTATION = "straightjacket.dev/node-pcap-protocol"
READY_LABEL = "straightjacket.dev.node-restriction.kubernetes.io/gvisor-ready"
DIRECTORY = Path("/tmp/straightjacket-node-pcap")
LINK_TYPE = 113
IDENTITY_FIELDS = ("node", "node_uid", "session_id")
SESSION_PATTERN = re.compile(r"[a-f0-9]{32}")


def validate_options(options: dict[str, Any], operation: str) -> None:
    fields = {"schema_version", *IDENTITY_FIELDS}
    if operation == "start":
        fields |= {"duration", "max_bytes"}
    elif operation != "stop":
        raise ValueError("Only start and stop are supported.")
    if (
        set(options) != fields
        or type(options["schema_version"]) is not int
        or options["schema_version"] != 1
    ):
        raise ValueError("Invalid node capture protocol or fields.")
    name = options["node"]
    if (
        not isinstance(name, str)
        or not 1 <= len(name) <= 253
        or not all(
            re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", part) for part in name.split(".")
        )
        or name != os.environ.get("NODE_NAME")
    ):
        raise ValueError("The capture helper is not on the selected node.")
    if not isinstance(options["node_uid"], str) or not re.fullmatch(
        r"[a-zA-Z0-9-]{1,100}", options["node_uid"]
    ):
        raise ValueError("An exact node UID is required.")
    if not isinstance(options["session_id"], str) or not SESSION_PATTERN.fullmatch(
        options["session_id"]
    ):
        raise ValueError("Invalid capture session ID.")
    if operation == "start" and (
        type(options["duration"]) is not int
        or not 1 <= options["duration"] <= 900
        or type(options["max_bytes"]) is not int
        or not 1_048_576 <= options["max_bytes"] <= 1_073_741_824
    ):
        raise ValueError("Capture requires a 1..900 second and 1..1024 MiB budget.")


def node_metadata(name: str) -> dict[str, Any]:
    account = Path("/var/run/secrets/kubernetes.io/serviceaccount")
    address = ipaddress.ip_address(os.environ["KUBERNETES_SERVICE_HOST"])
    host = f"[{address}]" if address.version == 6 else str(address)
    port = int(os.environ.get("KUBERNETES_SERVICE_PORT_HTTPS", "443"))
    context = ssl.create_default_context(cafile=str(account / "ca.crt"))
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
    )
    request = urllib.request.Request(
        f"https://{host}:{port}/api/v1/nodes/{name}",
        headers={"Authorization": "Bearer " + (account / "token").read_text().strip()},
    )
    with opener.open(request, timeout=5) as response:
        raw = response.read(2_097_153)
    if len(raw) > 2_097_152:
        raise RuntimeError("Node identity response exceeded its bound.")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("Expected node metadata.")
    return value


def verify_node(options: dict[str, Any]) -> None:
    value = node_metadata(options["node"])
    metadata = value["metadata"]
    labels = metadata.get("labels", {})
    if (
        metadata.get("name") != options["node"]
        or metadata.get("uid") != options["node_uid"]
        or metadata.get("deletionTimestamp")
        or labels.get("agentpool") != "workloads"
        or labels.get("kubernetes.io/os") != "linux"
        or labels.get("kubernetes.io/arch") != "amd64"
        or labels.get(READY_LABEL) != "true"
        or os.uname().machine != "x86_64"
    ):
        raise RuntimeError("Node identity or approved workload-node scope changed.")


def private_directory(path: Path, *, create: bool = False) -> None:
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise RuntimeError("Capture control directories must be root-owned private directories.")


def cooked_record(source: socket.socket, buffer: bytearray) -> dict[str, Any]:
    original, ancillary, flags, address = source.recvmsg_into(
        [buffer], socket.CMSG_SPACE(16), socket.MSG_TRUNC
    )
    if (
        original < 1
        or original > 0xFFFFFFFF - 16
        or len(address) != 5
        or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", address[0])
        or not 0 <= address[1] <= 65535
        or not 0 <= address[2] <= 4
        or not 0 <= address[3] <= 65535
        or len(address[4]) > 8
        or bool(flags & socket.MSG_TRUNC) != (original > len(buffer))
    ):
        raise ValueError("Malformed cooked packet address or lengths.")
    prefix = struct.pack(
        "!HHH8sH", address[2], address[3], len(address[4]), address[4].ljust(8, b"\0"), address[1]
    )
    timestamp = time.time_ns()
    timestamp_source = "collector_realtime_after_recvmsg"
    if not flags & socket.MSG_CTRUNC:
        for level, kind, value in ancillary:
            if level == socket.SOL_SOCKET and kind == packet.SO_TIMESTAMPNS:
                if len(value) != 16:
                    raise ValueError("Malformed packet timestamp.")
                seconds, nanoseconds = struct.unpack("=qq", value)
                if seconds < 0 or not 0 <= nanoseconds < 1_000_000_000:
                    raise ValueError("Invalid packet timestamp.")
                timestamp = seconds * 1_000_000_000 + nanoseconds
                timestamp_source = "kernel_software_realtime"
    captured = min(original, len(buffer))
    data = prefix + memoryview(buffer)[:captured].tobytes()
    return {
        "kind": "packet",
        "link_type": LINK_TYPE,
        "data": base64.b64encode(data).decode(),
        "captured_length": len(data),
        "original_length": original + 16,
        "truncated": original > captured,
        "interface": address[0],
        "hardware_type": address[3],
        "packet_type": address[2],
        "direction": "egress" if address[2] == 4 else "ingress",
        "timestamp_ns": str(timestamp),
        "timestamp_source": timestamp_source,
    }


def read_control(connection: socket.socket, *, timeout: float = 1) -> dict[str, Any]:
    connection.settimeout(timeout)
    with connection.makefile("rb") as stream:
        line = stream.readline(4097)
    if len(line) > 4096 or not line.endswith(b"\n"):
        raise ValueError("Invalid bounded node-capture control request.")
    value = json.loads(line)
    if not isinstance(value, dict):
        raise ValueError("Expected a control object.")
    return value


def stop(options: dict[str, Any]) -> dict[str, Any]:
    validate_options(options, "stop")
    private_directory(DIRECTORY)
    directory = DIRECTORY / options["session_id"]
    private_directory(directory)
    descriptor = os.open(directory / "identity.json", os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor) as stream:
        identity = json.load(stream)
    if identity != options:
        raise RuntimeError("Node capture control identity does not match.")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
        control.settimeout(5)
        control.connect(str(directory / "control.sock"))
        control.sendall(json.dumps(options).encode() + b"\n")
        reply = read_control(control, timeout=8)
    if reply != {"stopping": options["session_id"]}:
        raise RuntimeError("Node capture did not acknowledge the exact stop request.")
    return reply


def collect(options: dict[str, Any]) -> None:
    validate_options(options, "start")
    verify_node(options)
    private_directory(DIRECTORY, create=True)
    identity = {"schema_version": 1, **{key: options[key] for key in IDENTITY_FIELDS}}
    directory = DIRECTORY / options["session_id"]
    lock_fd = os.open(DIRECTORY / ".capacity.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_fd, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if sum(bool(SESSION_PATTERN.fullmatch(item.name)) for item in DIRECTORY.iterdir()) >= 4:
            raise RuntimeError(
                "Four node capture sessions already exist; do not discard unknown sessions."
            )
        directory.mkdir(mode=0o700)
    output = node.Output()
    health = {
        "received": 0,
        "kernel_packets": 0,
        "kernel_socket_drops": 0,
        "truncated_packets": 0,
        "malformed_packets": 0,
        "budget_excluded_packets": 0,
        "control_errors": 0,
    }
    record_identity = {**identity, "source": "node-packets", "capture_scope": "node"}
    previous: dict[int, Any] = {}
    stopping = False
    reason = "duration"
    error: Exception | None = None

    def signal_stop(_signal: int, _frame: Any) -> None:
        nonlocal stopping, reason
        stopping, reason = True, "cancelled"

    try:
        descriptor = os.open(
            directory / "identity.json", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
        )
        with os.fdopen(descriptor, "w") as stream:
            json.dump(identity, stream)
        for sig in (signal.SIGTERM, signal.SIGINT):
            previous[sig] = signal.signal(sig, signal_stop)
        parent = os.getppid()
        if (
            ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGTERM, 0, 0, 0) != 0
            or os.getppid() != parent
        ):
            raise RuntimeError("Cannot establish capture parent-death cleanup.")
        with contextlib.ExitStack() as stack:
            host = os.open("/host/proc/1/ns/net", os.O_RDONLY)
            stack.callback(os.close, host)
            current = os.open("/proc/self/ns/net", os.O_RDONLY)
            stack.callback(os.close, current)
            if packet.namespace_identity(host) != packet.namespace_identity(current):
                raise RuntimeError("The installer is not in the verified host network namespace.")
            control = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
            control.bind(str(directory / "control.sock"))
            os.chmod(directory / "control.sock", 0o600)
            control.listen(4)
            source = stack.enter_context(
                socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(packet.ETH_P_ALL))
            )
            source.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4_194_304)
            source.setsockopt(socket.SOL_SOCKET, packet.SO_TIMESTAMPNS, 1)
            source.setblocking(False)
            os.set_blocking(sys.stdout.fileno(), False)
            output.enqueue(
                {
                    **record_identity,
                    "kind": "capture",
                    "link_type": LINK_TYPE,
                    "capture_point": "host-network-namespace-all-interfaces-af_packet-cooked",
                    "netns_inode": str(packet.namespace_identity(host)[1]),
                    "interfaces": "all current/future host interfaces, including loopback",
                    "duration": options["duration"],
                    "max_packet_record_bytes": options["max_bytes"],
                    "limitations": [
                        "Node-wide platform/workload traffic; not Pod-attributed.",
                        "Linux cooked capture, not physical-wire Ethernet; no promiscuous mode.",
                        "The same traffic can appear on multiple host interfaces.",
                        "NIC/XDP drops, offloads and guest loopback may be invisible.",
                        "Socket/output queues can drop; counters do not prove lossless coverage.",
                    ],
                }
            )
            deadline = time.monotonic() + options["duration"]
            check_at, health_at, emitted = time.monotonic() + 5, time.monotonic(), 0
            buffer = bytearray(packet.SNAPLEN - 16)
            try:
                while not stopping and time.monotonic() < deadline:
                    now = time.monotonic()
                    if now >= check_at:
                        verify_node(options)
                        check_at = time.monotonic() + 5
                    if now >= health_at:
                        packet.statistics([(source, "all")], health)
                        output.enqueue(
                            {
                                **record_identity,
                                "kind": "health",
                                **health,
                                "collector_dropped": output.dropped,
                            }
                        )
                        health_at = now + 1
                    output.flush_ready()
                    ready, _, _ = select.select([source, control], [], [], 0.05)
                    if control in ready:
                        connection, _ = control.accept()
                        with connection:
                            try:
                                requested = read_control(connection)
                                if requested != identity:
                                    raise ValueError("Capture identity mismatch.")
                            except (ValueError, OSError):
                                health["control_errors"] += 1
                                with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                                    connection.sendall(b'{"error":"invalid capture control"}\n')
                            else:
                                stopping, reason = True, "requested"
                                try:
                                    connection.sendall(
                                        json.dumps({"stopping": options["session_id"]}).encode()
                                        + b"\n"
                                    )
                                except OSError:
                                    health["control_errors"] += 1
                    if source in ready and not stopping:
                        for _ in range(64):
                            try:
                                value = cooked_record(source, buffer)
                            except BlockingIOError:
                                break
                            except ValueError:
                                health["malformed_packets"] += 1
                                continue
                            record = {
                                **record_identity,
                                **value,
                                "sequence": health["received"] + 1,
                            }
                            size = len(json.dumps(record, separators=(",", ":")).encode()) + 1
                            if emitted + size > options["max_bytes"]:
                                health["budget_excluded_packets"] += 1
                                stopping, reason = True, "byte-limit"
                                break
                            emitted += size
                            health["received"] += 1
                            health["truncated_packets"] += int(value["truncated"])
                            output.enqueue(record)
                        output.flush_ready()
            except Exception as failure:
                error, reason = failure, "failed"
            finally:
                packet.statistics([(source, "all")], health)
                source.close()
            output.finish(
                {
                    **record_identity,
                    **health,
                    "stop_reason": reason,
                    "error": str(error) if error else None,
                }
            )
            if error is not None:
                raise error
    finally:
        for signal_number, handler in previous.items():
            signal.signal(signal_number, handler)
        for name in ("control.sock", "identity.json"):
            (directory / name).unlink(missing_ok=True)
        directory.rmdir()


def main() -> None:
    if len(sys.argv) != 3 or len(sys.argv[2]) > 4096:
        raise ValueError("Expected start/stop and one bounded node identity object.")
    options = json.loads(sys.argv[2])
    if not isinstance(options, dict):
        raise ValueError("Expected a node capture object.")
    if sys.argv[1] == "start":
        collect(options)
    elif sys.argv[1] == "stop":
        print(json.dumps(stop(options)))
    else:
        raise ValueError("Unsupported node capture operation.")


if __name__ == "__main__":
    main()
