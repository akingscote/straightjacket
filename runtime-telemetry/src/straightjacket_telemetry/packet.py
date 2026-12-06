"""Fixed, memory-only AF_PACKET collector in a CRI-owned sandbox network namespace."""

import base64
import contextlib
import ctypes
import fcntl
import json
import os
import re
import select
import signal
import socket
import stat
import struct
import sys
import time
import uuid
from collections.abc import Iterator
from typing import Any

from straightjacket_telemetry import node

SCHEMA_VERSION = 1
SNAPLEN = 131_072
MAX_RECORD = 196_608
MAX_INTERFACES = 16
LIFETIME_SECONDS = 900
REVALIDATE_SECONDS = 5
CLONE_NEWNET = 0x40000000
NS_GET_NSTYPE = 0xB703
ETH_P_ALL = 3
ARPHRD_ETHER = 1
ARPHRD_LOOPBACK = 772
SOL_PACKET = 263
PACKET_STATISTICS = 6
SO_TIMESTAMPNS = 35  # Reviewed Linux amd64 ABI, as required by verified_identity.
SIOCGIFHWADDR = 0x8927
IDENTITY_FIELDS = ("namespace", "pod", "pod_uid", "container_id", "node")
CRICTL = (
    "/usr/bin/crictl",
    "--runtime-endpoint",
    "unix:///run/containerd/containerd.sock",
)


def validate_options(options: dict[str, Any]) -> None:
    if set(options) != {"schema_version", *IDENTITY_FIELDS}:
        raise ValueError("Packet capture accepts only an exact workload identity.")
    if type(options["schema_version"]) is not int or options["schema_version"] != SCHEMA_VERSION:
        raise ValueError("Unsupported packet schema version.")
    for key in ("namespace", "pod", "node"):
        value = options[key]
        if (
            not isinstance(value, str)
            or not 1 <= len(value) <= (63 if key == "namespace" else 253)
            or not all(
                re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", part)
                for part in value.split(".")
            )
            or (key == "namespace" and "." in value)
        ):
            raise ValueError("Invalid packet target name.")
    if not isinstance(options["pod_uid"], str) or not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9-]{0,99}", options["pod_uid"]
    ):
        raise ValueError("Invalid packet Pod UID.")
    if not isinstance(options["container_id"], str) or not re.fullmatch(
        r"[a-f0-9]{64}", options["container_id"]
    ):
        raise ValueError("Invalid packet CRI container ID.")
    if options["node"] != os.environ.get("NODE_NAME"):
        raise ValueError("The installer is not on the selected workload node.")


def namespace_path(options: dict[str, Any], sandbox: str) -> str:
    value = json.loads(node.host_command([*CRICTL, "inspectp", sandbox]))
    status = value["status"]
    metadata = status["metadata"]
    if (
        status["id"] != sandbox
        or status["state"] != "SANDBOX_READY"
        or metadata["uid"] != options["pod_uid"]
        or metadata["namespace"] != options["namespace"]
        or metadata["name"] != options["pod"]
    ):
        raise RuntimeError("CRI sandbox identity/readiness no longer matches the selected Pod.")
    namespaces = value["info"]["runtimeSpec"]["linux"]["namespaces"]
    networks = [item for item in namespaces if item.get("type") == "network"]
    if len(networks) != 1 or not isinstance(networks[0].get("path"), str):
        raise RuntimeError("CRI does not identify a unique sandbox network namespace.")
    path = networks[0]["path"]
    # Only containerd/CNI's root-owned bind mounts are supported, never arbitrary proc paths.
    if not re.fullmatch(r"/(?:var/)?run/netns/cni-[a-zA-Z0-9-]{1,100}", path):
        raise RuntimeError("CRI network namespace is not a supported CNI-owned bind mount.")
    return path.rsplit("/", 1)[1]


def namespace_identity(fd: int) -> tuple[int, int]:
    value = os.fstat(fd)
    if value.st_uid != 0 or fcntl.ioctl(fd, NS_GET_NSTYPE) != CLONE_NEWNET:
        raise RuntimeError("The CRI namespace is not a root-owned Linux network namespace.")
    return value.st_dev, value.st_ino


@contextlib.contextmanager
def open_namespace(name: str) -> Iterator[int]:
    if not re.fullmatch(r"cni-[a-zA-Z0-9-]{1,100}", name):
        raise ValueError("Only a CRI-derived CNI namespace name is accepted.")
    with contextlib.ExitStack() as stack:
        # The /host bind mount misses CNI submounts created after installer startup.
        # This fixed kernel magic link follows PID 1's host mount view, not a supplied PID/path.
        parent = os.open("/proc/1/root", os.O_RDONLY | os.O_DIRECTORY)
        stack.callback(os.close, parent)
        value = os.fstat(parent)
        if value.st_uid != 0 or value.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise RuntimeError("The host runtime directory must be root-owned and non-writable.")
        for component in ("run", "netns", name):
            fd = os.open(
                component,
                os.O_RDONLY | os.O_NOFOLLOW | (os.O_DIRECTORY if component != name else 0),
                dir_fd=parent,
            )
            stack.callback(os.close, fd)
            value = os.fstat(fd)
            if value.st_uid != 0 or value.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise RuntimeError("CNI namespace paths must be root-owned and non-writable.")
            parent = fd
        namespace_identity(parent)
        yield parent


def interfaces() -> tuple[tuple[int, str], ...]:
    found = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        for index, name in socket.if_nameindex():
            if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", name):
                raise RuntimeError("Unsupported sandbox interface name.")
            info = fcntl.ioctl(probe.fileno(), SIOCGIFHWADDR, struct.pack("256s", name.encode()))
            hardware = struct.unpack_from("H", info, 16)[0]
            if hardware == ARPHRD_LOOPBACK:
                continue
            if hardware != ARPHRD_ETHER:
                raise RuntimeError(
                    "The sandbox has a non-Ethernet interface; capture is unavailable."
                )
            found.append((index, name))
    if not 1 <= len(found) <= MAX_INTERFACES:
        raise RuntimeError("No bounded set of sandbox Ethernet interfaces could be established.")
    return tuple(sorted(found))


@contextlib.contextmanager
def entered_namespace(fd: int) -> Iterator[None]:
    original = os.open("/proc/self/ns/net", os.O_RDONLY)
    try:
        os.setns(fd, CLONE_NEWNET)
        yield
    finally:
        try:
            os.setns(original, CLONE_NEWNET)
        finally:
            os.close(original)


def revalidate(options: dict[str, Any], sandbox: str, name: str, expected: tuple[int, int]) -> None:
    if node.verified_identity(options)[1] != sandbox:
        raise RuntimeError("The selected sandbox was replaced; packet capture will not retarget.")
    if namespace_path(options, sandbox) != name:
        raise RuntimeError("The selected sandbox network namespace changed.")
    with open_namespace(name) as fd:
        if namespace_identity(fd) != expected:
            raise RuntimeError("The selected sandbox network namespace was replaced.")


def packet_record(source: socket.socket, name: str, buffer: bytearray) -> dict[str, Any]:
    original, ancillary, flags, address = source.recvmsg_into(
        [buffer], socket.CMSG_SPACE(16), socket.MSG_TRUNC
    )
    if (
        original < 14
        or original > 0xFFFFFFFF
        or len(address) != 5
        or address[0] != name
        or address[3] != ARPHRD_ETHER
        or bool(flags & socket.MSG_TRUNC) != (original > len(buffer))
    ):
        raise ValueError("Malformed Ethernet datagram or unexpected interface.")
    captured = min(original, len(buffer))
    timestamp = time.time_ns()
    timestamp_source = "collector_realtime_after_recvmsg"
    if not flags & socket.MSG_CTRUNC:
        for level, kind, value in ancillary:
            if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPNS:
                if len(value) != 16:
                    raise ValueError("Malformed kernel packet timestamp.")
                seconds, nanoseconds = struct.unpack("=qq", value)
                if seconds < 0 or not 0 <= nanoseconds < 1_000_000_000:
                    raise ValueError("Malformed kernel packet timestamp.")
                timestamp = seconds * 1_000_000_000 + nanoseconds
                timestamp_source = "kernel_software_realtime"
    direction = (
        "egress" if address[2] == 4 else "ingress" if address[2] in (0, 1, 2, 3) else "unknown"
    )
    return {
        "kind": "packet",
        "data": base64.b64encode(memoryview(buffer)[:captured]).decode("ascii"),
        "captured_length": captured,
        "original_length": original,
        "truncated": original > captured,
        "link_type": 1,
        "timestamp_ns": str(timestamp),
        "timestamp_source": timestamp_source,
        "interface": name,
        "direction": direction,
    }


def statistics(sources: list[tuple[socket.socket, str]], health: dict[str, int]) -> None:
    for source, _ in sources:
        packets, dropped = struct.unpack("=II", source.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
        # PACKET_STATISTICS resets on read. Totals include this socket only, not NIC/XDP loss.
        health["kernel_packets"] += packets
        health["kernel_socket_drops"] += dropped


class _Stopped(BaseException):
    pass


def collect(options: dict[str, Any]) -> None:
    validate_options(options)
    output = node.Output()
    health = {
        "received": 0,
        "kernel_packets": 0,
        "kernel_socket_drops": 0,
        "truncated_packets": 0,
        "malformed_packets": 0,
    }
    identity: dict[str, Any] = {key: options[key] for key in IDENTITY_FIELDS} | {
        "source": "packet",
        "capture_id": uuid.uuid4().hex,
    }
    sources: list[tuple[socket.socket, str]] = []
    old_handlers = {}
    parent = os.getppid()
    stopping_reason = "lifetime-expired"

    def stop(_signal: int, _frame: object) -> None:
        raise _Stopped()

    try:
        for sig in (signal.SIGTERM, signal.SIGINT):
            old_handlers[sig] = signal.signal(sig, stop)
        if ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGTERM, 0, 0, 0) != 0:
            raise RuntimeError("Could not arm packet capture parent-death cleanup.")
        if os.getppid() != parent:
            raise RuntimeError("The packet helper parent exited before attachment.")
        _, sandbox = node.verified_identity(options)
        identity["sandbox_id"] = sandbox
        name = namespace_path(options, sandbox)
        os.set_blocking(sys.stdout.fileno(), False)
        with contextlib.ExitStack() as stack:
            fd = stack.enter_context(open_namespace(name))
            expected = namespace_identity(fd)
            host = os.open("/host/proc/1/ns/net", os.O_RDONLY)
            stack.callback(os.close, host)
            if expected == namespace_identity(host):
                raise RuntimeError("Refusing capture in the node's host network namespace.")
            revalidate(options, sandbox, name, expected)
            with entered_namespace(fd):
                current = os.open("/proc/self/ns/net", os.O_RDONLY)
                try:
                    if namespace_identity(current) != expected:
                        raise RuntimeError(
                            "Could not establish the selected sandbox capture point."
                        )
                finally:
                    os.close(current)
                owned_interfaces = interfaces()
                for _, interface in owned_interfaces:
                    # Protocol zero receives nothing until bound to this exact interface.
                    source = stack.enter_context(
                        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
                    )
                    source.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4_194_304)
                    source.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
                    source.bind((interface, ETH_P_ALL))
                    source.setblocking(False)
                    sources.append((source, interface))
            revalidate(options, sandbox, name, expected)
            output.enqueue(
                {
                    **identity,
                    "kind": "capture",
                    "link_type": 1,
                    "snaplen": SNAPLEN,
                    "interfaces": [interface for _, interface in owned_interfaces],
                    "netns_inode": str(expected[1]),
                    "capture_point": "sandbox-network-namespace-ethernet-af_packet",
                    "capture_point_evidence": (
                        "CRI inspect/inspectp Pod UID and runsc runtime; root-owned CNI netns "
                        "bind mount, non-host namespace inode, Ethernet interfaces, bound AF_PACKET"
                    ),
                    "directions": ["ingress", "egress"],
                    "filter": "all Ethernet protocols and ports; no promiscuous mode",
                    "lifetime_seconds": LIFETIME_SECONDS,
                    "revalidate_seconds": REVALIDATE_SECONDS,
                    "loss_counters": {
                        "kernel_socket_drops": "packets dropped by these AF_PACKET sockets",
                        "collector_dropped": "output records evicted, including packets and health",
                        "malformed_packets": "received datagrams rejected by collector validation",
                        "truncated_packets": "datagrams exceeding snaplen; emitted as truncated",
                    },
                    "output_queue": {
                        "records": 128,
                        "bytes": 1_048_576,
                        "additional_pending_record_bytes": MAX_RECORD,
                    },
                    "limitations": [
                        "Not a complete capture or an attestation; no pre-Cilium policy guarantee.",
                        "gVisor internal loopback and local errors may emit no Ethernet frame.",
                        "XDP, earlier hook/policy/NIC drops and offloads may be invisible.",
                        "GSO/GRO/checksum/VLAN offload may differ from physical wire packets.",
                        "No Ethernet preamble/FCS or bytes not delivered to AF_PACKET.",
                        "Software realtime timestamps describe socket observation, not wire time.",
                        "Socket/output queues may drop; start/end gaps are not recovered.",
                        "Only initial Ethernet interfaces are captured; changes stop capture.",
                    ],
                }
            )
            deadline = time.monotonic() + LIFETIME_SECONDS
            next_check = time.monotonic() + REVALIDATE_SECONDS
            next_health = time.monotonic()
            buffer = bytearray(SNAPLEN)
            try:
                while time.monotonic() < deadline:
                    now = time.monotonic()
                    if now >= next_check:
                        revalidate(options, sandbox, name, expected)
                        with entered_namespace(fd):
                            if interfaces() != owned_interfaces:
                                raise RuntimeError(
                                    "Sandbox interfaces changed; refusing to retarget."
                                )
                        next_check = time.monotonic() + REVALIDATE_SECONDS
                    if now >= next_health:
                        statistics(sources, health)
                        output.enqueue(
                            {
                                **identity,
                                "kind": "health",
                                **health,
                                "collector_dropped": output.dropped,
                            }
                        )
                        next_health = now + 1
                    output.flush_ready()
                    ready, _, _ = select.select([item[0] for item in sources], [], [], 0.05)
                    for source, interface in sources:
                        if source not in ready:
                            continue
                        for _ in range(64):
                            try:
                                record = packet_record(source, interface, buffer)
                            except BlockingIOError:
                                break
                            except ValueError:
                                health["malformed_packets"] += 1
                                continue
                            health["received"] += 1
                            health["truncated_packets"] += int(record["truncated"])
                            output.enqueue({**identity, **record, "sequence": health["received"]})
                        output.flush_ready()
            except _Stopped:
                stopping_reason = "cancelled"
            finally:
                statistics(sources, health)
                for source, _ in sources:
                    source.close()
            output.finish({**identity, **health, "stop_reason": stopping_reason})
    except _Stopped:
        pass
    finally:
        for sig, previous in old_handlers.items():
            signal.signal(sig, previous)


def main() -> None:
    if len(sys.argv) != 2 or len(sys.argv[1]) > 4096:
        raise ValueError("Expected one bounded packet target JSON object.")
    options = json.loads(sys.argv[1])
    if not isinstance(options, dict):
        raise ValueError("Expected a packet target object.")
    collect(options)


if __name__ == "__main__":
    main()
