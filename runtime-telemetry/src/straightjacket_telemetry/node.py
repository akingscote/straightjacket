"""Fixed node-side telemetry bridge. Guest events are never written to files."""

import base64
import collections
import concurrent.futures
import ctypes
import fcntl
import itertools
import json
import math
import os
import re
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

RUNSC = "/opt/straightjacket/gvisor/current/runsc"
ROOT = "/run/containerd/runsc/k8s.io"
DIRECTORY = Path("/host/run/straightjacket-observe")
LOG_DIRECTORY = Path("/host/run/straightjacket-gvisor-logs")


def host_command(arguments: list[str], timeout: float = 15) -> bytes:
    result = subprocess.run(
        ["chroot", "/host", *arguments],
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace")[-1500:])
    if len(result.stdout) > 2_097_152:
        raise RuntimeError("Node metadata exceeded its size limit.")
    return result.stdout


def identity(options: dict) -> tuple[str, str]:
    container_id = options["container_id"]
    if not re.fullmatch(r"[a-f0-9]{64}", container_id):
        raise ValueError("Invalid CRI container ID.")
    info = json.loads(
        host_command(
            [
                "/usr/bin/crictl",
                "--runtime-endpoint",
                "unix:///run/containerd/containerd.sock",
                "inspect",
                container_id,
            ]
        )
    )
    labels = info["status"].get("labels", {})
    if (
        labels.get("io.kubernetes.pod.uid") != options["pod_uid"]
        or labels.get("io.kubernetes.pod.namespace") != options["namespace"]
        or labels.get("io.kubernetes.pod.name") != options["pod"]
        or info.get("info", {}).get("runtimeType") != "io.containerd.runsc.v1"
    ):
        raise RuntimeError("CRI identity/runtime no longer matches the selected Pod.")
    sandbox = info["info"]["sandboxID"]
    if not re.fullmatch(r"[a-f0-9]{64}", sandbox):
        raise ValueError("Invalid sandbox ID.")
    return container_id, sandbox


def verified_identity(options: dict) -> tuple[str, str]:
    if os.uname().machine != "x86_64":
        raise RuntimeError("Telemetry is pinned to Linux amd64.")
    version = host_command([RUNSC, "--version"]).decode()
    if not version.splitlines() or version.splitlines()[0] != "runsc version release-20261109.0":
        raise RuntimeError("Telemetry requires the reviewed runsc release-20261109.0.")
    system_namespaces = json.loads(os.environ["SYSTEM_NAMESPACES"])
    if (
        not isinstance(system_namespaces, list)
        or not system_namespaces
        or not all(isinstance(item, str) for item in system_namespaces)
        or options["namespace"] in system_namespaces
    ):
        raise RuntimeError("Telemetry requires a non-system workload namespace.")
    return identity(options)


class Output:
    def __init__(self) -> None:
        self.queued: collections.deque[bytes] = collections.deque()
        self.bytes = 0
        self.pending = b""
        self.attachment = b""
        self.dropped = 0

    def enqueue(self, value: dict) -> None:
        data = (
            json.dumps({"schema_version": 1, **value}, separators=(",", ":"), ensure_ascii=False)
            + "\n"
        ).encode()
        if value.get("kind") in ("runtime", "capture"):
            if self.attachment:
                self.bytes -= len(self.attachment)
                self.dropped += 1
            self.attachment = data
        else:
            self.queued.append(data)
        self.bytes += len(data)
        while self.queued and (
            len(self.queued) + bool(self.attachment) > 128 or self.bytes > 1_048_576
        ):
            self.bytes -= len(self.queued.popleft())
            self.dropped += 1

    def flush(self) -> None:
        if not self.pending and (self.attachment or self.queued):
            if self.attachment:
                self.pending, self.attachment = self.attachment, b""
            else:
                self.pending = self.queued.popleft()
            self.bytes -= len(self.pending)
        if self.pending:
            try:
                sent = os.write(sys.stdout.fileno(), self.pending)
                self.pending = self.pending[sent:]
            except BlockingIOError:
                pass

    def drain(self, deadline: float) -> None:
        while self.pending or self.attachment or self.queued:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("Telemetry shutdown could not flush bounded output.")
            self.flush()
            if self.pending:
                select.select([], [sys.stdout.fileno()], [], min(remaining, 0.01))

    def finish(self, health: dict, *, deadline: float | None = None) -> None:
        deadline = time.monotonic() + 2 if deadline is None else deadline
        self.drain(deadline)
        self.enqueue(
            {
                "kind": "health",
                **health,
                "collector_dropped": self.dropped,
                "final": True,
            }
        )
        self.drain(deadline)

    def flush_ready(self) -> None:
        for _ in range(129):
            self.flush()
            if self.pending or not (self.attachment or self.queued):
                break


def receive_guest_frames(
    source: socket.socket, generation: int, output: Output, *, limit: int = 64
) -> tuple[int, int, int, bool]:
    if not 1 <= limit <= 64:
        raise ValueError("Guest receive batch must contain 1..64 frames.")
    received = invalid = oversized = 0
    for _ in range(limit):
        try:
            data, _, flags, _ = source.recvmsg(49_152)
        except BlockingIOError:
            break
        if not data:
            return received, invalid, oversized, True
        if flags & socket.MSG_TRUNC:
            oversized += 1
            continue
        if len(data) < 8:
            invalid += 1
            continue
        header, message_type, _ = struct.unpack_from("<HHI", data)
        if not 8 <= header <= len(data) or message_type != 6:
            invalid += 1
            continue
        received += 1
        output.enqueue(
            {
                "kind": "frame",
                "data": base64.b64encode(data).decode(),
                "generation": generation,
            }
        )
    return received, invalid, oversized, False


def drain_guest_frames(
    peers: list[socket.socket],
    generations: dict[socket.socket, int],
    output: Output,
    deadline: float,
) -> tuple[int, int, int]:
    pending = list(peers)
    received = invalid = oversized = 0
    output.drain(deadline)
    while pending:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("Guest shutdown could not confirm native socket EOF.")
        for peer in select.select(pending, [], [], min(remaining, 0.05))[0]:
            # Flush each frame so shutdown cannot evict an accepted large packet.
            counts = receive_guest_frames(peer, generations[peer], output, limit=1)
            received += counts[0]
            invalid += counts[1]
            oversized += counts[2]
            output.drain(deadline)
            if counts[3]:
                pending.remove(peer)
    return received, invalid, oversized


def create_lease(options: dict, sandbox: str, directory: Path) -> None:
    capacity_fd = os.open(
        DIRECTORY / ".capacity.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(capacity_fd, "r+") as capacity:
        fcntl.flock(capacity, fcntl.LOCK_EX)
        with os.scandir(DIRECTORY) as entries:
            active = sum(
                1
                for entry in entries
                if re.fullmatch(r"[a-f0-9]{24}", entry.name) and entry.is_dir(follow_symlinks=False)
            )
        if active >= 4:
            raise RuntimeError("This node already has four telemetry capture leases.")
        directory.mkdir(mode=0o700)
        owner = {
            "lease": options["lease"],
            "pod_uid": options["pod_uid"],
            "sandbox": sandbox,
            "pid": os.getpid(),
        }
        (directory / "owner.json").write_text(json.dumps(owner))
        (directory / "owner.json").chmod(0o600)


def diagnostic_path(sandbox: str) -> Path:
    if not re.fullmatch(r"[a-f0-9]{64}", sandbox):
        raise ValueError("Invalid sandbox ID.")
    if (
        LOG_DIRECTORY.is_symlink()
        or not LOG_DIRECTORY.is_dir()
        or LOG_DIRECTORY.stat().st_mode & 0o077
    ):
        raise RuntimeError("Private runtime diagnostic routing is not configured on this node.")
    path = LOG_DIRECTORY / f"sentry.{sandbox}.json"
    if not path.exists():
        raise RuntimeError(
            "Runtime diagnostics were not configured when this Pod started. "
            "Explicitly deploy a new Pod to enable them; no automatic restart is performed."
        )
    return path


def renewal_deadline(directory: Path, previous: float) -> float:
    path = directory / "expiry.json"
    if not path.exists():
        return previous
    value = json.loads(path.read_text())["deadline"]
    if (
        type(value) not in (int, float)
        or not math.isfinite(value)
        or not 0 < value <= time.monotonic() + 901
    ):
        raise RuntimeError("Invalid bounded capture renewal deadline.")
    return value


def runtime_stream(options: dict, sandbox: str, directory: Path, cancelled: Path) -> None:
    path = diagnostic_path(sandbox)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
        os.close(descriptor)
        raise RuntimeError("Runtime diagnostics must be an owned regular file.")
    with os.fdopen(descriptor, "rb") as handle:
        create_lease(options, sandbox, directory)
        ending = False

        def stop(_signal: int, _frame: object) -> None:
            nonlocal ending
            ending = True

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        os.set_blocking(sys.stdout.fileno(), False)
        output = Output()
        output.enqueue({"kind": "runtime", "sandbox": sandbox, "restart_required": False})
        output.flush_ready()
        position = max(0, info.st_size - 65_536)
        handle.seek(position)
        discard = position > 0
        buffer = b""
        marker = path.with_suffix(".rotation")
        generation = 0
        received = invalid = oversized = 0
        last_status = last_identity = last_renewal = 0.0
        deadline = time.monotonic() + 900
        try:
            while not ending and not cancelled.exists() and time.monotonic() < deadline:
                now = time.monotonic()
                if now - last_renewal > 0.5:
                    last_renewal = now
                    deadline = renewal_deadline(directory, deadline)
                if now - last_identity > 5:
                    last_identity = now
                    if identity(options)[1] != sandbox:
                        raise RuntimeError("Runtime telemetry sandbox identity changed.")
                if marker.is_symlink():
                    raise RuntimeError("Runtime rotation metadata must not be a symbolic link.")
                rotation = json.loads(marker.read_text()) if marker.exists() else {}
                current = rotation.get("generation", 0)
                if current != generation or os.fstat(descriptor).st_size < handle.tell():
                    handle.seek(0)
                    buffer, discard = b"", False
                    output.enqueue(
                        {
                            "kind": "gap",
                            "message": "Volatile runtime diagnostics rotated; records may be lost.",
                            "generation": current,
                            "discarded_bytes_total": rotation.get("discarded_bytes", 0),
                        }
                    )
                    generation = current
                for _ in range(128):
                    if len(output.queued) >= 128 or output.bytes >= 1_048_576:
                        break
                    data = handle.readline(49_153)
                    if not data:
                        break
                    if discard:
                        discard = not data.endswith(b"\n")
                        continue
                    buffer += data
                    if len(buffer) > 49_152:
                        oversized += 1
                        buffer, discard = b"", not data.endswith(b"\n")
                        continue
                    if not data.endswith(b"\n"):
                        break
                    try:
                        value = json.loads(buffer)
                        if (
                            not isinstance(value, dict)
                            or value.get("level") not in ("warning", "info", "debug")
                            or not isinstance(value.get("msg"), str)
                            or not isinstance(value.get("time"), str)
                        ):
                            raise ValueError("Not a native JSON runtime log.")
                        output.enqueue(
                            {
                                "kind": "runtime-log",
                                "level": value["level"],
                                "msg": value["msg"],
                                "time": value["time"],
                            }
                        )
                        received += 1
                    except (ValueError, UnicodeDecodeError):
                        invalid += 1
                        text = buffer.decode(errors="replace").rstrip("\r\n")
                        if len(text) > 8192:
                            oversized += 1
                        output.enqueue(
                            {
                                "kind": "runtime-log",
                                "format": "unstructured",
                                "level": None,
                                "time": None,
                                "msg": text[:8192],
                                "truncated": len(text) > 8192,
                            }
                        )
                    buffer = b""
                output.flush_ready()
                if now - last_status > 1:
                    last_status = now
                    output.enqueue(
                        {
                            "kind": "health",
                            "received": received,
                            "collector_dropped": output.dropped,
                            "invalid": invalid,
                            "oversized": oversized,
                        }
                    )
                output.flush_ready()
                time.sleep(0.01)
        except BrokenPipeError:
            ending = True
        finally:
            try:
                output.finish(
                    {
                        "received": received,
                        "invalid": invalid,
                        "oversized": oversized,
                    }
                )
            finally:
                shutil.rmtree(directory)


def main(options: dict) -> None:
    from straightjacket_telemetry.policy import load_policy

    if options.get("schema_version") != 1:
        raise ValueError("Unsupported telemetry control schema version.")
    if options.get("mode") == "start" and "agent_pid" in options:
        parent = options["agent_pid"]
        if type(parent) is not int or parent <= 1:
            raise ValueError("An exact node-agent parent PID is required.")
        if ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGTERM, 0, 0, 0) != 0:
            raise RuntimeError("Could not arm native capture cleanup on agent exit.")
        if os.getppid() != parent:
            raise RuntimeError("The owning node agent exited before capture started.")
    source = options.get("source", "activity")
    if source not in ("activity", "runtime"):
        raise ValueError("Unknown telemetry source.")
    lease = options["lease"]
    if not re.fullmatch(r"[a-f0-9]{24}", lease):
        raise ValueError("Invalid guest lease.")
    directory = DIRECTORY / lease
    cancelled = DIRECTORY / (lease + ".cancelled")
    if DIRECTORY.is_symlink() or directory.is_symlink():
        raise RuntimeError("Guest collector paths must not be symbolic links.")
    if options["mode"] == "start" and cancelled.exists():
        raise RuntimeError("This guest capture lease was cancelled before it started.")
    if options["mode"] == "inspect":
        sandbox = verified_identity(options)[1]
        if source == "activity":
            policy = load_policy()
            if options.get("policy_revision") != policy.revision:
                raise RuntimeError("Installed capture policy changed during inspection.")
            policy.validate_runtime(
                host_command([RUNSC, "--root=" + ROOT, "trace", "metadata"]).decode()
            )
        print(json.dumps({"sandbox": sandbox}), flush=True)
        return
    if options["mode"] == "level":
        if source != "runtime" or options.get("level") not in ("warning", "info", "debug"):
            raise ValueError("Runtime log level must be warning, info or debug.")
        _, sandbox = verified_identity(options)
        diagnostic_path(sandbox)
        host_command([RUNSC, "--root=" + ROOT, "debug", "--log-level=" + options["level"], sandbox])
        print(
            json.dumps({"requested_level": options["level"], "status": "applied"}),
            flush=True,
        )
        return
    if options["mode"] == "update":
        raise ValueError("Capture settings belong to the installed policy, not consumer controls.")
    if options["mode"] in ("stop", "renew"):
        if options["mode"] == "stop":
            DIRECTORY.mkdir(mode=0o700, parents=True, exist_ok=True)
            cancelled.touch(mode=0o600, exist_ok=True)
        if options["mode"] == "stop" and not directory.exists():
            print(json.dumps({"stopped": True, "lease_absent": True}), flush=True)
            return
        try:
            owner = json.loads((directory / "owner.json").read_text())
        except FileNotFoundError:
            if options["mode"] == "stop" and not directory.exists():
                print(json.dumps({"stopped": True}), flush=True)
                return
            raise
        if owner["lease"] != lease or owner["pod_uid"] != options["pod_uid"]:
            raise RuntimeError("Guest lease identity changed.")
        if options["mode"] == "renew":
            if cancelled.exists() or verified_identity(options)[1] != owner["sandbox"]:
                raise RuntimeError("Capture was cancelled or its sandbox identity changed.")
            if lease.encode() not in Path(f"/proc/{owner['pid']}/cmdline").read_bytes():
                raise RuntimeError("Collector PID identity changed.")
        if options["mode"] == "renew":
            duration = options.get("lease_seconds")
            if type(duration) is not int or not 1 <= duration <= 900:
                raise ValueError("Capture renewals must be bounded to 1..900 seconds.")
            temporary = directory / "expiry.new"
            temporary.write_text(json.dumps({"deadline": time.monotonic() + duration}))
            temporary.chmod(0o600)
            os.replace(temporary, directory / "expiry.json")
            print(json.dumps({"renewed": True}), flush=True)
            return
        if options["mode"] == "stop":
            pid = owner["pid"]
            try:
                command = Path(f"/proc/{pid}/cmdline").read_bytes()
                if lease.encode() not in command:
                    raise RuntimeError("Guest collector PID was reused; refusing to signal it.")
                os.kill(pid, signal.SIGTERM)
            except (FileNotFoundError, ProcessLookupError) as error:
                if directory.exists():
                    raise RuntimeError(
                        "Guest process exited without confirmed lease cleanup."
                    ) from error
            deadline = time.monotonic() + 20
            while directory.exists() and time.monotonic() < deadline:
                time.sleep(0.1)
            if directory.exists():
                raise RuntimeError(
                    "Native capture cleanup is not confirmed; inspect the owned session manually."
                )
            print(json.dumps({"stopped": True}), flush=True)
        return
    if options["mode"] != "start":
        raise ValueError("Unknown guest operation.")
    _, sandbox = verified_identity(options)
    DIRECTORY.mkdir(mode=0o700, parents=True, exist_ok=True)
    DIRECTORY.chmod(0o700)
    if sum(1 for _ in itertools.islice(DIRECTORY.iterdir(), 1024)) >= 1024:
        raise RuntimeError(
            "Volatile guest lease metadata budget reached; "
            "inspect inactive leases during maintenance."
        )
    if source == "runtime":
        runtime_stream(options, sandbox, directory, cancelled)
        return
    policy = load_policy()
    if (
        options.get("policy_revision") != policy.revision
        or options.get("profile") != policy.profile
    ):
        raise RuntimeError("Installed capture policy changed before attachment; subscribe again.")
    descriptor = os.open(
        DIRECTORY / (sandbox + ".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
    )
    lock = os.fdopen(descriptor, "r+")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        raise RuntimeError("This sandbox already has an active telemetry capture lease.") from error
    trace = [RUNSC, "--root=" + ROOT, "trace"]
    sessions = host_command([*trace, "list", sandbox]).decode()
    if not sessions.startswith("SESSIONS (0)\n"):
        lock.close()
        raise RuntimeError("This sandbox already has a trace session; it will not be overwritten.")
    metadata = host_command([*trace, "metadata"]).decode()
    create_lease(options, sandbox, directory)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    server.bind(str(directory / "events.sock"))
    server.listen(2)
    server.setblocking(False)
    profile = policy.profile
    ending = False
    attached = False
    peer_closed = False
    peers: list[socket.socket] = []
    generations: dict[socket.socket, int] = {}
    next_generation = 0
    output = Output()
    invalid = oversized = received = 0
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    deadline = time.monotonic() + 900
    last_status = last_renewal = 0.0
    future = None

    def stop(_signal: int, _frame: object) -> None:
        nonlocal ending
        ending = True

    def enqueue(value: dict) -> None:
        output.enqueue(value)

    def configure() -> concurrent.futures.Future[bytes]:
        config = policy.native(metadata, str(directory / "events.sock").removeprefix("/host"))
        config_path = directory / "session.json"
        config_path.write_text(json.dumps(config))
        config_path.chmod(0o600)
        args = [*trace, "create", "--config=" + str(config_path).removeprefix("/host")]
        args.append(sandbox)
        return pool.submit(host_command, args, 15)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    os.set_blocking(sys.stdout.fileno(), False)
    try:
        if cancelled.exists():
            return
        future = configure()
        while not ending and time.monotonic() < deadline:
            if cancelled.exists():
                break
            now = time.monotonic()
            if future is not None and future.done():
                future.result()
                future = None
                attached = True
                if not peers:
                    peer_closed = True
                    raise RuntimeError("The guest capture peer closed during attachment.")
                enqueue(
                    {
                        "kind": "capture",
                        "profile": profile,
                        "policy_revision": policy.revision,
                        "sandbox": sandbox,
                        "restart_required": False,
                    }
                )
            if now - last_renewal > 0.5:
                last_renewal = now
                deadline = renewal_deadline(directory, deadline)
            if now - last_status > 1:
                last_status = now
                enqueue(
                    {
                        "kind": "health",
                        "profile": profile if attached and future is None else None,
                        "received": received,
                        "collector_dropped": output.dropped,
                        "invalid": invalid,
                        "oversized": oversized,
                    }
                )
            readable, _, _ = select.select([server, *peers], [], [], 0.05)
            for source in readable:
                if source is server:
                    peer, _ = server.accept()
                    if len(peers) >= 2:
                        peer.close()
                        invalid += 1
                        continue
                    peer.settimeout(2)
                    if peer.recv(1024) != b"\x08\x01":
                        peer.close()
                        invalid += 1
                        continue
                    peer.sendall(b"\x08\x01")
                    peer.setblocking(False)
                    peers.append(peer)
                    next_generation += 1
                    generations[peer] = next_generation
                    continue
                batch_received, batch_invalid, batch_oversized, closed = receive_guest_frames(
                    source, generations[source], output
                )
                received += batch_received
                invalid += batch_invalid
                oversized += batch_oversized
                if closed:
                    source.close()
                    peers.remove(source)
                    generations.pop(source, None)
                    if not peers:
                        peer_closed = True
                        ending = True
            try:
                output.flush_ready()
            except BrokenPipeError:
                ending = True
    finally:
        if future is not None:
            try:
                future.result(timeout=17)
                attached = True
            except (RuntimeError, OSError, subprocess.TimeoutExpired, TimeoutError) as error:
                print("Guest session setup failed: " + str(error), file=sys.stderr)
        cleanup_ok = True
        if not attached:
            try:
                if (
                    not host_command([*trace, "list", sandbox])
                    .decode()
                    .startswith("SESSIONS (0)\n")
                ):
                    cleanup_ok = False
                    print(
                        "Trace setup failed with uncertain session ownership; "
                        "inspect Default manually.",
                        file=sys.stderr,
                    )
            except (RuntimeError, subprocess.TimeoutExpired) as error:
                cleanup_ok = False
                print("Trace setup/cleanup status is unknown: " + str(error), file=sys.stderr)
        native_stopped = False
        if attached and not peer_closed:
            try:
                host_command([*trace, "delete", "--name=Default", sandbox])
                native_stopped = True
            except (RuntimeError, subprocess.TimeoutExpired) as error:
                cleanup_ok = False
                print("Guest trace cleanup failed: " + str(error), file=sys.stderr)
        try:
            drain_deadline = time.monotonic() + 2
            if native_stopped:
                drained = drain_guest_frames(peers, generations, output, drain_deadline)
                received += drained[0]
                invalid += drained[1]
                oversized += drained[2]
            output.finish(
                {
                    "profile": profile,
                    "received": received,
                    "invalid": invalid,
                    "oversized": oversized,
                },
                deadline=drain_deadline,
            )
        finally:
            for peer in peers:
                peer.close()
            server.close()
            pool.shutdown(wait=True)
            if cleanup_ok:
                shutil.rmtree(directory)
            lock.close()
        if not cleanup_ok:
            raise RuntimeError("Guest trace cleanup needs operator attention.")


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from straightjacket_telemetry.wire import TelemetryError

    try:
        main(json.loads(sys.argv[1]))
    except (
        ValueError,
        KeyError,
        OSError,
        RuntimeError,
        subprocess.TimeoutExpired,
        TelemetryError,
    ) as failure:
        print(str(failure), file=sys.stderr)
        raise SystemExit(1) from failure
