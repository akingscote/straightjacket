"""Private node-owned sessions. No event files, public listener or arbitrary commands."""

import concurrent.futures
import fcntl
import json
import os
import re
import secrets
import select
import socket
import socketserver
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from .policy import POLICY_PATH, load_policy
from .wire import (
    LEVELS,
    MAX_MESSAGE,
    MAX_REQUEST,
    SOCKET_PATH,
    TERMINAL,
    VERSION,
    Replay,
    TelemetryError,
    integer,
    message,
    request,
    target,
)


class Capture:
    def __init__(self, identity: dict[str, str], sandbox: str, source: str, profile: str) -> None:
        self.id = secrets.token_hex(12)
        self.options: dict[str, Any] = {
            **identity,
            "schema_version": VERSION,
            "lease": secrets.token_hex(12),
            "source": source,
            "profile": profile,
            "agent_pid": os.getpid(),
        }
        self.key = (identity["pod_uid"], sandbox, source)
        self.sandbox = sandbox
        self.profile = profile if source == "activity" else None
        self.policy: dict[str, Any] | None = None
        self.level: str | None = None
        self.pending: str | None = None
        self.revision = 0
        self.phase = "starting"
        self.error: str | None = None
        self.attachment: dict[str, Any] | None = None
        self.members: dict[str, float] = {}
        self.replay = Replay()
        self.process: subprocess.Popen[bytes] | None = None
        self.control = threading.Lock()
        self.renewal = threading.Lock()
        self.changed = threading.Condition(threading.RLock())
        self.closed = threading.Event()
        self.worker: threading.Thread | None = None
        self.finished_at: float | None = None

    def snapshot(self) -> dict[str, Any]:
        return {
            "session_id": self.id,
            "sandbox": self.sandbox,
            "source": self.key[2],
            "scope": "sandbox",
            "phase": self.phase,
            "revision": self.revision,
            "profile": self.profile,
            "policy": self.policy,
            "last_requested_level": self.level,
            "pending": self.pending,
            "error": self.error,
            "members": len(self.members),
            "sequence": self.replay.sequence,
            "evicted": self.replay.evicted,
            "attachment": self.attachment,
        }


class Agent:
    def __init__(
        self,
        path: Path = Path(SOCKET_PATH),
        helper: Path | None = None,
        policy_path: Path = POLICY_PATH,
    ) -> None:
        self.path = path
        self.helper = helper or Path(__file__).with_name("node.py")
        self.policy_path = policy_path
        self.epoch = secrets.token_hex(12)
        self.captures: dict[tuple[str, str, str], Capture] = {}
        self.members: dict[str, Capture] = {}
        self.cancelled: dict[str, float] = {}
        self.cleanup_errors: dict[str, str] = {}
        self.lock = threading.RLock()
        self.closing = False
        self.server: _Server | None = None
        self.thread: threading.Thread | None = None
        self.descriptor: int | None = None

    def start(self) -> None:
        if self.path.parent.is_symlink():
            raise RuntimeError("Telemetry agent directory must not be a symlink.")
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        info = self.path.parent.stat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise RuntimeError("Telemetry agent directory must be private and owned.")
        self.descriptor = os.open(
            self.path.with_suffix(".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
        )
        try:
            fcntl.flock(self.descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if self.path.exists() or self.path.is_symlink():
                info = self.path.lstat()
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
                    raise RuntimeError("Refusing to replace an unowned telemetry socket.")
                self.path.unlink()
            self.server = _Server(str(self.path), self)
            self.path.chmod(0o600)
            self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
            self.thread.start()
        except BaseException:
            if self.server is not None:
                self.server.server_close()
                self.path.unlink(missing_ok=True)
            os.close(self.descriptor)
            self.descriptor = None
            raise

    def _invoke(self, capture: Capture, mode: str, **settings: Any) -> dict[str, Any]:
        result = subprocess.run(
            [
                sys.executable,
                "-u",
                str(self.helper),
                json.dumps({**capture.options, "mode": mode, **settings}),
            ],
            capture_output=True,
            timeout=30,
            check=False,
        )
        if len(result.stdout) > 16_384 or len(result.stderr) > 8192:
            raise TelemetryError("collector", "Collector control output exceeded its limit.")
        if result.returncode:
            raise TelemetryError("collector", result.stderr.decode(errors="replace")[-2000:])
        try:
            value = json.loads(result.stdout)
        except (ValueError, UnicodeDecodeError) as error:
            raise TelemetryError("protocol", "Collector control returned invalid JSON.") from error
        if not isinstance(value, dict):
            raise TelemetryError("protocol", "Collector control returned no acknowledgement.")
        return value

    def capabilities(self) -> dict[str, Any]:
        return {
            "sources": ["runtime", "activity"],
            "scope": "sandbox",
            "capture_policy": "native-seccheck-v1",
            "levels": list(LEVELS),
            "native_level_readback": False,
            "upstream_loss_possible": True,
            "replay": {"durable": False, "records": 2000, "bytes": 8 * 1024 * 1024},
            "max_captures": 4,
            "max_members_per_capture": 16,
            "max_lease_seconds": 900,
            "controls": "optimistic-revision",
            "activity_controls": [],
            "runtime_controls": ["level"],
        }

    def _target(
        self, value: dict[str, Any], source: str, profile: str, policy_revision: str | None = None
    ) -> Capture:
        identity = target(value.get("target"), value["pod_uid"])
        candidate = Capture(identity, "", source, profile)
        if policy_revision is not None:
            candidate.options["policy_revision"] = policy_revision
        inspected = self._invoke(candidate, "inspect")
        sandbox = inspected.get("sandbox")
        if not isinstance(sandbox, str) or not re.fullmatch(r"[a-f0-9]{64}", sandbox):
            raise TelemetryError("identity", "Collector returned an invalid sandbox identity.")
        candidate.key = (identity["pod_uid"], sandbox, source)
        candidate.sandbox = sandbox
        return candidate

    def _policy(self, value: dict[str, Any]) -> dict[str, Any]:
        policy = load_policy(self.policy_path)
        candidate = self._target(value, "activity", policy.profile, policy.revision)
        with self.lock:
            capture = self.captures.get(candidate.key)
            if capture is not None:
                with capture.changed:
                    active = capture.snapshot()
            else:
                active = None
        return {
            "installed": policy.summary(),
            "trace_session": policy.document["trace_session"],
            "active": active,
        }

    def _prune(self) -> None:
        now = time.monotonic()
        self.cancelled = {member: until for member, until in self.cancelled.items() if until > now}
        self.cleanup_errors = {
            member: error
            for member, error in self.cleanup_errors.items()
            if member in self.cancelled
        }
        for key, capture in list(self.captures.items()):
            if capture.finished_at is not None and now - capture.finished_at > 60:
                for member in capture.members:
                    self.members.pop(member, None)
                del self.captures[key]

    def dispatch(self, value: Any) -> dict[str, Any]:
        try:
            result = self._dispatch(request(value))
            return {"schema_version": VERSION, "epoch": self.epoch, "ok": True, "result": result}
        except (TelemetryError, OSError, subprocess.SubprocessError) as error:
            return {
                "schema_version": VERSION,
                "epoch": self.epoch,
                "ok": False,
                "error": {
                    "code": error.code if isinstance(error, TelemetryError) else "collector",
                    "message": str(error)[:2000],
                },
            }

    def _dispatch(self, value: dict[str, Any]) -> dict[str, Any]:
        operation = value["operation"]
        if operation == "describe":
            return self.capabilities()
        if value["epoch"] != self.epoch:
            raise TelemetryError("reset", "The node agent restarted; history is not durable.")
        if operation == "policy":
            return self._policy(value)
        member = value["member"]
        if operation == "release":
            return self._release(member, value["pod_uid"])
        with self.lock:
            self._prune()
            if self.closing:
                raise TelemetryError("unavailable", "The node telemetry agent is shutting down.")
            if operation != "open":
                capture = self.members.get(member)
                if capture is None:
                    raise TelemetryError("expired", "Telemetry membership expired or was released.")
                if capture.options["pod_uid"] != value["pod_uid"]:
                    raise TelemetryError("identity", "Membership Pod identity mismatch.")
        if operation == "open":
            return self._open(value)
        assert capture is not None
        with capture.changed:
            if capture.members.get(member, 0) <= time.monotonic():
                raise TelemetryError("expired", "Telemetry membership expired.")
            if operation == "status":
                return capture.snapshot()
            if operation == "read":
                after = integer(value.get("after"), 0, capture.replay.sequence, "replay cursor")
                limit = integer(value.get("limit", 128), 1, 128, "batch limit")
                wait = integer(value.get("wait", 4), 0, 4, "read wait")
                if capture.replay.sequence == after and capture.phase not in TERMINAL:
                    capture.changed.wait(wait)
                return {**capture.replay.read(after, limit), "session": capture.snapshot()}
        if operation == "renew":
            return self._renew(capture, value)
        if operation in ("profile", "level"):
            return self._control(capture, value)
        raise TelemetryError("invalid", "Unsupported telemetry operation.")

    def _open(self, value: dict[str, Any]) -> dict[str, Any]:
        source = value.get("source")
        if source not in ("activity", "runtime"):
            raise TelemetryError("invalid", "Unsupported telemetry source.")
        policy = load_policy(self.policy_path) if source == "activity" else None
        if policy is not None:
            if "profile" in value:
                raise TelemetryError(
                    "unsupported", "Capture settings belong to the installed policy."
                )
            if value.get("policy_revision") != policy.revision:
                raise TelemetryError(
                    "conflict", "Installed capture policy changed; inspect it again."
                )
        duration = integer(value.get("lease_seconds", 60), 1, 900, "membership lease")
        candidate = self._target(
            value,
            source,
            policy.profile if policy else "detailed",
            policy.revision if policy else None,
        )
        if policy is not None:
            candidate.policy = policy.summary()
            candidate.options["policy_revision"] = policy.revision
        member = value["member"]
        with self.lock:
            self._prune()
            if self.closing or member in self.cancelled:
                raise TelemetryError("expired", "This telemetry membership was cancelled.")
            if member in self.members:
                previous = self.members[member]
                with previous.changed:
                    if previous.members.get(member, 0) <= time.monotonic():
                        raise TelemetryError("expired", "This telemetry membership expired.")
            elif len(self.members) + len(self.cancelled) >= 1024:
                raise TelemetryError("capacity", "Telemetry membership/fencing budget is full.")
            capture = self.captures.get(candidate.key)
            if capture is not None and capture.phase in TERMINAL and not capture.members:
                del self.captures[candidate.key]
                capture = None
            if capture is None:
                if sum(c.phase not in TERMINAL for c in self.captures.values()) >= 4:
                    raise TelemetryError(
                        "capacity", "This node already has four telemetry captures."
                    )
                if len(self.captures) >= 8:
                    raise TelemetryError("capacity", "Recent telemetry session budget is full.")
                capture = candidate
                self.captures[capture.key] = capture
            with capture.changed:
                if capture.phase in (*TERMINAL, "stopping"):
                    raise TelemetryError(
                        "closed", "The previous capture is closed; retry after release."
                    )
                if policy is not None and capture.policy != policy.summary():
                    raise TelemetryError(
                        "conflict",
                        "A previous policy capture is closing. Subscribe again after cleanup.",
                    )
                if member in self.members and self.members[member] is not capture:
                    raise TelemetryError(
                        "identity", "Membership is already bound to another capture."
                    )
                if member not in capture.members and len(capture.members) >= 16:
                    raise TelemetryError("capacity", "This capture already has sixteen consumers.")
                capture.members[member] = time.monotonic() + duration
                self.members[member] = capture
                if capture.worker is None:
                    capture.worker = threading.Thread(
                        target=self._collect, args=(capture,), daemon=True
                    )
                    capture.worker.start()
        with capture.changed:
            deadline = time.monotonic() + 25
            while capture.phase == "starting" and time.monotonic() < deadline:
                capture.changed.wait(max(0, deadline - time.monotonic()))
            if capture.phase != "active":
                raise TelemetryError(
                    "collector", capture.error or "Capture attachment was not confirmed."
                )
            return capture.snapshot()

    def _release(self, member: str, pod_uid: str) -> dict[str, Any]:
        with self.lock:
            self._prune()
            capture = self.members.get(member)
            if member in self.cleanup_errors:
                raise TelemetryError("cleanup", self.cleanup_errors[member])
            if capture is not None and capture.options["pod_uid"] != pod_uid:
                raise TelemetryError("identity", "Membership Pod identity mismatch.")
            if (
                len(self.cancelled) + len(self.members) >= 1024
                and member not in self.cancelled
                and member not in self.members
            ):
                raise TelemetryError("capacity", "Cancellation fencing budget is full.")
            self.cancelled[member] = time.monotonic() + 900
            if capture is None:
                return {"released": True, "cleanup": "no-capture"}
            with capture.changed:
                capture.members.pop(member, None)
                remaining = len(capture.members)
                if not remaining and capture.phase not in TERMINAL:
                    capture.phase = "stopping"
                capture.changed.notify_all()
            if remaining:
                self.members.pop(member, None)
                return {
                    "released": True,
                    "cleanup": "shared-capture-retained",
                    "members": remaining,
                }
        if not capture.closed.wait(28):
            raise TelemetryError("cleanup", "Native capture cleanup has not been confirmed.")
        with self.lock:
            self.members.pop(member, None)
        if capture.error:
            with self.lock:
                self.cleanup_errors[member] = capture.error
            raise TelemetryError("cleanup", capture.error)
        return {"released": True, "cleanup": "confirmed"}

    def _renew(self, capture: Capture, value: dict[str, Any]) -> dict[str, Any]:
        duration = integer(value.get("lease_seconds", 60), 1, 900, "membership lease")
        with capture.renewal:
            with capture.changed:
                if capture.phase != "active":
                    raise TelemetryError("closed", "The shared capture is not active.")
                if capture.members.get(value["member"], 0) <= time.monotonic():
                    raise TelemetryError("expired", "Telemetry membership expired.")
                deadline = max(time.monotonic() + duration, *capture.members.values())
            result = self._invoke(
                capture, "renew", lease_seconds=min(900, int(deadline - time.monotonic()) + 5)
            )
            if result.get("renewed") is not True:
                raise TelemetryError("protocol", "Native capture renewal was not acknowledged.")
            with capture.changed:
                if capture.phase != "active" or value["member"] not in capture.members:
                    raise TelemetryError("expired", "Capture closed during renewal.")
                capture.members[value["member"]] = time.monotonic() + duration
                return capture.snapshot()

    def _control(self, capture: Capture, value: dict[str, Any]) -> dict[str, Any]:
        operation = value["operation"]
        if operation == "profile":
            raise TelemetryError("unsupported", "Capture settings belong to the installed policy.")
        selected = value.get(operation)
        if selected not in LEVELS or capture.key[2] != "runtime":
            raise TelemetryError("unsupported", "This control is not supported by this source.")
        revision = integer(value.get("revision"), 0, (1 << 63) - 1, "control revision")
        with capture.control:
            with capture.changed:
                if capture.phase != "active" or value["member"] not in capture.members:
                    raise TelemetryError("closed", "The shared capture is not active.")
                if revision != capture.revision or capture.pending is not None:
                    raise TelemetryError(
                        "conflict", "Shared controls changed. Refresh their revision."
                    )
                capture.revision += 1
                capture.pending = selected
                capture.changed.notify_all()
            try:
                response = self._invoke(
                    capture,
                    "level",
                    **{operation: selected},
                )
                if (
                    response.get("status") != "applied"
                    or response.get("requested_level") != selected
                ):
                    raise TelemetryError("protocol", "Native level change was not acknowledged.")
                with capture.changed:
                    capture.level, capture.pending = selected, None
                    capture.changed.notify_all()
                    if capture.phase != "active":
                        raise TelemetryError(
                            "closed", capture.error or "Capture closed during control."
                        )
                    return capture.snapshot()
            except (TelemetryError, OSError, subprocess.SubprocessError) as error:
                with capture.changed:
                    capture.replay.append(
                        {
                            "kind": "control-error",
                            "message": str(error),
                            "revision": capture.revision,
                        }
                    )
                    capture.pending = None
                    capture.changed.notify_all()
                raise

    def _collect(self, capture: Capture) -> None:
        stderr = bytearray()
        failure: str | None = None
        process: subprocess.Popen[bytes] | None = None
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        stop_future: concurrent.futures.Future[dict[str, Any]] | None = None
        try:
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-u",
                    str(self.helper),
                    json.dumps({**capture.options, "mode": "start"}),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            capture.process = process
            assert process.stdout is not None and process.stderr is not None
            buffer = b""
            descriptors = [process.stdout, process.stderr]
            policy_checked = 0.0
            policy_ended = False
            while descriptors:
                if (
                    capture.policy is not None
                    and not policy_ended
                    and time.monotonic() - policy_checked >= 2
                ):
                    try:
                        if load_policy(self.policy_path).revision != capture.policy["revision"]:
                            raise TelemetryError(
                                "policy", "Installed capture policy changed; subscribe again."
                            )
                    except TelemetryError as error:
                        with capture.changed:
                            capture.replay.append({"kind": "control-error", "message": str(error)})
                            capture.changed.notify_all()
                        policy_ended = True
                    policy_checked = time.monotonic()
                with self.lock:
                    with capture.changed:
                        now = time.monotonic()
                        expired = [
                            member for member, until in capture.members.items() if until <= now
                        ]
                        for member in expired:
                            del capture.members[member]
                            self.cancelled[member] = now + 900
                        if capture.members:
                            for member in expired:
                                self.members.pop(member, None)
                        stop = not capture.members or self.closing or policy_ended
                        if stop:
                            capture.phase = "stopping"
                            capture.changed.notify_all()
                if stop and stop_future is None:
                    stop_future = pool.submit(self._invoke, capture, "stop")
                if stop_future is not None and stop_future.done():
                    result = stop_future.result()
                    if result.get("stopped") is not True:
                        raise TelemetryError("cleanup", "Native capture stop was not acknowledged.")
                for descriptor in select.select(descriptors, [], [], 0.1)[0]:
                    data = os.read(descriptor.fileno(), 65_536)
                    if not data:
                        descriptors.remove(descriptor)
                        continue
                    if descriptor is process.stderr:
                        stderr.extend(data)
                        if len(stderr) > 8192:
                            raise TelemetryError(
                                "collector", "Collector error output exceeded its limit."
                            )
                        continue
                    buffer += data
                    while b"\n" in buffer:
                        line, buffer = buffer.split(b"\n", 1)
                        record = message(line)
                        with capture.changed:
                            if record["kind"] in ("capture", "runtime"):
                                if record["sandbox"] != capture.sandbox:
                                    raise TelemetryError(
                                        "identity", "Native sandbox identity changed."
                                    )
                                if capture.policy is not None and (
                                    record.get("policy_revision") != capture.policy["revision"]
                                    or record.get("profile") != capture.policy["profile"]
                                ):
                                    raise TelemetryError(
                                        "policy", "Native capture policy acknowledgement mismatch."
                                    )
                                capture.attachment = record
                                if capture.phase == "starting":
                                    capture.phase = "active"
                                if record["kind"] == "capture":
                                    capture.profile = record["profile"]
                                    if capture.pending == capture.profile:
                                        capture.pending = None
                            capture.replay.append(record)
                            capture.changed.notify_all()
                    if len(buffer) > MAX_MESSAGE:
                        raise TelemetryError(
                            "protocol", "Unterminated collector record exceeded its limit."
                        )
            if stop_future is not None:
                if stop_future.result(timeout=32).get("stopped") is not True:
                    raise TelemetryError("cleanup", "Native capture stop was not acknowledged.")
            if process.wait(timeout=3):
                raise TelemetryError(
                    "collector",
                    stderr.decode(errors="replace")[-2000:] or "Collector exited unsuccessfully.",
                )
            if buffer:
                raise TelemetryError("protocol", "Collector ended with an incomplete record.")
            if not stop:
                raise TelemetryError(
                    "collector", "Native collector ended while capture membership was active."
                )
        except (TelemetryError, OSError, subprocess.SubprocessError) as error:
            failure = str(error)
            if process is not None:
                try:
                    result = self._invoke(capture, "stop")
                    if result.get("stopped") is not True:
                        raise TelemetryError("cleanup", "Native cleanup was not acknowledged.")
                    process.wait(timeout=3)
                except (TelemetryError, OSError, subprocess.SubprocessError) as cleanup:
                    failure += "; cleanup unconfirmed: " + str(cleanup)
        finally:
            pool.shutdown(wait=True)
            if process is not None:
                for pipe in (process.stdout, process.stderr):
                    if pipe is not None:
                        pipe.close()
            with capture.changed:
                capture.error = failure
                capture.phase = "failed" if failure else "stopped"
                capture.finished_at = time.monotonic()
                capture.changed.notify_all()
            with self.lock:
                for member in list(self.members):
                    if self.members[member] is capture and member not in capture.members:
                        del self.members[member]
                if not capture.members and self.captures.get(capture.key) is capture:
                    del self.captures[capture.key]
            capture.closed.set()

    def close(self) -> None:
        self.closing = True
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        with self.lock:
            captures = list(self.captures.values())
        for capture in captures:
            with capture.changed:
                capture.members.clear()
                capture.changed.notify_all()
        failures = []
        for capture in captures:
            if not capture.closed.wait(30):
                failures.append("Telemetry shutdown could not confirm native cleanup.")
            elif capture.error:
                failures.append(capture.error)
        self.path.unlink(missing_ok=True)
        if self.descriptor is not None:
            os.close(self.descriptor)
            self.descriptor = None
        if failures:
            raise RuntimeError("; ".join(failures))


class _Handler(socketserver.StreamRequestHandler):
    server: "_Server"  # type: ignore[assignment]

    def handle(self) -> None:
        self.request.settimeout(35)
        try:
            if hasattr(socket, "SO_PEERCRED"):
                import struct

                _, uid, _ = struct.unpack(
                    "3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                )
                if uid != os.geteuid():
                    raise TelemetryError("identity", "Telemetry socket peer identity mismatch.")
            line = self.rfile.readline(MAX_REQUEST + 1)
            if not line.endswith(b"\n") or len(line) > MAX_REQUEST:
                raise TelemetryError("invalid", "Telemetry request exceeded its framing limit.")
            response = self.server.agent.dispatch(json.loads(line))
        except (ValueError, OSError, TelemetryError) as error:
            response = {
                "schema_version": VERSION,
                "epoch": self.server.agent.epoch,
                "ok": False,
                "error": {"code": "protocol", "message": str(error)[:2000]},
            }
        try:
            self.wfile.write(
                json.dumps(response, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
            )
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            # The membership survives a reader disconnect until release or expiry.
            return


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self, path: str, agent: Agent) -> None:
        self.agent = agent
        self.slots = threading.BoundedSemaphore(80)
        super().__init__(path, _Handler)

    def process_request(
        self, connection: socket.socket | tuple[bytes, socket.socket], address: Any
    ) -> None:
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(connection)
            return
        try:
            super().process_request(connection, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(
        self, connection: socket.socket | tuple[bytes, socket.socket], address: Any
    ) -> None:
        try:
            super().process_request_thread(connection, address)
        finally:
            self.slots.release()
