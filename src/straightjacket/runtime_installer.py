"""Privileged workload-node reconciler; only standard-library dependencies."""

import fcntl
import hashlib
import json
import logging
import os
import platform
import re
import signal
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
import urllib.request
from pathlib import Path

from straightjacket_telemetry.agent import Agent

from straightjacket.host_canaries import inspect_files

READY_LABEL = "straightjacket.dev.node-restriction.kubernetes.io/gvisor-ready"
INSTALL_ROOT = "/opt/straightjacket/gvisor"
IMPORT_PATH = "/etc/containerd/straightjacket-gvisor.toml"
SHIM_CONFIG = "/etc/containerd/straightjacket-runsc.toml"
READY_FILE = Path("/tmp/gvisor-ready")
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
DIAGNOSTIC_DIRECTORY = "/run/straightjacket-gvisor-logs"
DIAGNOSTIC_FILE_BYTES = 4 * 1024 * 1024
DIAGNOSTIC_TOTAL_BYTES = 64 * 1024 * 1024


def runtime_configuration(original: str) -> tuple[str, str, str]:
    config = tomllib.loads(original)
    if config.get("version") not in (2, 3):
        raise ValueError(
            "Unsupported containerd config version; refusing to replace managed config."
        )
    plugins = config.get("plugins", {})
    plugin = (
        "io.containerd.cri.v1.runtime"
        if "io.containerd.cri.v1.runtime" in plugins
        else "io.containerd.grpc.v1.cri"
    )
    existing = plugins.get(plugin, {}).get("containerd", {}).get("runtimes", {}).get("runsc")
    if existing is not None:
        raise ValueError("An unmanaged runsc runtime already exists in the main containerd config.")
    imports = config.get("imports", [])
    if IMPORT_PATH not in imports:
        new_imports = json.dumps([*imports, IMPORT_PATH])
        if "imports" in config:
            pattern = r"(?m)^imports\s*=\s*\[[^\n]*\][ \t]*(?:#[^\n]*)?$"
            original, count = re.subn(pattern, f"imports = {new_imports}", original, count=1)
            if count != 1:
                raise ValueError(
                    "Unsupported multiline containerd imports; manual review required."
                )
        else:
            original = f"imports = {new_imports}\n{original}"
    tomllib.loads(original)
    runtime = f"""version = {config["version"]}
[plugins."{plugin}".containerd.runtimes.runsc]
  runtime_type = "io.containerd.runsc.v1"
  runtime_path = "{INSTALL_ROOT}/current/containerd-shim-runsc-v1"
[plugins."{plugin}".containerd.runtimes.runsc.options]
  TypeUrl = "io.containerd.runsc.v1.options"
  ConfigPath = "{SHIM_CONFIG}"
"""
    shim = f"""binary_name = "{INSTALL_ROOT}/current/runsc"
[runsc_config]
  platform = "systrap"
  network = "sandbox"
  debug-log = "{DIAGNOSTIC_DIRECTORY}/sentry.%ID%.json"
  debug-log-format = "json"
  debug-command = "boot"
"""
    return original, runtime, shim


def write_changed(path: Path, content: str, mode: int = 0o644) -> bool:
    if path.exists() and path.read_text() == content:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            temporary.chmod(mode)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
    return True


def install_distribution(host: Path, release: str, expected_hash: str) -> bool:
    if platform.machine() != "x86_64":
        raise ValueError("The pinned installer supports x86_64 workload nodes only.")
    root = host / INSTALL_ROOT.lstrip("/")
    root.mkdir(parents=True, exist_ok=True)
    destination = root / release
    if not destination.exists():
        with tempfile.TemporaryDirectory(dir=root) as temporary:
            staging = Path(temporary)
            archive_path = staging / "gvisor.tar.bz2"
            digest = hashlib.sha512()
            size = 0
            url = (
                "https://storage.googleapis.com/gvisor/releases/release/"
                f"{release}/x86_64/gvisor.tar.bz2"
            )
            with (
                urllib.request.urlopen(url, timeout=90) as response,
                archive_path.open("wb") as out,
            ):
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    if size > MAX_ARCHIVE_BYTES:
                        raise ValueError("gVisor archive exceeds the download size limit.")
                    digest.update(chunk)
                    out.write(chunk)
            if digest.hexdigest() != expected_hash:
                raise ValueError("gVisor SHA-512 verification failed; runtime was not installed.")
            unpacked = staging / "unpacked"
            unpacked.mkdir()
            with tarfile.open(archive_path, "r:bz2") as archive:
                members = archive.getmembers()
                if (
                    len(members) > 100
                    or sum(member.size for member in members) > MAX_ARCHIVE_BYTES
                    or any(not (member.isfile() or member.isdir()) for member in members)
                ):
                    raise ValueError("Unexpected gVisor archive contents.")
                archive.extractall(unpacked, filter="data")
            for name in ("runsc", "containerd-shim-runsc-v1", "gvisor-bin/gvisor_sentry"):
                if not (unpacked / name).is_file():
                    raise ValueError(f"gVisor distribution is missing {name}.")
            (unpacked / ".sha512").write_text(expected_hash)
            unpacked.rename(destination)
    if (destination / ".sha512").read_text() != expected_hash:
        raise ValueError("Installed gVisor release has a different pinned checksum.")
    current = root / "current"
    if current.is_symlink() and os.readlink(current) == release:
        return False
    temporary_link = root / ".current-new"
    temporary_link.unlink(missing_ok=True)
    temporary_link.symlink_to(release)
    os.replace(temporary_link, current)
    return True


def host_command(host: Path, command: list[str], timeout: int = 90) -> str:
    return subprocess.run(
        ["chroot", str(host), *command],
        capture_output=True,
        text=True,
        check=True,
        timeout=timeout,
    ).stdout


def maintain_diagnostics(host: Path) -> None:
    directory = host / DIAGNOSTIC_DIRECTORY.lstrip("/")
    if directory.is_symlink():
        raise ValueError("Runtime diagnostic directory must not be a symbolic link.")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    files = []
    for path in directory.iterdir():
        match = re.fullmatch(r"sentry\.([a-f0-9]{64})\.json", path.name)
        if match is None:
            continue
        if path.is_symlink() or not path.is_file():
            raise ValueError("Runtime diagnostic files must be regular files.")
        info = path.stat()
        if (
            time.time() - info.st_mtime > 900
            and not (host / "run/containerd/runsc/k8s.io" / match[1]).exists()
        ):
            path.unlink()
            path.with_suffix(".rotation").unlink(missing_ok=True)
            continue
        files.append((path, info))
    total = sum(info.st_size for _, info in files)
    for path, info in sorted(files, key=lambda item: item[1].st_mtime):
        if info.st_size <= DIAGNOSTIC_FILE_BYTES and total <= DIAGNOSTIC_TOTAL_BYTES:
            continue
        marker = path.with_suffix(".rotation")
        if marker.is_symlink():
            raise ValueError("Runtime diagnostic rotation metadata must not be a symbolic link.")
        previous = json.loads(marker.read_text()) if marker.exists() else {}
        descriptor = os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "wb") as handle:
            discarded = os.fstat(handle.fileno()).st_size
            handle.truncate(0)
        write_changed(
            marker,
            json.dumps(
                {
                    "generation": previous.get("generation", 0) + 1,
                    "discarded_bytes": previous.get("discarded_bytes", 0) + discarded,
                }
            ),
            0o600,
        )
        total -= info.st_size
        logging.warning("Rotated volatile Sentry diagnostics: %s (%d bytes)", path.name, discarded)


def reconcile(host: Path, release: str, expected_hash: str) -> None:
    config_path = host / "etc/containerd/config.toml"
    original = config_path.read_text()
    main, runtime, shim = runtime_configuration(original)
    backup = host / "var/lib/straightjacket/containerd-config.original.toml"
    if not backup.exists():
        write_changed(backup, original, 0o600)
    binaries_changed = install_distribution(host, release, expected_hash)
    maintain_diagnostics(host)
    changes = [
        write_changed(host / IMPORT_PATH.lstrip("/"), runtime),
        write_changed(config_path, main, config_path.stat().st_mode & 0o777),
    ]
    # ConfigPath is read by each new shim; existing sandboxes retain their sink.
    write_changed(host / SHIM_CONFIG.lstrip("/"), shim)
    containerd = next(
        (
            path
            for path in ("/usr/bin/containerd", "/usr/local/bin/containerd")
            if (host / path.lstrip("/")).exists()
        ),
        None,
    )
    if containerd is None:
        raise ValueError("Managed containerd binary was not found.")
    dumped = tomllib.loads(
        host_command(
            host, [containerd, "--config", "/etc/containerd/config.toml", "config", "dump"]
        )
    )
    plugins = dumped["plugins"]
    plugin = (
        "io.containerd.cri.v1.runtime"
        if "io.containerd.cri.v1.runtime" in plugins
        else "io.containerd.grpc.v1.cri"
    )
    if (
        plugins[plugin]["containerd"]["runtimes"]["runsc"]["runtime_type"]
        != "io.containerd.runsc.v1"
    ):
        raise ValueError("containerd did not register the runsc runtime configuration.")
    if binaries_changed or any(changes):
        logging.info(
            "Applying verified gVisor runtime configuration; restarting workload containerd"
        )
        host_command(host, ["/usr/bin/systemctl", "restart", "containerd"])
    host_command(host, ["/usr/bin/systemctl", "is-active", "--quiet", "containerd"])
    host_command(host, [f"{INSTALL_ROOT}/current/runsc", "--version"])
    crictl = next(
        (
            path
            for path in ("/usr/local/bin/crictl", "/usr/bin/crictl")
            if (host / path.lstrip("/")).exists()
        ),
        None,
    )
    if crictl is None:
        raise ValueError("crictl is required to verify the active CRI runtime.")
    info = json.loads(
        host_command(
            host, [crictl, "--runtime-endpoint", "unix:///run/containerd/containerd.sock", "info"]
        )
    )
    if info["config"]["containerd"]["runtimes"]["runsc"]["runtimeType"] != "io.containerd.runsc.v1":
        raise ValueError("The active CRI has not loaded the runsc runtime.")


def node_request(
    node: str, labels: dict[str, str | None] | None = None, *, cluster_identity: bool = False
) -> dict:
    service_account = Path("/var/run/secrets/kubernetes.io/serviceaccount")
    context = ssl.create_default_context(cafile=str(service_account / "ca.crt"))
    address = os.environ["KUBERNETES_SERVICE_HOST"]
    port = os.environ.get("KUBERNETES_SERVICE_PORT_HTTPS", "443")
    if cluster_identity and labels is not None:
        raise ValueError("Cluster identity is read-only.")
    resource = "namespaces/kube-system" if cluster_identity else f"nodes/{node}"
    request = urllib.request.Request(
        f"https://{address}:{port}/api/v1/{resource}",
        data=json.dumps({"metadata": {"labels": labels}}).encode() if labels is not None else None,
        method="PATCH" if labels is not None else "GET",
        headers={
            "Authorization": "Bearer " + (service_account / "token").read_text().strip(),
            "Content-Type": "application/merge-patch+json",
        },
    )
    with urllib.request.urlopen(request, context=context, timeout=20) as response:
        return json.load(response)


def main() -> None:
    if sys.argv[1:] == ["check"]:
        if not READY_FILE.exists() or time.time() - READY_FILE.stat().st_mtime > 90:
            raise SystemExit(1)
        return
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    node, release, digest = (
        os.environ["NODE_NAME"],
        os.environ["GVISOR_RELEASE"],
        os.environ["GVISOR_SHA512"],
    )
    if not re.fullmatch(r"[0-9]{8}\.[0-9]+", release) or not re.fullmatch(r"[0-9a-f]{128}", digest):
        raise ValueError("An immutable release and SHA-512 checksum are required.")
    host = Path("/host")
    stopping = False
    agent: Agent | None = None
    identity_worker: threading.Thread | None = None
    identity_stop = threading.Event()

    def stop(_signal: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        metadata = node_request(node)["metadata"]
        if metadata["labels"].get("agentpool") != "workloads":
            raise ValueError("Refusing to modify a non-workload node.")
        node_request(node, {READY_LABEL: None})
        with (host / "run/straightjacket-gvisor-installer.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            last_canary_problems: list[str] | None = None
            while not stopping:
                reconcile(host, release, digest)
                if revision := os.environ.get("SJ_INSPECTION_REVISION"):
                    if identity_worker is not None and not identity_worker.is_alive():
                        raise RuntimeError("HTTP inspection identity worker stopped.")
                    if identity_worker is None:
                        from straightjacket_telemetry.inspection_identity import (
                            reconcile as publish,
                        )

                        cluster_uid = node_request(node, cluster_identity=True)["metadata"]["uid"]
                        identity_worker = threading.Thread(
                            target=publish,
                            args=(
                                identity_stop,
                                metadata["uid"],
                                cluster_uid,
                                revision,
                                frozenset(json.loads(os.environ["SYSTEM_NAMESPACES"])),
                            ),
                            daemon=True,
                        )
                        identity_worker.start()
                problems = inspect_files(host, create=True)
                if problems != last_canary_problems:
                    logging.log(
                        logging.ERROR if problems else logging.INFO,
                        "Host canary files: %s",
                        json.dumps(
                            {
                                "node": node,
                                "node_uid": metadata["uid"],
                                "boot_id": Path("/proc/sys/kernel/random/boot_id")
                                .read_text()
                                .strip(),
                                "state": "incomplete" if problems else "present",
                                "problems": problems,
                            }
                        ),
                    )
                    last_canary_problems = problems
                node_request(node, {READY_LABEL: "true"})
                READY_FILE.touch()
                logging.info("gVisor %s verified on workload node %s", release, node)
                if agent is not None and (agent.thread is None or not agent.thread.is_alive()):
                    logging.error("Telemetry agent stopped; closing its sessions before restart.")
                    try:
                        agent.close()
                    except (OSError, RuntimeError) as error:
                        logging.error("Telemetry recovery cleanup was not confirmed: %s", error)
                    agent = None
                if agent is None and not stopping:
                    candidate = Agent()
                    try:
                        candidate.start()
                    except (OSError, RuntimeError) as error:
                        logging.error(
                            "Runtime is ready, but telemetry agent is unavailable: %s", error
                        )
                    else:
                        agent = candidate
                for _ in range(15):
                    if stopping:
                        break
                    maintain_diagnostics(host)
                    time.sleep(2)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        READY_FILE.unlink(missing_ok=True)
        logging.error("gVisor installation failed: %s", error)
        try:
            node_request(node, {READY_LABEL: None})
        except OSError as cleanup_error:
            logging.error("Could not remove the node readiness label: %s", cleanup_error)
        raise SystemExit(1) from error
    finally:
        identity_stop.set()
        if identity_worker is not None:
            identity_worker.join(timeout=5)
        if agent is not None:
            try:
                agent.close()
            except RuntimeError as error:
                logging.error("Telemetry shutdown cleanup was not confirmed: %s", error)
                raise SystemExit(1) from error
        READY_FILE.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
