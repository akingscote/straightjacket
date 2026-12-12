import io
import json
import os
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

import pytest
from straightjacket_telemetry import installer_files

from straightjacket import host_canaries, runtime_installer
from straightjacket.assets import read_yaml
from straightjacket.config import SandboxConfig
from straightjacket.runtime_installer import IMPORT_PATH, runtime_configuration


def test_shipped_telemetry_and_installer_import_without_site_packages(tmp_path: Path) -> None:
    files = {
        "install.py": Path(runtime_installer.__file__).read_text(),
        "host_canaries.py": Path(host_canaries.__file__).read_text(),
        **installer_files(),
    }
    manifest = read_yaml("runtime/installer-daemonset.yaml")
    volume = next(
        item["configMap"]
        for item in manifest["spec"]["template"]["spec"]["volumes"]
        if item["name"] == "script"
    )
    for item in volume["items"]:
        destination = tmp_path / item["path"]
        destination.parent.mkdir(exist_ok=True, parents=True)
        destination.write_text(files[item["key"]])
    code = (
        "import sys,runpy; sys.path.insert(0,sys.argv[1]);"
        "from straightjacket_telemetry.agent import Agent;"
        "runpy.run_path(sys.argv[1]+'/install.py',run_name='test_bundle');"
        "runpy.run_path(sys.argv[1]+'/telemetry_client.py',run_name='test_client');"
        "runpy.run_path(sys.argv[1]+'/telemetry_packet.py',run_name='test_packet');"
        "runpy.run_path(sys.argv[1]+'/telemetry_node_packet.py',run_name='test_node_packet')"
    )
    subprocess.run([sys.executable, "-S", "-c", code, str(tmp_path)], check=True, timeout=10)
    node = subprocess.run(
        [
            sys.executable,
            "-S",
            str(tmp_path / "straightjacket_telemetry/node.py"),
            '{"schema_version":0}',
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert node.returncode == 1 and "Unsupported telemetry control schema" in node.stderr


@pytest.mark.parametrize(
    ("version", "plugin"),
    [
        (2, "io.containerd.grpc.v1.cri"),
        (2, "io.containerd.cri.v1.runtime"),
        (3, "io.containerd.cri.v1.runtime"),
    ],
)
def test_runtime_dropin_preserves_managed_containerd_settings(version: int, plugin: str) -> None:
    original = f"""version = {version}
imports = ["/etc/containerd/managed/*.toml"]
[plugins."{plugin}".containerd]
default_runtime_name = "runc"
[plugins."{plugin}".containerd.runtimes.runc]
runtime_type = "io.containerd.runc.v2"
"""
    main, runtime, shim = runtime_configuration(original)
    parsed = tomllib.loads(main)
    assert parsed["plugins"] == tomllib.loads(original)["plugins"]
    assert parsed["imports"] == ["/etc/containerd/managed/*.toml", IMPORT_PATH]
    assert runtime_configuration(main) == (main, runtime, shim)
    handler = tomllib.loads(runtime)["plugins"][plugin]["containerd"]["runtimes"]["runsc"]
    assert handler["runtime_type"] == "io.containerd.runsc.v1"
    flags = tomllib.loads(shim)["runsc_config"]
    assert flags["platform"] == "systrap" and flags["network"] == "sandbox"
    assert flags["debug-log-format"] == "json"
    assert flags["debug-command"] == "boot"
    assert flags["debug-log"].endswith("/sentry.%ID%.json")


def test_runtime_dropin_rejects_unknown_managed_config() -> None:
    with pytest.raises(ValueError, match="Unsupported containerd"):
        runtime_configuration("version = 1")
    with pytest.raises(ValueError, match="multiline"):
        runtime_configuration('version = 3\nimports = [\n "/managed.toml",\n]\n')
    with pytest.raises(ValueError, match="unmanaged runsc"):
        runtime_configuration(
            'version = 3\n[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.runsc]\n'
        )


def test_unverified_archive_never_installs_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:bz2"):
        pass
    data.seek(0)
    monkeypatch.setattr(runtime_installer.urllib.request, "urlopen", lambda *args, **kwargs: data)
    monkeypatch.setattr(runtime_installer.platform, "machine", lambda: "x86_64")
    with pytest.raises(ValueError, match="SHA-512"):
        runtime_installer.install_distribution(tmp_path, "20261109.0", "0" * 128)
    assert not (tmp_path / "opt/straightjacket/gvisor/current").exists()


def test_mutable_gvisor_release_is_rejected() -> None:
    with pytest.raises(ValueError, match="pinned gVisor"):
        SandboxConfig(release="latest")


def test_diagnostic_rotation_preserves_live_writer_and_reports_loss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(runtime_installer, "DIAGNOSTIC_FILE_BYTES", 128)
    directory = tmp_path / runtime_installer.DIAGNOSTIC_DIRECTORY.lstrip("/")
    directory.mkdir(parents=True)
    path = directory / ("sentry." + "a" * 64 + ".json")
    path.write_bytes(b"x" * 256)
    with path.open("ab", buffering=0) as writer:
        inode = os.fstat(writer.fileno()).st_ino
        runtime_installer.maintain_diagnostics(tmp_path)
        writer.write(b"next\n")
    assert path.read_bytes() == b"next\n" and path.stat().st_ino == inode
    assert json.loads(path.with_suffix(".rotation").read_text()) == {
        "generation": 1,
        "discarded_bytes": 256,
    }
    assert directory.stat().st_mode & 0o077 == 0


def test_shim_logging_update_does_not_restart_containerd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = f'version = 2\nimports = ["{IMPORT_PATH}"]\n'
    _, runtime, shim = runtime_configuration(original)
    for name in ("etc/containerd", "usr/bin"):
        (tmp_path / name).mkdir(parents=True)
    (tmp_path / "etc/containerd/config.toml").write_text(original)
    (tmp_path / IMPORT_PATH.lstrip("/")).write_text(runtime)
    (tmp_path / runtime_installer.SHIM_CONFIG.lstrip("/")).write_text("old shim configuration")
    for name in ("containerd", "crictl"):
        (tmp_path / "usr/bin" / name).touch()
    calls = []

    def command(host: Path, arguments: list[str], timeout: int = 90) -> str:
        calls.append(arguments)
        if arguments[-2:] == ["config", "dump"]:
            return runtime
        if arguments[-1] == "info":
            return json.dumps(
                {
                    "config": {
                        "containerd": {
                            "runtimes": {"runsc": {"runtimeType": "io.containerd.runsc.v1"}}
                        }
                    }
                }
            )
        return ""

    monkeypatch.setattr(runtime_installer, "install_distribution", lambda *args: False)
    monkeypatch.setattr(runtime_installer, "host_command", command)
    runtime_installer.reconcile(tmp_path, "20261109.0", "0" * 128)
    assert not any("restart" in args for args in calls)
    assert (tmp_path / runtime_installer.SHIM_CONFIG.lstrip("/")).read_text() == shim
