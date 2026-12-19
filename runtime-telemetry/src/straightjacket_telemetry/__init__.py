"""Versioned, companion-independent gVisor observation interfaces."""

from pathlib import Path

SCHEMA_VERSION = 1
RUNTIME_LEVELS = ("warning", "info", "debug")


def node_script() -> str:
    return Path(__file__).with_name("node.py").read_text()


def installer_files(*, inspection: bool = False) -> dict[str, str]:
    return {
        "telemetry-" + name: Path(__file__).with_name(name).read_text()
        for name in (
            "__init__.py",
            "wire.py",
            "policy.py",
            "agent.py",
            "node.py",
            "node_client.py",
            "packet.py",
            "node_packet.py",
            *(["inspection_identity.py"] if inspection else []),
        )
    }
