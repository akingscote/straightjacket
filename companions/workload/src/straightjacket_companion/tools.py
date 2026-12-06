"""Resolve and install only the tool pins owned by the companion."""

import os
import shlex
import shutil
import tomllib
from pathlib import Path
from typing import Any

from straightjacket_companion.processes import OperationError, Processes

BINARIES = {
    "kubectl": ("kubectl", "kubectl"),
    "azure": ("azure-cli", "az"),
    "kubelogin": ("http:kubelogin", "kubelogin"),
    "cilium": ("cilium-cli", "cilium"),
    "hubble": ("aqua:cilium/hubble", "hubble"),
    "tetra": ("github:cilium/tetragon", "tetra"),
    "kyverno": ("kyverno", "kyverno"),
    "k9s": ("k9s", "k9s"),
    "go": ("go", "go"),
}


class Tools:
    def __init__(self, repository: Path, processes: Processes) -> None:
        mise = shutil.which("mise")
        if mise is None:
            raise RuntimeError(
                "mise is required to load the companion. Install mise, then run mise run companion."
            )
        self.mise = mise
        self.directory = repository / "companions/workload"
        self.processes = processes
        self.pins = tomllib.loads((self.directory / "mise.live.toml").read_text())["tools"]
        self._paths: dict[str, str] = {}

    @property
    def prefix(self) -> list[str]:
        return [self.mise, "-C", str(self.directory), "-E", "live"]

    @property
    def environment(self) -> dict[str, str]:
        paths = list(dict.fromkeys(str(Path(path).parent) for path in self._paths.values()))
        return {
            **os.environ,
            "PATH": os.pathsep.join([*paths, os.environ.get("PATH", "")]),
            "MISE_AUTO_INSTALL": "0",
            "MISE_EXEC_AUTO_INSTALL": "0",
            "AZURE_EXTENSION_USE_DYNAMIC_INSTALL": "no",
        }

    async def resolve(self, key: str) -> str:
        if key not in BINARIES:
            raise OperationError("Unknown managed tool.", 422)
        if key not in self._paths:
            binary = BINARIES[key][1]
            try:
                output = await self.processes.capture(
                    [*self.prefix, "which", binary], env=self.environment, timeout=15, limit=4096
                )
            except OperationError as error:
                raise OperationError(
                    f"{binary} is not available at the companion's pinned version. "
                    "Install it in Cluster > Managed CLI tools. " + error.detail,
                    409,
                ) from error
            path = output.decode().strip()
            if not Path(path).is_absolute() or not os.access(path, os.X_OK):
                raise OperationError(f"mise returned an invalid executable for {binary}.", 503)
            self._paths[key] = path
        return self._paths[key]

    async def inventory(self) -> list[dict[str, Any]]:
        result = []
        for key, (tool, binary) in BINARIES.items():
            pin = self.pins[tool]
            version = pin["version"] if isinstance(pin, dict) else pin
            try:
                await self.resolve(key)
            except OperationError as error:
                result.append(
                    {
                        "id": key,
                        "binary": binary,
                        "version": version,
                        "installed": False,
                        "error": error.detail,
                    }
                )
            else:
                result.append({"id": key, "binary": binary, "version": version, "installed": True})
        return result

    def install_command(self, keys: list[str]) -> list[str]:
        if not keys or len(keys) > len(BINARIES) or any(key not in BINARIES for key in keys):
            raise OperationError("Choose tools from the pinned companion tool list.", 422)
        return [*self.prefix, "install", "--yes", *dict.fromkeys(BINARIES[key][0] for key in keys)]

    def invalidate(self) -> None:
        self._paths.clear()

    def recipe(self, key: str, arguments: list[str]) -> str:
        return shlex.join(
            [
                "mise",
                "-C",
                str(self.directory),
                "-E",
                "live",
                "exec",
                "--",
                BINARIES[key][1],
                *arguments,
            ]
        )
