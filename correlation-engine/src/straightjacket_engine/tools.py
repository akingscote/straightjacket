"""Engine-owned host tool pins; no dependency on the companion application."""

import os
import shutil
import tomllib
from pathlib import Path

from straightjacket_telemetry.kubernetes import capture


async def kubectl() -> str:
    mise = shutil.which("mise")
    if mise is None:
        raise RuntimeError("mise is required for the engine's explicit host integrations.")
    directory = Path(__file__).resolve().parents[2]
    pin = tomllib.loads((directory / "mise.toml").read_text())["tools"]["kubectl"]
    installation = Path(
        (
            await capture(
                [
                    mise,
                    "-C",
                    str(directory),
                    "where",
                    "kubectl@" + pin,
                ]
            )
        )
        .decode()
        .strip()
    ).resolve()
    binary = Path(
        (
            await capture(
                [
                    mise,
                    "-C",
                    str(directory),
                    "which",
                    "kubectl",
                ]
            )
        )
        .decode()
        .strip()
    )
    if (
        not binary.is_absolute()
        or not binary.resolve().is_relative_to(installation)
        or not os.access(binary, os.X_OK)
    ):
        raise RuntimeError("Install the engine's pinned kubectl explicitly through mise.")
    return str(binary)
