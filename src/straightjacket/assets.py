"""Load version-controlled deployment assets independently of the working directory."""

from pathlib import Path
from typing import Any

import yaml

ASSET_ROOT = Path(__file__).resolve().parents[2] / "assets"


def read_text(relative_path: str) -> str:
    return (ASSET_ROOT / relative_path).read_text(encoding="utf-8")


def read_yaml(relative_path: str) -> dict[str, Any]:
    value = yaml.safe_load(read_text(relative_path))
    if not isinstance(value, dict):
        raise ValueError(f"{relative_path} must contain a YAML mapping.")
    return value
