from pathlib import Path

import pytest

from straightjacket_sandbox_controller import controller


@pytest.fixture(autouse=True)
def isolate_host_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(controller, "STATE_DIRECTORY", tmp_path)
