from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from straightjacket_companion.app import create_app

REPOSITORY = Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def isolate_repository_bundles(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRAIGHTJACKET_PROFILE_DIRECTORY", str(tmp_path / "assets/profiles"))


def fake_contexts() -> dict:
    return {
        "status": "available",
        "contexts": ["straightjacket-dev", "other-local-context"],
        "error": None,
    }


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(
        create_app(tmp_path / "catalog.db", REPOSITORY, context_reader=fake_contexts),
        base_url="http://localhost",
    ) as client:
        yield client
