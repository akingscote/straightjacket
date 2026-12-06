import asyncio
import threading

import httpx
import pytest
from conftest import ACTOR, batch
from fastapi.testclient import TestClient

from straightjacket_engine.api import create_app
from straightjacket_engine.auth import Principal
from straightjacket_engine.bridge import batch_for
from straightjacket_engine.store import Store


class Auth:
    def authenticate(self, bearer: str) -> Principal:
        if bearer != "test-reader":
            raise PermissionError("Invalid test credential.")
        return Principal("reader", frozenset({"read"}))


def test_api_is_not_unauthenticated_companion_and_rejects_cross_origin(store: Store) -> None:
    with TestClient(create_app(store, Auth()), base_url="https://localhost") as client:
        assert client.get("/v1/incidents").status_code == 403
        headers = {"Authorization": "Bearer test-reader"}
        assert client.get("/v1/incidents", headers=headers).status_code == 200
        assert (
            client.get(
                "/v1/incidents", headers=headers | {"Origin": "https://hostile.example"}
            ).status_code
            == 403
        )
        assert client.post("/v1/ingest/batches", json={}, headers=headers).status_code == 403
        response = client.get("/v1/telemetry", headers=headers)
        assert response.status_code == 200
        assert response.json() == {"sources": [], "control_enabled": False}
        assert client.get("/v1/telemetry").status_code == 403
        assert "no-store" in response.headers["cache-control"]
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
        for path in ("/", "/static/app.js", "/static/style.css", "/static/index.html"):
            assert client.get(path).status_code == 404
        assert client.get("/healthz").status_code == 200


def test_telemetry_status_separates_acceptance_projection_and_source_coverage(store: Store) -> None:
    network = batch()
    store.ingest(network, ACTOR)
    native = batch_for(
        {
            "schema_version": 1,
            "broker_id": "broker-test",
            "cluster_uid": "cluster-test",
            "source": "activity",
            "sequence": "1",
            "event": {"kind": "collector-loss", "origin": {"stream_id": "capture"}, "count": 7},
        },
        "broker-test",
        "0",
    )
    store.ingest(native, ACTOR)
    with store.connect() as db:
        db.execute(
            "INSERT INTO query_receipts(event_id) VALUES(%s)", (network.records[0].event_id(),)
        )
    with TestClient(create_app(store, Auth()), base_url="https://localhost") as client:
        response = client.get("/v1/telemetry", headers={"Authorization": "Bearer test-reader"})
        assert response.status_code == 200
        rows = {row["source"]: row for row in response.json()["sources"]}
        assert rows["activity"]["accepted"] == 1
        assert rows["activity"]["projected"] == 0
        assert rows["activity"]["coverage_records"] == 1
        assert rows["activity"]["latest_projection"] is None
        assert rows["network"]["projected"] == 1
        assert rows["network"]["coverage_records"] == 0
        assert rows["network"]["latest_projection"] is not None
        assert all(row["mode"] == "live" and "facts" not in row for row in rows.values())


def test_slow_evidence_write_does_not_block_the_api_event_loop(
    store: Store,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entered, release = threading.Event(), threading.Event()

    class Writer:
        def authenticate(self, bearer):
            assert bearer == "test-writer"
            return Principal(ACTOR, frozenset({"ingest"}))

    def blocked_ingest(value, actor):
        assert actor == ACTOR
        entered.set()
        if not release.wait(2):
            raise RuntimeError("The API event loop could not service health during a write")
        return {"batch_id": value.batch_id}

    monkeypatch.setattr(store, "ingest", blocked_ingest)

    async def exercise():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=create_app(store, Writer())),
            base_url="https://localhost",
        ) as client:
            request = asyncio.create_task(
                client.post(
                    "/v1/ingest/batches",
                    json=batch().model_dump(),
                    headers={"Authorization": "Bearer test-writer"},
                )
            )
            try:
                assert await asyncio.to_thread(entered.wait, 1)
                response = await asyncio.wait_for(client.get("/healthz"), 1)
                assert response.status_code == 200
            finally:
                release.set()
            assert (await request).status_code == 200

    asyncio.run(exercise())
