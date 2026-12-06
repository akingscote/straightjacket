import asyncio
import ssl
from contextlib import aclosing
from pathlib import Path

import httpx
import pytest
from conftest import batch

from straightjacket_engine.bridge import (
    Cursors,
    Endpoint,
    batch_for_records,
    grouped_records,
    run_bridge,
    validate_context,
)


def receipt(value) -> dict:
    return {
        "batch_id": value.batch_id,
        "producer_id": value.producer_id,
        "cluster_uid": value.cluster_uid,
        "broker_id": value.broker_id,
        "source": value.source,
        "sequence": value.last_sequence,
    }


def test_ambiguous_request_survives_restart_without_cursor_advance(tmp_path: Path) -> None:
    original = batch()
    state = Cursors(tmp_path, "broker-test", "cluster-test", "broker-test")
    state.prepare(original)
    state.close()
    recovered = Cursors(tmp_path, "broker-test", "cluster-test", "broker-test")
    try:
        assert recovered.sequence("network") == "0"
        assert recovered.pending("network") == original
        wrong = receipt(original) | {"broker_id": "replaced"}
        with pytest.raises(ValueError, match="acknowledgement"):
            recovered.accepted(original, wrong)
        recovered.accepted(original, receipt(original))
        assert recovered.sequence("network") == "1"
        assert recovered.pending("network") is None
    finally:
        recovered.close()
    with pytest.raises(ValueError, match="another enrollment"):
        Cursors(tmp_path, "broker-test", "cluster-test", "replaced-broker")


@pytest.mark.parametrize("context", ["", " ", " selected "])
def test_missing_context_cannot_fall_back_to_current_cluster(context: str) -> None:
    with pytest.raises(ValueError, match="explicit nonblank"):
        validate_context(context, None)


def test_bridge_forwards_only_selected_sources_and_commits_their_cursors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    subscribed = []
    submitted = []
    closed = []

    async def binary():
        return "kubectl"

    class Kube:
        def __init__(self, binary, context, kubeconfig):
            self.cluster_uid = context

        async def connect(self):
            pass

    class Client:
        def __init__(self, socket, cluster_uid, broker_id):
            pass

        async def events(self, source, *, after):
            assert source in ("network", "dns"), "Disabled source was subscribed"
            assert after == 0
            subscribed.append(source)
            yield batch().records[0].model_dump() | {"source": source}

    class Ingress:
        def __init__(self, url, ca, engine):
            pass

        async def submit(self, value):
            submitted.append(value.source)
            return receipt(value)

        async def close(self):
            closed.append(True)

    monkeypatch.setattr("straightjacket_engine.bridge.kubectl", binary)
    monkeypatch.setattr("straightjacket_engine.bridge.Kubernetes", Kube)
    monkeypatch.setattr("straightjacket_engine.bridge.Client", Client)
    monkeypatch.setattr("straightjacket_engine.bridge.Endpoint", Ingress)
    asyncio.run(
        run_bridge(
            context="cluster-test",
            kubeconfig=None,
            cluster_uid="cluster-test",
            engine_context="engine-test",
            engine_kubeconfig=None,
            engine_cluster_uid="engine-test",
            broker_id="broker-test",
            socket=tmp_path / "fake.sock",
            state=tmp_path,
            producer="broker-test",
            url="https://127.0.0.1:18443",
            ca=tmp_path / "fake-ca",
            sources=("network", "dns"),
        )
    )
    assert sorted(subscribed) == sorted(submitted) == ["dns", "network"]
    assert closed == [True]
    state = Cursors(
        tmp_path, "broker-test", "cluster-test", "broker-test", sources=("network", "dns")
    )
    try:
        assert state.sequence("network") == state.sequence("dns") == "1"
        with pytest.raises(ValueError, match="Unknown source"):
            state.sequence("http")
    finally:
        state.close()


@pytest.mark.parametrize("sources", [(), ("dns", "dns"), ("invalid",)])
def test_bridge_rejects_invalid_source_selection_before_connecting(
    tmp_path: Path, sources: tuple[str, ...]
) -> None:
    with pytest.raises(ValueError, match="nonempty, unique subset"):
        asyncio.run(
            run_bridge(
                context="cluster-test",
                kubeconfig=None,
                cluster_uid="cluster-test",
                engine_context="engine-test",
                engine_kubeconfig=None,
                engine_cluster_uid="engine-test",
                broker_id="broker-test",
                socket=tmp_path / "fake.sock",
                state=tmp_path,
                producer="broker-test",
                url="https://127.0.0.1:18443",
                ca=tmp_path / "fake-ca",
                sources=sources,
            )
        )


def test_network_batching_preserves_all_positions_and_closes_idle_subscription() -> None:
    async def exercise():
        async def burst():
            for sequence in range(1, 41):
                yield batch(sequence).records[0].model_dump()

        groups = [group async for group in grouped_records(burst())]
        assert [len(group) for group in groups] == [32, 8]
        assert [record.sequence for group in groups for record in group] == [
            str(i) for i in range(1, 41)
        ]
        closed = asyncio.Event()

        async def idle():
            try:
                yield batch().records[0].model_dump()
                await asyncio.Event().wait()
            finally:
                closed.set()

        async with aclosing(grouped_records(idle())) as batches:
            first = await asyncio.wait_for(anext(batches), 1)
            assert first[0].sequence == "1"
        assert closed.is_set()

    asyncio.run(exercise())


def test_network_batching_preserves_explicit_replay_loss_and_byte_budget() -> None:
    async def exercise():
        async def records():
            yield batch().records[0].model_dump()
            yield {
                "schema_version": 1,
                "broker_id": "broker-test",
                "cluster_uid": "cluster-test",
                "source": "network",
                "sequence": None,
                "event": {"kind": "replay-loss", "first": 2, "last": 4},
            }
            for sequence in range(5, 9):
                yield batch(sequence, padding="x" * 100_000).records[0].model_dump()

        groups = [group async for group in grouped_records(records())]
        assert len(groups) == 2
        previous = "0"
        for group in groups:
            value = batch_for_records(group, "broker-test", previous)
            previous = value.last_sequence
        assert previous == "8"
        assert groups[0][1].event == {"kind": "replay-loss", "first": 2, "last": 4}

    asyncio.run(exercise())


@pytest.mark.parametrize("recover", [False, True])
def test_ingress_transport_retries_preserve_identity_and_have_a_finite_budget(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    recover: bool,
) -> None:
    context = ssl.create_default_context()
    monkeypatch.setattr(
        "straightjacket_engine.bridge.ssl.create_default_context", lambda **kw: context
    )
    monkeypatch.setattr("straightjacket_engine.bridge.RETRY_DELAYS", (0, 0))
    calls = []

    async def bearer(self):
        return "test-only"

    monkeypatch.setattr(Endpoint, "bearer", bearer)
    value = batch()

    def transport(request):
        calls.append(request.content)
        if recover and len(calls) == 2:
            return httpx.Response(200, json=receipt(value))
        raise httpx.ConnectError("owned tunnel temporarily unavailable", request=request)

    async def exercise():
        endpoint = Endpoint("https://127.0.0.1:18443", tmp_path / "fake-ca", object())
        await endpoint.client.aclose()
        endpoint.client = httpx.AsyncClient(transport=httpx.MockTransport(transport))
        try:
            if recover:
                assert await endpoint.submit(value) == receipt(value)
            else:
                with pytest.raises(httpx.ConnectError):
                    await endpoint.submit(value)
        finally:
            await endpoint.close()

    asyncio.run(exercise())
    assert len(calls) == (2 if recover else 3)
    assert len(set(calls)) == 1
