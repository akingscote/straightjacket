import json
import threading

import httpx
import psycopg
import pytest
from conftest import ACTOR, batch

from straightjacket_engine import kafka
from straightjacket_engine.kafka import project_messages, query_messages
from straightjacket_engine.models import encoded, identity
from straightjacket_engine.store import Store


class Message:
    def __init__(self, value: bytes, partition: int = 0, offset: int = 0):
        self.payload, self.part, self.position = value, partition, offset

    def value(self):
        return self.payload

    def topic(self):
        return "sj.observations.v1"

    def partition(self):
        return self.part

    def offset(self):
        return self.position

    def error(self):
        return None


class Consumer:
    def __init__(self, store):
        self.store = store
        self.committed = []

    def commit(self, *, offsets, asynchronous):
        assert asynchronous is False
        with self.store.connect() as db:
            assert db.execute("SELECT count(*) AS n FROM query_receipts").fetchone()["n"] == 2
        self.committed = offsets
        return offsets


def observations(store):
    store.ingest(batch(), ACTOR)
    store.ingest(batch(2), ACTOR)
    with store.connect() as db:
        return [row["data"] for row in db.execute("SELECT data FROM events ORDER BY id")]


def test_query_batches_insert_once_and_commit_only_after_database_receipts(store: Store) -> None:
    values = observations(store)
    messages = [Message(encoded(values[0]), 0, 7), Message(encoded(values[1]), 1, 11)]
    calls = []

    def insert(request):
        calls.append(request)
        assert len(request.content.splitlines()) == 2
        with store.connect() as db:
            assert db.execute("SELECT count(*) AS n FROM query_receipts").fetchone()["n"] == 0
        return httpx.Response(200)

    consumer = Consumer(store)
    with httpx.Client(
        base_url="https://clickhouse.invalid", transport=httpx.MockTransport(insert)
    ) as client:
        project_messages(store, consumer, messages, client)
    assert len(calls) == 1
    assert {(p.partition, p.offset) for p in consumer.committed} == {(0, 8), (1, 12)}


@pytest.mark.parametrize("failure", ["http", "receipt"])
def test_projection_failures_never_advance_kafka_offsets(store: Store, failure: str) -> None:
    values = observations(store)
    if failure == "receipt":
        values[1]["event_id"] = "missing-authoritative-event"
    consumer = Consumer(store)
    with httpx.Client(
        base_url="https://clickhouse.invalid",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(503 if failure == "http" else 200)
        ),
    ) as client:
        with pytest.raises(
            httpx.HTTPStatusError if failure == "http" else psycopg.errors.ForeignKeyViolation
        ):
            project_messages(
                store,
                consumer,
                [Message(encoded(value), 0, i) for i, value in enumerate(values)],
                client,
            )
    assert consumer.committed == []
    with store.connect() as db:
        assert db.execute("SELECT count(*) AS n FROM query_receipts").fetchone()["n"] == 0


def test_query_byte_boundary_keeps_the_unprocessed_message_for_next_batch() -> None:
    first = Message(b"a" * 3_000_000, 0, 1)
    second = Message(b"b" * 2_000_000, 0, 2)

    class Poller:
        def poll(self, timeout):
            return second

    messages, carry = query_messages(Poller(), first, threading.Event())
    assert messages == [first]
    assert carry is second


def test_invalid_projection_is_durably_quarantined_before_offset_commit(store: Store) -> None:
    message = Message(json.dumps({"schema_version": 2}).encode(), 1, 19)

    class PoisonConsumer:
        def commit(self, *, offsets, asynchronous):
            with store.connect() as db:
                row = db.execute(
                    "SELECT data FROM outbox WHERE topic='sj.quarantine.v1'"
                ).fetchone()
                assert row["data"]["offset"] == "19"
            assert offsets[0].offset == 20
            return offsets

    def unexpected(request):
        pytest.fail("Invalid metadata must not be sent to ClickHouse")

    with httpx.Client(
        base_url="https://clickhouse.invalid", transport=httpx.MockTransport(unexpected)
    ) as client:
        project_messages(store, PoisonConsumer(), [message], client)


@pytest.mark.parametrize("failure", [False, True])
def test_outbox_batches_acknowledge_all_records_before_marking_published(
    store: Store, monkeypatch: pytest.MonkeyPatch, failure: bool
) -> None:
    values = observations(store)
    stop = threading.Event()
    sent = []

    class Producer:
        def __init__(self, _configuration):
            self.callbacks = []
            self.flushes = 0

        def produce(self, topic, *, key, value, on_delivery):
            sent.append((topic, key, json.loads(value)))
            self.callbacks.append(on_delivery)

        def flush(self, timeout):
            self.flushes += 1
            assert self.flushes == 1
            assert len(sent) == 2
            with store.connect() as db:
                assert (
                    db.execute(
                        "SELECT count(*) AS n FROM outbox WHERE published_at IS NOT NULL"
                    ).fetchone()["n"]
                    == 0
                )
            for index, callback in enumerate(self.callbacks):
                callback("delivery-failed" if failure and index == 1 else None, None)
            stop.set()
            return 0

    monkeypatch.setattr(kafka, "configuration", lambda: {})
    monkeypatch.setattr(kafka, "Producer", Producer)
    monkeypatch.setattr(kafka, "stop_event", lambda: stop)
    if failure:
        with pytest.raises(RuntimeError, match="durable outbox remains pending"):
            kafka.outbox_worker(store)
    else:
        kafka.outbox_worker(store)
    assert {row[2]["event_id"] for row in sent} == {value["event_id"] for value in values}
    for _, key, value in sent:
        position = value["source_position"]
        assert (
            key
            == identity(value["cluster_uid"], position["broker_id"], position["source"]).encode()
        )
    with store.connect() as db:
        assert db.execute(
            "SELECT count(*) AS n FROM outbox WHERE published_at IS NOT NULL"
        ).fetchone()["n"] == (0 if failure else 2)
