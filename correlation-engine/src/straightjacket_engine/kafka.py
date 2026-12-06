"""Bounded Kafka delivery with durable DB acknowledgement and visible poison records."""

import json
import logging
import os
import re
import signal
import ssl
import threading
import time
from typing import Any

import httpx
from confluent_kafka import Consumer, KafkaError, KafkaException, Producer, TopicPartition
from pydantic import ValidationError

from .judge import DeterministicJudge
from .models import Assessment, Finding, encoded, identity
from .store import Conflict, Store

LOG = logging.getLogger(__name__)


def configuration() -> dict[str, Any]:
    return {
        "bootstrap.servers": os.environ["ENGINE_KAFKA_BOOTSTRAP"],
        "security.protocol": "SASL_SSL",
        "sasl.mechanism": "PLAIN",
        "sasl.username": os.environ["ENGINE_KAFKA_USERNAME"],
        "sasl.password": os.environ["ENGINE_KAFKA_PASSWORD"],
        "ssl.ca.location": os.environ["ENGINE_CA_FILE"],
        "enable.ssl.certificate.verification": True,
        "socket.timeout.ms": 10_000,
        "message.max.bytes": 4_194_304,
    }


def publish(producer: Producer, rows: list[dict[str, Any]]) -> None:
    result: list[Any] = []
    for row in rows:
        topic, value = row["topic"], row["data"]
        partition_key = row["key"]
        if topic == "sj.observations.v1":
            position = value["source_position"]
            partition_key = identity(
                value["cluster_uid"], position["broker_id"], position["source"]
            )
        producer.produce(
            topic,
            key=partition_key.encode(),
            value=encoded(value),
            on_delivery=lambda error, _message: result.append(error),
        )
    remaining = producer.flush(15)
    if remaining or len(result) != len(rows) or any(error is not None for error in result):
        raise RuntimeError("Kafka did not acknowledge delivery; durable outbox remains pending.")


def stop_event() -> threading.Event:
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda _signal, _frame: stop.set())
    return stop


def outbox_worker(store: Store) -> None:
    producer = Producer(
        {
            **configuration(),
            "acks": "all",
            "enable.idempotence": True,
            "delivery.timeout.ms": 15_000,
            "queue.buffering.max.messages": 128,
            "queue.buffering.max.kbytes": 8192,
        }
    )
    stop = stop_event()
    while not stop.is_set():
        with store.connect() as db:
            candidates = db.execute(
                "SELECT * FROM outbox WHERE published_at IS NULL "
                "ORDER BY id LIMIT 128 FOR UPDATE SKIP LOCKED"
            ).fetchall()
            rows: list[dict[str, Any]] = []
            size = 0
            for row in candidates:
                length = len(encoded(row["data"]))
                if rows and size + length > 4_194_304:
                    break
                rows.append(row)
                size += length
            if rows:
                publish(producer, rows)
                db.execute(
                    "UPDATE outbox SET published_at=now() WHERE id=ANY(%s)",
                    ([row["id"] for row in rows],),
                )
        if not rows:
            stop.wait(0.25)


def consume(store: Store, role: str) -> None:
    if role == "query":
        consume_query(store)
        return
    topics = {
        "coordinator": ["sj.findings.v1", "sj.judge.results.v1", "sj.errors.v1"],
        "judge": ["sj.judge.requests.v1"],
    }[role]
    consumer = Consumer(
        {
            **configuration(),
            "group.id": f"straightjacket-{role}-v1",
            "enable.auto.commit": False,
            "auto.offset.reset": "earliest",
            "max.poll.interval.ms": 120_000,
            "fetch.message.max.bytes": 4_194_304,
            "queued.max.messages.kbytes": 8192,
        }
    )
    stop = stop_event()
    consumer.subscribe(topics)
    try:
        while not stop.is_set():
            message = consumer.poll(1)
            if message is None:
                continue
            error = message.error()
            if error is not None:
                if error.code() == KafkaError._PARTITION_EOF:
                    continue
                raise KafkaException(error)
            raw = message.value()
            if raw is None or len(raw) > 4_194_304:
                raise ValueError("Kafka record has no value or exceeds the size budget.")
            key = identity(message.topic(), message.partition(), message.offset())
            try:
                value = json.loads(raw)
                if not isinstance(value, dict):
                    raise ValueError("Kafka message must be an object.")
                if role == "coordinator":
                    if message.topic() == "sj.findings.v1":
                        store.record_finding(Finding.model_validate(value))
                    elif message.topic() == "sj.judge.results.v1":
                        store.accept_assessment(Assessment.model_validate(value))
                    else:
                        code = value.get("code")
                        if value.get("schema_version") != 1 or not isinstance(code, str):
                            raise ValueError("Invalid Flink report.")
                        if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code):
                            raise ValueError("Invalid Flink report code.")
                        with store.connect() as db:
                            store.error(db, "flink", f"Flink report: {code}.", key)
                elif role == "judge":
                    result = DeterministicJudge().assess(value)
                    with store.connect() as db:
                        db.execute("SELECT pg_advisory_xact_lock(73510402)")
                        store.enqueue(
                            db, "sj.judge.results.v1", result.assessment_id, result.model_dump()
                        )
            except (ValueError, KeyError, TypeError, ValidationError, Conflict):
                quarantine(store, role, message, raw)
            consumer.commit(message=message, asynchronous=False)
    finally:
        consumer.close()


def quarantine(store: Store, role: str, message: Any, raw: bytes) -> None:
    key = identity(message.topic(), message.partition(), message.offset())
    with store.connect() as db:
        db.execute("SELECT pg_advisory_xact_lock(73510402)")
        store.error(db, role, "Malformed/conflicting input quarantined; no action.", key)
        store.enqueue(
            db,
            "sj.quarantine.v1",
            key,
            {
                "schema_version": 1,
                "source_topic": message.topic(),
                "partition": message.partition(),
                "offset": str(message.offset()),
                "digest": identity(raw.hex()),
                "reason": "invalid-contract",
            },
        )
    LOG.error("Quarantined invalid %s message at %s", role, key)


def projection(event: dict[str, Any]) -> bytes:
    if event.get("schema_version") != 1 or not isinstance(event.get("event_id"), str):
        raise ValueError("Unsupported event projection.")
    projected = {
        "event_id": event["event_id"],
        "cluster_uid": event["cluster_uid"],
        "signal": event["signal"],
        "mode": event["mode"],
        "ingested_time_ns": event["ingested_time_ns"],
        "raw_ref": event["raw_ref"],
        "entities": json.dumps(event["entities"]),
    }
    result = encoded(projected) + b"\n"
    if len(result) > 4_194_304:
        raise ValueError("Projection exceeds the transport byte budget.")
    return result


def project_messages(
    store: Store, consumer: Consumer, messages: list[Any], client: httpx.Client
) -> None:
    rows = []
    for message in messages:
        raw = message.value()
        try:
            if raw is None or len(raw) > 4_194_304:
                raise ValueError("Kafka record has no value or exceeds its size budget.")
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise ValueError("Kafka message must be an object.")
            rows.append((value["event_id"], projection(value)))
        except (ValueError, KeyError, TypeError):
            quarantine(store, "query", message, raw or b"")
    pending = bytearray()
    for _, row in rows:
        if pending and len(pending) + len(row) > 4_194_304:
            send_projection(client, bytes(pending))
            pending.clear()
        pending.extend(row)
    if pending:
        send_projection(client, bytes(pending))
    if rows:
        with store.connect() as db, db.cursor() as cursor:
            cursor.executemany(
                "INSERT INTO query_receipts(event_id) VALUES(%s) ON CONFLICT DO NOTHING",
                [(event_id,) for event_id, _ in rows],
            )
    offsets: dict[tuple[str, int], int] = {}
    for message in messages:
        key = (message.topic(), message.partition())
        offsets[key] = max(offsets.get(key, 0), message.offset() + 1)
    committed = consumer.commit(
        offsets=[
            TopicPartition(topic, partition, offset)
            for (topic, partition), offset in offsets.items()
        ],
        asynchronous=False,
    )
    if (
        committed is None
        or any(part.error is not None for part in committed)
        or {(part.topic, part.partition): part.offset for part in committed} != offsets
    ):
        raise RuntimeError("Kafka did not acknowledge the exact projected partition offsets.")


def send_projection(client: httpx.Client, body: bytes) -> None:
    response = client.post(
        "",
        params={"query": "INSERT INTO straightjacket.events FORMAT JSONEachRow"},
        content=body,
    )
    response.raise_for_status()


def query_messages(consumer: Consumer, first: Any, stop: threading.Event) -> tuple[list[Any], Any]:
    messages = [first]
    size = len(first.value() or b"")
    deadline = time.monotonic() + 2
    while len(messages) < 128 and not stop.is_set() and time.monotonic() < deadline:
        message = consumer.poll(min(0.2, max(0, deadline - time.monotonic())))
        if message is None:
            continue
        error = message.error()
        if error is not None:
            if error.code() == KafkaError._PARTITION_EOF:
                continue
            raise KafkaException(error)
        length = len(message.value() or b"")
        if size + length > 4_194_304:
            return messages, message
        messages.append(message)
        size += length
    return messages, None


def consume_query(store: Store) -> None:
    consumer = Consumer(
        {
            **configuration(),
            "group.id": "straightjacket-query-v1",
            "enable.auto.commit": False,
            "enable.auto.offset.store": False,
            "auto.offset.reset": "earliest",
            "max.poll.interval.ms": 120_000,
            "fetch.message.max.bytes": 4_194_304,
            "queued.max.messages.kbytes": 8192,
        }
    )
    stop = stop_event()
    consumer.subscribe(["sj.observations.v1"])
    url = os.environ["ENGINE_CLICKHOUSE_URL"]
    if not url.startswith("https://"):
        consumer.close()
        raise ValueError("ClickHouse transport must verify HTTPS.")
    carry = None
    try:
        with httpx.Client(
            base_url=url,
            verify=ssl.create_default_context(cafile=os.environ["ENGINE_CA_FILE"]),
            timeout=15,
            trust_env=False,
            auth=(
                os.environ["ENGINE_CLICKHOUSE_USERNAME"],
                os.environ["ENGINE_CLICKHOUSE_PASSWORD"],
            ),
        ) as client:
            while not stop.is_set():
                message = carry if carry is not None else consumer.poll(1)
                carry = None
                if message is None:
                    continue
                error = message.error()
                if error is not None:
                    if error.code() == KafkaError._PARTITION_EOF:
                        continue
                    raise KafkaException(error)
                messages, carry = query_messages(consumer, message, stop)
                project_messages(store, consumer, messages, client)
    finally:
        consumer.close()
