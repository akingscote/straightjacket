"""Common mTLS and topic identity checks for independent signal clients."""

import argparse
import asyncio
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

from confluent_kafka import KafkaError, Message, Producer, TopicCollection
from confluent_kafka.admin import AdminClient, ConfigResource, ResourceType, TopicDescription

from .network_store import private_directory
from .subscriptions import SIGNALS_TOPIC, signal_name


def verify_topic_id(value: str) -> None:
    # A 128-bit UUID leaves only two significant bits in the last base64 digit.
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"[a-zA-Z0-9_-]{21}[AQgw]", value)
        or value == "A" * 22
    ):
        raise ValueError("Expected the Kafka topic UUID in unpadded base64url.")


def settings(brokers: str, tls_dir: Path) -> dict[str, Any]:
    if not brokers or not tls_dir.is_dir():
        raise ValueError("Missing broker addresses or mTLS mount.")
    private_directory(tls_dir)
    return {
        "bootstrap.servers": brokers,
        "security.protocol": "SSL",
        "enable.ssl.certificate.verification": True,
        "ssl.endpoint.identification.algorithm": "https",
        "ssl.ca.location": str(tls_dir / "ca.crt"),
        "ssl.certificate.location": str(tls_dir / "tls.crt"),
        "ssl.key.location": str(tls_dir / "tls.key"),
        "allow.auto.create.topics": False,
        "enable.metrics.push": False,
        "socket.timeout.ms": 5000,
    }


def topic_description(admin: AdminClient, topic: str, topic_id: str) -> TopicDescription:
    result = admin.describe_topics(TopicCollection([topic]), request_timeout=5)[topic].result(6)
    # librdkafka prints standard base64; the Kafka CLI uses base64url.
    actual_id = str(result.topic_id).replace("+", "-").replace("/", "_")
    if actual_id != topic_id or not 1 <= len(result.partitions) <= 256:
        raise ValueError("Signal topic unavailable or replaced.")
    return result


class Writer:
    """Non-HTTP sources never acknowledge, pause or resume workload execution."""

    def __init__(self, args: argparse.Namespace) -> None:
        verify_topic_id(args.topic_id)
        if not args.kafka_cluster_id:
            raise ValueError("Missing broker cluster identity.")
        config = settings(args.brokers, args.tls_dir)
        self.topic_id = args.topic_id
        self.cluster_id = args.kafka_cluster_id
        self.admin = AdminClient(config)
        self.client = Producer(
            {
                **config,
                "enable.idempotence": True,
                "acks": "all",
                "delivery.timeout.ms": 10_000,
                "queue.buffering.max.kbytes": 16384,
                "queue.buffering.max.messages": 1024,
                "message.max.bytes": 524288,
            }
        )

    def verify(self) -> None:
        if self.client.cluster_id(timeout=5) != self.cluster_id:
            raise ValueError("Signal writer Kafka cluster identity mismatch.")
        resource = ConfigResource(ResourceType.TOPIC, SIGNALS_TOPIC)
        configs = self.admin.describe_configs([resource], request_timeout=5)[resource].result(6)
        minimum = int(configs["min.insync.replicas"].value)
        if (
            minimum < 2
            or configs["cleanup.policy"].value != "delete"
            or configs["unclean.leader.election.enable"].value != "false"
            or any(int(configs[k].value) <= 0 for k in ("retention.ms", "retention.bytes"))
        ):
            raise ValueError("Unsafe signal log durability or retention settings.")
        description = topic_description(self.admin, SIGNALS_TOPIC, self.topic_id)
        if any(
            len(p.replicas) < 3 or len(p.isr) < minimum or not p.leader
            for p in description.partitions
        ):
            raise ValueError("Insufficient signal topic replication.")

    async def monitor(self) -> None:
        while True:
            await asyncio.sleep(10)
            await asyncio.to_thread(self.verify)

    async def send(self, record: dict[str, Any]) -> None:
        source = signal_name(record)
        if source == "http":
            raise ValueError("HTTP commits belong to the blocking inspection gate.")
        position = record["position"]
        stream = position["stream_id"]
        key = json.dumps([record["source"]["cluster_uid"], source, stream], separators=(",", ":"))
        event_id = hashlib.sha256(
            json.dumps([key, position], sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        value = json.dumps(
            {**record, "event_id": event_id}, allow_nan=False, separators=(",", ":")
        ).encode()
        if len(value) > 512 * 1024:
            raise ValueError("Signal envelope exceeds 512 KiB.")
        confirmed = asyncio.get_running_loop().create_future()

        def receipt(error: KafkaError | None, message: Message) -> None:
            if confirmed.done():
                return
            if error is not None or message.topic() != SIGNALS_TOPIC or message.offset() is None:
                confirmed.set_exception(RuntimeError("Signal publication was not confirmed."))
            else:
                confirmed.set_result(None)

        self.client.produce(SIGNALS_TOPIC, key=key.encode(), value=value, on_delivery=receipt)
        try:
            async with asyncio.timeout(12):
                while not confirmed.done():
                    self.client.poll(0)
                    if not confirmed.done():
                        await asyncio.sleep(0.002)
                await confirmed
        finally:
            if not confirmed.done():
                confirmed.cancel()

    def close(self) -> None:
        try:
            if self.client.flush(5):
                raise RuntimeError("Pending Kafka signals were not confirmed during shutdown.")
        finally:
            self.client.close()


def observation(
    cluster_uid: str,
    signal: str,
    position: dict[str, Any],
    event: dict[str, Any],
    targets: list[dict[str, Any]],
    *,
    mode: str = "live",
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "signal": signal,
        "position": position,
        "source": {"cluster_uid": cluster_uid},
        "targets": targets,
        "observed_time_ns": str(time.time_ns()),
        "mode": mode,
        "event": event,
    }
