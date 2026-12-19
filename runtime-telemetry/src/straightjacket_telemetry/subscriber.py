"""Direct Kafka subscriptions. Live readers fan out; named groups resume and share work."""

import argparse
import json
import re
import secrets
import signal
import sys
import time
from collections.abc import Generator, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from confluent_kafka import OFFSET_INVALID, Consumer, KafkaException, TopicPartition
from confluent_kafka.admin import AdminClient

from .network_store import private_directory
from .signal_broker import settings, topic_description, verify_topic_id
from .subscriptions import HTTP_TOPIC, SIGNALS_TOPIC, Selector, coverage, identities, signal_name


@dataclass(frozen=True)
class Observation:
    topic: str
    topic_id: str
    partition: int
    offset: int
    mode: str
    frame: dict[str, Any]
    size: int

    def output(self, *, show_identities: bool = False, raw: bool = False) -> dict[str, Any]:
        result: dict[str, Any] = {
            "topic": self.topic,
            "topic_id": self.topic_id,
            "signal": signal_name(self.frame),
            "mode": self.mode,
            "partition": self.partition,
            "offset": str(self.offset),
            "bytes": self.size,
        }
        if report := coverage(self.frame):
            result["coverage"] = report
        if show_identities:
            result["identities"] = identities(self.frame)
        if raw:
            result["frame"] = self.frame
        return result


@dataclass(frozen=True)
class Profile:
    cluster_uid: str
    kafka_cluster_id: str
    brokers: str
    topics: dict[str, str]

    @classmethod
    def load(cls, directory: Path, selector: Selector) -> "Profile":
        if not directory.is_dir():
            raise ValueError("Missing private Kafka reader directory.")
        private_directory(directory)
        with (directory / "reader.json").open("rb") as config:
            data = config.read(16_385)
        if len(data) > 16_384:
            raise ValueError("Reader profile exceeds 16 KiB.")
        value = json.loads(data)
        if (
            not isinstance(value, dict)
            or set(value)
            != {"schema_version", "cluster_uid", "kafka_cluster_id", "brokers", "topics"}
            or type(value["schema_version"]) is not int
            or value["schema_version"] != 1
        ):
            raise ValueError("Invalid Kafka reader profile or schema version.")
        cluster, kafka = value["cluster_uid"], value["kafka_cluster_id"]
        if not all(
            isinstance(s, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,100}", s)
            for s in (cluster, kafka)
        ):
            raise ValueError("Missing or invalid workload or Kafka cluster identity.")
        if selector.cluster_uid is not None and selector.cluster_uid != cluster:
            raise ValueError("Reader profile belongs to another workload cluster.")
        brokers, topics = value["brokers"], value["topics"]
        if (
            not isinstance(brokers, list)
            or not 1 <= len(brokers) <= 16
            or not all(
                isinstance(b, str)
                and re.fullmatch(r"[a-zA-Z0-9.-]+:[1-9][0-9]{0,4}", b)
                and int(b.split(":")[1]) <= 65535
                for b in brokers
            )
        ):
            raise ValueError("Expected explicit Kafka bootstrap host:port addresses.")
        if not isinstance(topics, dict) or not topics or set(topics) - {HTTP_TOPIC, SIGNALS_TOPIC}:
            raise ValueError("Pin one or both supported signal topics.")
        for identifier in topics.values():
            verify_topic_id(identifier)
        if len(set(topics.values())) != len(topics):
            raise ValueError("Kafka topic IDs must be distinct.")
        wanted = {HTTP_TOPIC if name == "http" else SIGNALS_TOPIC for name in selector.signals}
        if selector.scheme:
            wanted = {HTTP_TOPIC}
        if wanted - topics.keys():
            raise ValueError("A requested signal topic is missing from the reader profile.")
        return cls(
            cluster,
            kafka,
            ",".join(brokers),
            {t: i for t, i in topics.items() if not wanted or t in wanted},
        )


def _positions(
    reader: Consumer, partitions: list[TopicPartition], *, resume: bool
) -> tuple[list[TopicPartition], dict[tuple[str, int], int]]:
    deadline = time.monotonic() + 10
    current = reader.committed(partitions, timeout=5) if resume and partitions else partitions
    heads: dict[tuple[str, int], int] = {}
    assigned = []
    for part in current:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or part.error is not None:
            raise RuntimeError("Could not establish Kafka positions.")
        bounds = reader.get_watermark_offsets(part, timeout=remaining)
        if bounds is None or not 0 <= bounds[0] <= bounds[1]:
            raise RuntimeError("Invalid Kafka partition bounds.")
        low, high = bounds
        start = high
        if resume:
            start = low if part.offset == OFFSET_INVALID else part.offset
            if not low <= start <= high:
                raise RuntimeError(
                    "Saved Kafka offset is outside retention; refusing a silent reset."
                )
        assigned.append(TopicPartition(part.topic, part.partition, start))
        heads[part.topic, part.partition] = high
    if heads.keys() != {(p.topic, p.partition) for p in partitions}:
        raise RuntimeError("Incomplete Kafka partition assignment.")
    return assigned, heads


def _commit(reader: Consumer, progress: dict[tuple[str, int], int]) -> None:
    offsets = [TopicPartition(t, p, n) for (t, p), n in progress.items()]
    result = reader.commit(offsets=offsets, asynchronous=False)
    if (
        not result
        or any(p.error is not None for p in result)
        or {(p.topic, p.partition): p.offset for p in result} != progress
    ):
        raise RuntimeError("Kafka did not confirm the exact subscriber offsets.")


@contextmanager
def subscribe(
    directory: Path, selector: Selector | None = None, *, group: str | None = None
) -> Iterator[Iterator[Observation]]:
    """Advance a named group's batch only when the caller finishes iterating it."""
    if group is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", group):
        raise ValueError("Invalid Kafka consumer group name.")
    selected = selector if selector is not None else Selector()
    profile = Profile.load(directory, selected)
    config = settings(profile.brokers, directory)
    admin = AdminClient(config)
    reader = Consumer(
        {
            **config,
            "group.id": group or "sj-live-" + secrets.token_hex(12),
            "enable.auto.commit": False,
            "enable.auto.offset.store": False,
            "auto.offset.reset": "error",
            "isolation.level": "read_committed",
            "queued.max.messages.kbytes": 8192,
            "partition.assignment.strategy": "range",
        }
    )
    heads: dict[tuple[str, int], int] = {}

    def verify() -> set[tuple[str, int]]:
        if reader.cluster_id(timeout=5) != profile.kafka_cluster_id:
            raise ValueError("Signal broker cluster identity mismatch.")
        return {
            (topic, p.id)
            for topic, identifier in profile.topics.items()
            for p in topic_description(admin, topic, identifier).partitions
        }

    def assign(client: Consumer, parts: list[TopicPartition]) -> None:
        if any((p.topic, p.partition) not in expected for p in parts):
            raise ValueError("Unexpected Kafka assignment; reopen the subscription.")
        positions, snapshot = _positions(client, parts, resume=group is not None)
        client.assign(positions)
        heads.clear()
        heads.update(snapshot)

    def records() -> Generator[Observation, None, None]:
        recheck = time.monotonic() + 10
        while True:
            if time.monotonic() >= recheck:
                if verify() != expected:
                    raise ValueError("Kafka partitions changed; reopen the subscription.")
                recheck = time.monotonic() + 10
            progress: dict[tuple[str, int], int] = {}
            for message in reader.consume(num_messages=64, timeout=0.2):
                if message.error() is not None:
                    raise KafkaException(message.error())
                topic, part, offset = message.topic(), message.partition(), message.offset()
                data = message.value()
                if (
                    topic is None
                    or part is None
                    or (topic, part) not in heads
                    or offset is None
                    or offset < 0
                    or not data
                    or len(data) > 512 * 1024
                ):
                    raise ValueError("Invalid signal data or unexpected Kafka position.")
                frame = json.loads(data)
                if (signal_name(frame) == "http") != (topic == HTTP_TOPIC):
                    raise ValueError("Unexpected signal topic.")
                if frame["source"].get("cluster_uid") != profile.cluster_uid:
                    raise ValueError("Signal workload cluster identity changed.")
                mode = "live" if topic == HTTP_TOPIC else frame.get("mode")
                if mode not in ("live", "replay"):
                    raise ValueError("Missing or invalid signal mode.")
                if selected.matches(frame):
                    yield Observation(
                        topic,
                        profile.topics[topic],
                        part,
                        offset,
                        "replay" if offset < heads[topic, part] else mode,
                        frame,
                        len(data),
                    )
                progress[topic, part] = offset + 1
            if group is not None and progress:
                _commit(reader, progress)

    with closing(reader):
        expected = verify()
        if group is None:
            # Manual assignment gives every live viewer every partition. No group rebalances.
            assign(reader, [TopicPartition(t, p) for t, p in sorted(expected)])
        else:
            reader.subscribe(list(profile.topics), on_assign=assign)
        with closing(records()) as stream:
            yield stream


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--reader-dir", type=Path, required=True, help="Private reader.json and mTLS mount"
    )
    parser.add_argument(
        "--group", help="Resume a named Kafka group; replicas in one group split partitions"
    )
    parser.add_argument(
        "--identities", action="store_true", help="Show workload identities without bodies"
    )
    parser.add_argument("--raw", action="store_true", help="Include sensitive frames")
    parser.add_argument("--acknowledge-sensitive", action="store_true", required=True)
    Selector.arguments(parser)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        with subscribe(args.reader_dir, Selector.from_args(args), group=args.group) as records:
            print("Direct Kafka subscriber started.", file=sys.stderr, flush=True)
            for item in records:
                event = item.output(show_identities=args.identities, raw=args.raw)
                print(json.dumps(event, separators=(",", ":")), flush=True)
    except KeyboardInterrupt:
        return
    except (OSError, ValueError, RuntimeError, KafkaException) as error:
        raise SystemExit(f"Subscription failed: {error}") from error


if __name__ == "__main__":
    main()
