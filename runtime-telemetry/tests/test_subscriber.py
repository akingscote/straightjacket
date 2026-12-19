import json
from types import SimpleNamespace

import pytest

from straightjacket_telemetry.subscriptions import HTTP_TOPIC, SIGNALS_TOPIC, Selector

pytest.importorskip("confluent_kafka")

from straightjacket_telemetry import subscriber as sdk  # noqa: E402

HTTP_ID = "AAAAAAAAAAEAAAAAAAAAAg"
SIGNALS_ID = "AAAAAAAAAAEAAAAAAAAAAw"


def test_scope_filters_use_one_target_and_distinguish_shared_sandbox_membership():
    cid, sandbox = "b" * 64, "a" * 64
    source = {
        "cluster_uid": "lab",
        "namespace": "team",
        "pod": "worker",
        "pod_uid": "original",
        "sandbox_id": sandbox,
        "containers": {"worker": cid, "helper": "c" * 64},
    }
    http = {"schema_version": 1, "source": source, "exchange_id": "exchange", "scheme": "https"}
    assert Selector().matches(http)
    assert Selector(scheme="https").matches(http)
    assert not Selector(scheme="http").matches(http)
    assert Selector(workload="team/worker", sandbox_id=sandbox).matches(http)
    assert not Selector(container_id=cid).matches(http)
    assert Selector(container_id="containerd://" + cid, include_sandbox=True).matches(http)
    assert not Selector(workload="team/worker", pod_uid="replacement").matches(http)
    app = {
        "schema_version": 1,
        "signal": "application",
        "source": {"cluster_uid": "lab"},
        "targets": [{**source, "scope": "container", "container": "worker", "container_id": cid}],
    }
    assert Selector(workload="team/worker", container="worker").matches(app)
    assert not Selector(workload="team/worker", container="helper", include_sandbox=True).matches(
        app
    )
    app["targets"].append({"namespace": "other", "pod_uid": "second"})
    assert not Selector(namespace="other", pod_uid="original").matches(app)
    assert not Selector(signals=("network", "dns")).matches(http)
    with pytest.raises(ValueError, match="workload"):
        Selector(container="worker")
    with pytest.raises(ValueError, match="sandbox ID"):
        Selector(sandbox_id="prefix")


def message(topic, offset, pod="agent", cluster="lab"):
    target = {"namespace": "team", "pod": pod, "cluster_uid": cluster}
    frame = {"schema_version": 1, "source": target}
    if topic == HTTP_TOPIC:
        frame.update(exchange_id="test", body="sensitive")
    else:
        frame.update(
            signal="application", targets=[target], event={"details": "sensitive"}, mode="live"
        )
    return SimpleNamespace(
        error=lambda: None,
        topic=lambda: topic,
        partition=lambda: 0,
        offset=lambda: offset,
        value=lambda: json.dumps(frame).encode(),
    )


@pytest.fixture
def broker(tmp_path, monkeypatch):
    profile = {
        "schema_version": 1,
        "cluster_uid": "lab",
        "kafka_cluster_id": "broker",
        "brokers": ["broker.example.test:9093"],
        "topics": {HTTP_TOPIC: HTTP_ID, SIGNALS_TOPIC: SIGNALS_ID},
    }
    tmp_path.chmod(0o700)
    (tmp_path / "reader.json").write_text(json.dumps(profile))
    state = SimpleNamespace(batches=[], saved={}, assigned={}, closed=False)

    class Consumer:
        def __init__(self, options):
            assert (
                options["security.protocol"] == "SSL"
                and options["enable.ssl.certificate.verification"]
            )
            assert not options["enable.auto.commit"] and not options["enable.auto.offset.store"]

        def cluster_id(self, timeout):
            return "broker"

        def get_watermark_offsets(self, part, timeout):
            return (3, 7)

        def subscribe(self, topics, on_assign):
            on_assign(self, [sdk.TopicPartition(name, 0) for name in topics])

        def committed(self, parts, timeout):
            return [
                sdk.TopicPartition(p.topic, 0, state.saved.get(p.topic, sdk.OFFSET_INVALID))
                for p in parts
            ]

        def assign(self, parts):
            state.assigned = {p.topic: p.offset for p in parts}

        def consume(self, **kwargs):
            return state.batches.pop(0)

        def commit(self, offsets, asynchronous):
            assert not asynchronous
            state.saved.update({p.topic: p.offset for p in offsets})
            return offsets

        def close(self):
            state.closed = True

    def topic_details(admin, name, identifier):
        assert profile["topics"][name] == identifier
        return SimpleNamespace(partitions=[SimpleNamespace(id=0)])

    monkeypatch.setattr(sdk, "topic_description", topic_details)
    monkeypatch.setattr(sdk, "Consumer", Consumer)
    monkeypatch.setattr(sdk, "AdminClient", lambda _: None)
    return state


def test_direct_view_starts_at_both_heads_and_never_commits(tmp_path, broker):
    broker.batches = [[message(HTTP_TOPIC, 7), message(SIGNALS_TOPIC, 7)]]
    with sdk.subscribe(tmp_path) as records:
        assert broker.assigned == {HTTP_TOPIC: 7, SIGNALS_TOPIC: 7}
        first, second = next(records), next(records)
        assert first.topic_id == HTTP_ID and second.topic_id == SIGNALS_ID
        for item in (first, second):
            safe = item.output(show_identities=True)
            assert safe["identities"][0]["pod"] == "agent" and "sensitive" not in str(safe)
            assert "sensitive" in str(item.output(raw=True))
    assert broker.closed and not broker.saved


def test_group_resumes_and_only_commits_completed_batches(tmp_path, broker):
    broker.saved = {HTTP_TOPIC: 5}
    broker.batches = [
        [message(HTTP_TOPIC, 5), message(HTTP_TOPIC, 6, "unrelated")],
        [message(HTTP_TOPIC, 7)],
    ]
    selector = Selector(signals=("http",), workload="team/agent")
    with sdk.subscribe(tmp_path, selector, group="audit") as records:
        assert broker.assigned == {HTTP_TOPIC: 5}
        assert next(records).mode == "replay"
        assert broker.saved == {HTTP_TOPIC: 5}
        assert next(records).mode == "live"
    # Offset 6 was deliberately filtered. Offset 7 was delivered but not acknowledged.
    assert broker.saved == {HTTP_TOPIC: 7}


def test_expired_offset_and_wrong_source_stop_without_checkpointing(tmp_path, broker):
    broker.saved = {HTTP_TOPIC: 2}
    with (
        pytest.raises(RuntimeError, match="outside retention"),
        sdk.subscribe(tmp_path, group="audit"),
    ):
        pytest.fail("expired cursor was accepted")
    broker.saved.clear()
    broker.batches = [[message(SIGNALS_TOPIC, 3, cluster="replacement")]]
    with sdk.subscribe(tmp_path, group="audit") as records:
        assert broker.assigned == {HTTP_TOPIC: 3, SIGNALS_TOPIC: 3}
        with pytest.raises(ValueError, match="cluster identity"):
            next(records)
    assert not broker.saved


def test_incompatible_reader_alias_fails_before_connection(tmp_path, broker):
    with (
        pytest.raises(ValueError, match="another workload cluster"),
        sdk.subscribe(tmp_path, Selector(cluster_uid="other")),
    ):
        pytest.fail("wrong reader was opened")
    assert not broker.assigned
