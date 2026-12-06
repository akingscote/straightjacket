import base64
import json

from conftest import ACTOR

from straightjacket_engine.bridge import batch_for
from straightjacket_engine.store import Store


def chunk(sequence: int, part: int, data: bytes, *, parts: int = 2):
    return batch_for(
        {
            "schema_version": 1,
            "broker_id": "broker-test",
            "cluster_uid": "cluster-test",
            "source": "http",
            "sequence": sequence,
            "event": {
                "kind": "record-chunk",
                "lease": "native-capture",
                "trace": 1,
                "message": 1,
                "part": part,
                "parts": parts,
                "data": base64.b64encode(data).decode(),
            },
        },
        "broker-test",
        str(sequence - 1),
    )


def test_streaming_http_chunks_survive_restart_and_assemble_separately(store: Store) -> None:
    store.ingest(chunk(1, 0, b'{"request_'), ACTOR)
    with store.connect() as db:
        partial = db.execute("SELECT data FROM events").fetchone()["data"]
        assert partial["facts"]["assembly"]["state"] == "assembling"
    restarted = Store(store.settings)
    restarted.ingest(chunk(2, 1, b'body":"streaming"}'), ACTOR)
    with restarted.connect() as db:
        row = db.execute("SELECT * FROM http_messages").fetchone()
        assert row["state"] == "message-complete"
        assert json.loads(restarted.evidence.read(row["raw_ref"])) == {"request_body": "streaming"}
        assert db.execute("SELECT count(*) AS n FROM events").fetchone()["n"] == 2


def test_oversized_assembly_is_explicit_but_raw_source_is_not_lost(store: Store) -> None:
    store.ingest(chunk(1, 0, b"not truncated", parts=1000), ACTOR)
    with store.connect() as db:
        row = db.execute("SELECT data,raw_ref FROM events").fetchone()
    assert row["data"]["facts"]["assembly"]["reason"] == "invalid-or-over-budget-chunk"
    raw = json.loads(store.evidence.read(row["raw_ref"]))
    assert base64.b64decode(raw["event"]["data"]) == b"not truncated"
