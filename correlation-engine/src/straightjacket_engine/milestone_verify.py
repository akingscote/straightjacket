"""Fixed read-only verification through the existing least-privilege service roles."""

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from straightjacket_telemetry.kubernetes import Kubernetes, capture
from straightjacket_telemetry.readiness import calico_readiness, require_calico_ready

EXPECTED = {
    "activity": "guest-syscall",
    "runtime": "runtime-log",
    "tetragon": "tetragon-event",
    "application": "application-log",
    "network": "flow",
    "dns": "dns",
    "packets": "packet",
    "http": "record-chunk",
}

INGRESS = r"""
import base64,collections,json,sys
from straightjacket_engine.store import Store
from straightjacket_engine.config import Settings
p=json.loads(sys.argv[1])
s=Store(Settings.from_environment(),evidence_read_only=True)
assert s.settings.cluster_uid==p["workload_uid"] and not s.settings.control_enabled
with s.connect() as db:
 scope="data->>'mode'='live' AND data->'source_position'->>'broker_id' IN (%s,%s)"
 args=(p["native"],p["network"])
 kinds=db.execute("SELECT data->'source_position'->>'source' AS source,data->'facts'->>'kind' AS kind,count(*) AS records FROM events WHERE "+scope+" GROUP BY 1,2 ORDER BY 1,2",args).fetchall()
 flows=db.execute("SELECT data->'facts' AS facts FROM events WHERE data->'source_position'->>'broker_id'=%s AND data->'source_position'->>'source'='network' AND data->'entities' @> %s::jsonb",(p["network"],json.dumps([{"pod_uid":p["client"]["uid"]}]))).fetchall()
 allowed=denied=0
 for row in flows:
  d=row["facts"].get("details",{});port=d.get("l4",{}).get("TCP",{}).get("destination_port");dest=d.get("IP",{}).get("destination")
  if dest==p["peer"]["ip"]:
   allowed+=port==8080 and d.get("verdict")=="FORWARDED"
   denied+=isinstance(port,int) and 1024<=port<=65535 and port!=8080 and d.get("verdict")=="DROPPED"
 app=db.execute("SELECT data->'facts'->>'details' AS line FROM events WHERE data->'source_position'->>'broker_id'=%s AND data->'source_position'->>'source'='application' AND data->'facts'->>'kind'='application-log'",(p["native"],)).fetchall()
 finished=[];requests=set()
 for row in app:
  try:line=json.loads(row["line"])
  except (ValueError,TypeError):continue
  if line.get("request_id"):requests.add(line["request_id"])
  if line.get("kind")=="finished":finished.append(line)
 http=db.execute("SELECT raw_ref,capture,trace FROM http_messages WHERE broker=%s AND state='message-complete' ORDER BY updated_at LIMIT 512",(p["network"],)).fetchall()
 traces={};body_messages=0
 def headers(value,result):
  if isinstance(value,dict):
   if value.get("key") in (":authority",":path",":status"):
    raw=value.get("raw_value",value.get("rawValue"))
    result[value["key"]]=base64.b64decode(raw).decode(errors="replace") if isinstance(raw,str) else value.get("value","")
   for child in value.values():headers(child,result)
  elif isinstance(value,list):
   for child in value:headers(child,result)
 for row in http:
  message=json.loads(s.evidence.read(row["raw_ref"]));h={};headers(message,h)
  state=traces.setdefault((row["capture"],row["trace"]),{"request":False,"response":False})
  state["request"] |= h.get(":authority","").split(":")[0]=="akingscote.co.uk" and p["run_id"] in h.get(":path","")
  state["response"] |= bool(h.get(":status"))
  body_messages+= "response_body" in message or "responseBody" in message
 losses=db.execute("SELECT data->'source_position'->>'source' AS source,data->'facts'->>'kind' AS kind,count(*) AS reports FROM events WHERE "+scope+" AND data->'facts'->>'kind' IN ('upstream-loss','collector-loss','replay-loss','control-error','gap','error') GROUP BY 1,2 ORDER BY 1,2",args).fetchall()
 health=db.execute("SELECT data->'source_position'->>'source' AS source,max((data->'facts'->'origin'->'details'->>'collector_dropped')::bigint) FILTER (WHERE data->'facts'->>'kind'='health') AS collector_dropped,max((data->'facts'->'origin'->'details'->>'upstream_dropped_total')::bigint) FILTER(WHERE data->'facts'->>'kind'='guest-syscall') AS upstream_dropped FROM events WHERE data->'source_position'->>'broker_id'=%s GROUP BY 1 ORDER BY 1",(p["native"],)).fetchall()
 network_health=db.execute("SELECT data->'source_position'->>'source' AS source,max((data->'facts'->>'collector_dropped')::bigint) AS collector_dropped,max((data->'facts'->>'kernel_socket_drops')::bigint) AS kernel_socket_drops,max((data->'facts'->>'dropped')::bigint) AS http_dropped,max((data->'facts'->>'truncated_packets')::bigint) AS truncated_packets FROM events WHERE "+scope+" AND data->'facts'->>'kind'='health' GROUP BY 1 ORDER BY 1",args).fetchall()
 refs=db.execute("SELECT DISTINCT ON (data->'source_position'->>'source') data->'source_position'->>'source' AS source,raw_ref FROM events WHERE "+scope+" AND data->'facts'->>'kind' IN ('guest-syscall','runtime-log','tetragon-event','application-log','flow','dns','packet','record-chunk') ORDER BY data->'source_position'->>'source',id",args).fetchall()
 verified=[]
 for row in refs:
  record=json.loads(s.evidence.read(row["raw_ref"]));assert record["source"]==row["source"];verified.append(row["source"])
 print(json.dumps({"source_kinds":kinds,"peer_forwarded_flows":allowed,"peer_dropped_flows":denied,"application_request_ids":len(requests),"application_finished":finished,"correlated_http_exchanges":sum(v["request"] and v["response"] for v in traces.values()),"http_response_body_messages":body_messages,"native_health":health,"network_health":network_health,"loss_and_gap_reports":losses,"integrity_checked_sources":verified},default=str))
"""  # noqa: E501

QUERY = r"""
import json,sys
from straightjacket_engine.store import Store
from straightjacket_engine.config import Settings
p=json.loads(sys.argv[1]);s=Store(Settings.from_environment(),evidence_read_only=True)
assert s.settings.cluster_uid==p["workload_uid"] and not s.settings.control_enabled
with s.connect() as db:
 scope="o.topic='sj.observations.v1' AND o.data->>'mode'='live' AND o.data->'source_position'->>'broker_id' IN (%s,%s)"
 args=(p["native"],p["network"])
 totals=db.execute("SELECT o.data->'source_position'->>'source' AS source,count(*) AS accepted,count(q.event_id) AS projected FROM outbox o LEFT JOIN query_receipts q ON q.event_id=o.key WHERE "+scope+" GROUP BY 1 ORDER BY 1",args).fetchall()
 latency=db.execute("SELECT o.data->'source_position'->>'source' AS source,percentile_cont(.95) WITHIN GROUP (ORDER BY extract(epoch from q.projected_at)-(o.data->>'observed_time_ns')::numeric/1000000000) AS p95_seconds FROM outbox o JOIN query_receipts q ON q.event_id=o.key WHERE "+scope+" AND o.data->>'observed_time_ns' IS NOT NULL GROUP BY 1 ORDER BY 1",args).fetchall()
 print(json.dumps({"source_totals":totals,"receipt_to_query_latency":latency},default=str))
"""  # noqa: E501

OPERATOR = r"""
import json
from straightjacket_engine.store import Store
from straightjacket_engine.config import Settings
s=Store(Settings.from_environment(),evidence_read_only=True)
assert not s.settings.control_enabled
with s.connect() as db:
 print(json.dumps({"actions":db.execute("SELECT count(*) AS n FROM actions").fetchone()["n"]}))
"""  # noqa: E501


APPLICATION_COMPLETE = r"""
import json,sys
from straightjacket_engine.store import Store
from straightjacket_engine.config import Settings
p=json.loads(sys.argv[1])
s=Store(Settings.from_environment(),evidence_read_only=True)
assert not s.settings.control_enabled
with s.connect() as db:
 rows=db.execute(
  "SELECT data->'facts'->>'details' AS line FROM events "
  "WHERE data->'source_position'->>'broker_id'=%s "
  "AND data->'source_position'->>'source'='application' "
  "AND data->'facts'->>'kind'='application-log' "
  "ORDER BY (data->'source_position'->>'sequence')::numeric DESC LIMIT 16",
  (p["broker"],)).fetchall()
 result={"complete":False}
 for row in rows:
  value=json.loads(row["line"])
  if value.get("kind")=="finished" and value.get("run_id")==p["run_id"]:
   assert type(value.get("requests")) is int and value["requests"]>0
   result={"complete":True,"requests":value["requests"]}
 print(json.dumps(result))
"""


def require_complete(value: dict[str, Any]) -> None:
    if not all(
        any(
            row["source"] == source and row["kind"] == kind and row["records"] > 0
            for row in value["source_kinds"]
        )
        for source, kind in EXPECTED.items()
    ):
        raise RuntimeError("Not all eight actual payload types reached durable ingestion.")
    if set(value["integrity_checked_sources"]) != set(EXPECTED):
        raise RuntimeError("Evidence integrity was not verified for every source.")
    if {row["source"] for row in value["source_totals"]} != set(EXPECTED) or not all(
        row["accepted"] == row["projected"] > 0 for row in value["source_totals"]
    ):
        raise RuntimeError("Query projection does not match all accepted source records.")
    if not (
        value["peer_forwarded_flows"]
        and value["peer_dropped_flows"]
        and value["correlated_http_exchanges"]
        and value["http_response_body_messages"]
    ):
        raise RuntimeError("Actual allowed/denied flows and inspected HTTP were not all verified.")
    finished = value["application_finished"]
    if len(finished) != 1 or finished[0]["requests"] != value["application_request_ids"]:
        raise RuntimeError("Application completion and unique request evidence do not agree.")
    if value["actions"] != 0:
        raise RuntimeError("Observe-only verification found workload actions.")
    if any(row["kind"] != "gap" and row["reports"] > 0 for row in value["loss_and_gap_reports"]):
        raise RuntimeError(
            "A source reported an error or explicit loss; inspect retained evidence."
        )
    for row in [*value["native_health"], *value["network_health"]]:
        for key in (
            "collector_dropped",
            "upstream_dropped",
            "kernel_socket_drops",
            "http_dropped",
            "truncated_packets",
        ):
            if row.get(key) is not None and int(row[key]) > 0:
                raise RuntimeError(
                    "A source reported lost/truncated records; inspect retained evidence."
                )


async def verify(
    engine: Kubernetes, directory: Path, native: str, network: str, run_id: str, started_ns: int
) -> dict[str, Any]:
    network_readiness = await calico_readiness(
        engine.raw, api_policy=("straightjacket-processing", "engine-api-only")
    )
    require_calico_ready(network_readiness)
    run = json.loads((directory / "run.json").read_text())
    payload = {
        **json.loads((directory / "pods.json").read_text()),
        "native": native,
        "network": network,
        "run_id": run_id,
        "workload_uid": run["workload"]["cluster_uid"],
    }
    value: dict[str, Any] = {}
    for service, code in (
        ("engine-ingress", INGRESS),
        ("engine-query", QUERY),
        ("engine-operator", OPERATOR),
    ):
        await engine.check_identity()
        response = await capture(
            [
                *engine.base,
                "-n",
                "straightjacket-processing",
                "exec",
                "deployment/" + service,
                "--",
                "python",
                "-c",
                code,
                json.dumps(payload),
            ],
            timeout=90,
        )
        value.update(json.loads(response))
    path = directory / "verification.json"
    descriptor = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump({**value, "durable_end_to_end_verified": False}, stream, indent=2)
        stream.write("\n")
    require_complete(value)
    if not json.loads((directory / "tls-proof.json").read_text())["verified_lab_signature"]:
        raise RuntimeError("TLS interception was not verified against the public lab root.")
    with sqlite3.connect(
        "file:" + str(directory / "native/bridge.sqlite") + "?mode=ro", uri=True
    ) as db:
        if (
            db.execute("SELECT count(*) FROM pending").fetchone()[0]
            or db.execute("SELECT count(*) FROM native_records").fetchone()[0]
        ):
            raise RuntimeError("Native journal has undelivered observations.")
    base = [
        *engine.base,
        "-n",
        "straightjacket-processing",
        "exec",
        "deployment/flink-jobmanager",
        "--",
        "curl",
        "--fail",
        "--silent",
        "--show-error",
        "--max-time",
        "10",
    ]
    jobs = json.loads(await capture([*base, "http://127.0.0.1:8081/jobs/overview"]))["jobs"]
    matching = [job for job in jobs if job["name"] == "straightjacket-repeated-denied-network-v1"]
    if len(matching) != 1 or matching[0]["state"] != "RUNNING":
        raise RuntimeError("The original Flink processing job is not running.")
    checkpoints = json.loads(
        await capture(
            [
                *base,
                "http://127.0.0.1:8081/jobs/" + matching[0]["jid"] + "/checkpoints",
            ]
        )
    )
    latest = checkpoints["latest"]["completed"]
    if latest["status"] != "COMPLETED" or latest["latest_ack_timestamp"] * 1_000_000 < started_ns:
        raise RuntimeError("Flink did not complete a checkpoint during this run.")
    value.update(
        durable_end_to_end_verified=True,
        engine_network_readiness=network_readiness,
        control_enabled=False,
        flink_job_id=matching[0]["jid"],
        latest_checkpoint=latest["id"],
    )
    descriptor = os.open(path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")
    return value
