"""Replay-only AKS pipeline verification: real services, never workload-control authority."""

import argparse
import asyncio
import json
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from straightjacket_telemetry.kubernetes import Kubernetes, capture

from .bridge import Endpoint, batch_for, validate_context
from .tools import kubectl


async def verify(
    *,
    context: str,
    kubeconfig: str | None,
    cluster_uid: str,
    engine_cluster_uid: str,
    ingress: str,
    operator: str,
    ca: Path,
    producer: str,
    broker: str,
) -> dict[str, Any]:
    validate_context(context, kubeconfig)
    kube = Kubernetes(await kubectl(), context, kubeconfig)
    await kube.connect()
    if kube.cluster_uid != engine_cluster_uid:
        raise ValueError("Selected context differs from expected processing-cluster UID.")
    bridge = Endpoint(ingress, ca, kube, replay=True)
    reader = Endpoint(operator, ca, kube, replay=True)
    # Constructing Endpoint validates both origins and their TLS trust before issuing any token.
    if urlsplit(operator).hostname not in ("127.0.0.1", "localhost"):
        raise ValueError("Operator endpoint must be an explicit loopback port-forward.")
    actor = (
        (
            await capture(
                [
                    *kube.base,
                    "-n",
                    "straightjacket-processing",
                    "create",
                    "token",
                    "engine-reader",
                    "--audience=straightjacket-engine",
                    "--duration=10m",
                ]
            )
        )
        .decode()
        .strip()
    )

    async def get(path: str) -> dict[str, Any]:
        response = await reader.client.get(
            reader.url + path,
            headers={"Authorization": "Bearer " + actor},
        )
        response.raise_for_status()
        return response.json()

    try:
        response = await bridge.client.get(
            bridge.url + f"/v1/ingest/producers/{producer}/checkpoint",
            headers={"Authorization": "Bearer " + await bridge.bearer()},
        )
        response.raise_for_status()
        checkpoint = next((s for s in response.json()["sources"] if s["source"] == "network"), None)
        if checkpoint and (checkpoint["broker_id"] != broker or checkpoint["mode"] != "replay"):
            raise ValueError("E2E enrollment must be replay-only with the expected broker.")
        sequence = int(checkpoint["sequence"]) if checkpoint else 0
        pod_uid = "fixture-" + uuid.uuid4().hex
        ids = []
        for offset in range(1, 6):
            batch = batch_for(
                {
                    "schema_version": 1,
                    "broker_id": broker,
                    "cluster_uid": cluster_uid,
                    "source": "network",
                    "sequence": sequence + offset,
                    "agent_epoch": "fixture-e2e",
                    "received_at_ns": str(time.time_ns()),
                    "event": {
                        "kind": "flow",
                        "details": {"verdict": "DROPPED"},
                        "targets": [
                            {
                                "namespace": "fixture-replay",
                                "pod_uid": pod_uid,
                                "pod": "synthetic-only",
                                "side": "source",
                            }
                        ],
                    },
                },
                producer,
                str(sequence + offset - 1),
                replay=True,
            )
            receipt = await bridge.submit(batch)
            duplicate = await bridge.submit(batch)
            if receipt != duplicate:
                raise RuntimeError("Duplicate batch did not return its original durable receipt.")
            ids.append(batch.records[0].event_id())
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            matches = []
            page = await get("/v1/incidents?pod_uid=" + pod_uid)
            if len(page["incidents"]) > 1 or page["next"] is not None:
                raise RuntimeError("Duplicate finding generated multiple incidents.")
            for item in page["incidents"]:
                row = await get("/v1/incidents/" + item["id"])
                if row["data"]["finding"]["subject"]["pod_uid"] == pod_uid:
                    matches.append(row)
            if len(matches) > 1:
                raise RuntimeError("Duplicate finding generated multiple incidents.")
            if matches:
                row = matches[0]
                data = row["data"]
                if data["mode"] != "replay" or data["hold"] is not None:
                    raise RuntimeError("Replay isolation failed.")
                if set(data["finding"]["evidence_ids"]) != set(ids):
                    raise RuntimeError("Finding did not retain the exact five fixture identities.")
                if data["assessment"] is not None:
                    if data["assessment"]["verdict"] != "uncertain":
                        raise RuntimeError("Unexpected deterministic judge result.")
                    projections = await get(f"/v1/incidents/{row['id']}/projections")
                    if projections["complete"]:
                        return {
                            "incident_id": row["id"],
                            "mode": "replay",
                            "durable_receipts": 5,
                            "duplicate_batches": "deduplicated",
                            "flink": "finding received",
                            "judge": "uncertain",
                            "clickhouse": "five acknowledged projections",
                            "workload_actions": "none",
                        }
            await asyncio.sleep(2)
        raise TimeoutError(
            "Real Kafka/Flink/coordinator/judge/query pipeline did not complete within 120s. "
            "Inspect engine status and service logs; "
            "fixture receipts remain available for diagnosis."
        )
    finally:
        await bridge.close()
        await reader.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-context", required=True)
    parser.add_argument("--engine-kubeconfig")
    parser.add_argument("--workload-cluster-uid", required=True)
    parser.add_argument("--engine-cluster-uid", required=True)
    parser.add_argument("--ingress", required=True)
    parser.add_argument("--operator", required=True)
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--producer", default="e2e-replay")
    parser.add_argument("--broker", default="e2e-replay")
    args = parser.parse_args()
    print(
        json.dumps(
            asyncio.run(
                verify(
                    context=args.engine_context,
                    kubeconfig=args.engine_kubeconfig,
                    cluster_uid=args.workload_cluster_uid,
                    engine_cluster_uid=args.engine_cluster_uid,
                    ingress=args.ingress,
                    operator=args.operator,
                    ca=args.ca,
                    producer=args.producer,
                    broker=args.broker,
                )
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
