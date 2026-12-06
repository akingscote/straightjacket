"""Explicit service entrypoints; builds never imply deployment or live authorization."""

import argparse
import asyncio
import json
import logging
import os
from pathlib import Path

import uvicorn
from straightjacket_telemetry.network_store import SOURCES

from .api import create_app
from .auth import Kubernetes, TokenReview
from .bridge import run_bridge
from .config import Settings
from .kafka import consume, outbox_worker
from .models import Assessment, Batch, Decision, Finding
from .store import Store


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in (
        "migrate",
        "serve",
        "outbox",
        "coordinator",
        "judge",
        "query",
        "actions",
        "initialize",
    ):
        commands.add_parser(name)
    commands.add_parser("schemas")
    for name in ("bridge", "native-bridge"):
        bridge = commands.add_parser(name)
        bridge.add_argument("--context", required=True)
        bridge.add_argument("--kubeconfig")
        bridge.add_argument("--cluster-uid", required=True)
        bridge.add_argument("--engine-context", required=True)
        bridge.add_argument("--engine-kubeconfig")
        bridge.add_argument("--engine-cluster-uid", required=True)
        bridge.add_argument("--broker-id", required=True)
        bridge.add_argument("--state", type=Path, required=True)
        bridge.add_argument("--producer", required=True)
        bridge.add_argument("--url", required=True)
        bridge.add_argument("--ca", type=Path, required=True)
        if name == "bridge":
            bridge.add_argument("--socket", type=Path, required=True)
            bridge.add_argument(
                "--sources",
                nargs="+",
                choices=SOURCES,
                default=list(SOURCES),
                help="Sources to forward; select only sources enabled on the existing broker.",
            )
        else:
            bridge.add_argument("--targets", type=Path, required=True)
            bridge.add_argument("--duration", type=int, default=900)
            bridge.add_argument("--drain-only", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if args.command == "schemas":
        print(
            json.dumps(
                {
                    cls.__name__: cls.model_json_schema()
                    for cls in (Batch, Finding, Assessment, Decision)
                },
                indent=2,
            )
        )
        return
    if args.command == "bridge":
        asyncio.run(
            run_bridge(
                context=args.context,
                kubeconfig=args.kubeconfig,
                cluster_uid=args.cluster_uid,
                engine_context=args.engine_context,
                engine_kubeconfig=args.engine_kubeconfig,
                engine_cluster_uid=args.engine_cluster_uid,
                broker_id=args.broker_id,
                socket=args.socket,
                state=args.state,
                producer=args.producer,
                url=args.url,
                ca=args.ca,
                sources=tuple(args.sources),
            )
        )
        return
    if args.command == "native-bridge":
        from .native_bridge import run_native_bridge

        asyncio.run(
            run_native_bridge(
                context=args.context,
                kubeconfig=args.kubeconfig,
                cluster_uid=args.cluster_uid,
                engine_context=args.engine_context,
                engine_kubeconfig=args.engine_kubeconfig,
                engine_cluster_uid=args.engine_cluster_uid,
                broker_id=args.broker_id,
                state=args.state,
                producer=args.producer,
                url=args.url,
                ca=args.ca,
                targets=json.loads(args.targets.read_text()),
                duration=args.duration,
                drain_only=args.drain_only,
            )
        )
        return
    store = Store(
        Settings.from_environment(),
        evidence_read_only=os.environ.get("ENGINE_EVIDENCE_READ_ONLY") == "true",
    )
    if args.command == "migrate":
        store.migrate()
    elif args.command == "initialize":
        from .deployment import initialize

        initialize(store)
    elif args.command == "serve":
        settings = store.settings
        auth = TokenReview(Kubernetes(), settings.audience, settings.namespace)
        auth.verify_engine(settings.engine_cluster_uid)
        uvicorn.run(
            create_app(store, auth),
            host="0.0.0.0",
            port=8443,
            ssl_certfile=os.environ["ENGINE_TLS_CERT"],
            ssl_keyfile=os.environ["ENGINE_TLS_KEY"],
            access_log=False,
            limit_concurrency=16,
            backlog=64,
            timeout_keep_alive=5,
        )
    elif args.command == "outbox":
        outbox_worker(store)
    elif args.command == "actions":
        from .controls import run_actions

        run_actions(store)
    else:
        consume(store, args.command)


if __name__ == "__main__":
    main()
