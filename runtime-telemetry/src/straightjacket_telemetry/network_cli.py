"""Standalone continuous controllers and independent SDK consumers."""

import argparse
import asyncio
import json
import os
import signal
import sys
import zlib
from pathlib import Path

from .http_preview import HttpPreview, format_preview, preview_record
from .kubernetes import Kubernetes
from .network_broker import Broker
from .network_client import Client, NetworkError, default_directory
from .network_pcap import Export
from .network_sources import Controllers, Toolchain
from .network_store import SOURCES, Store


async def serve(args: argparse.Namespace) -> None:
    if not args.acknowledge_sensitive_collection:
        raise ValueError("Serve requires --acknowledge-sensitive-collection.")
    if "http" in args.sources and not args.acknowledge_http_routing:
        raise ValueError("HTTP collection requires --acknowledge-http-routing.")
    if set(args.sources) & {"network", "dns"} and not args.acknowledge_loopback:
        raise ValueError("Hubble collection requires --acknowledge-loopback.")
    tools = Toolchain()
    kube = Kubernetes(await tools.resolve("kubectl"), args.context, args.kubeconfig, args.server)
    await kube.connect()
    if args.cluster_uid and kube.cluster_uid != args.cluster_uid:
        raise ValueError("Selected cluster UID differs from the explicitly pinned identity.")
    directory = args.directory or default_directory(kube.cluster_uid)
    directory.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    store = Store(directory, kube.cluster_uid, byte_limit=args.retention_mib * 1024 * 1024)
    broker = Broker(store)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    controller: asyncio.Task[None] | None = None
    waiter: asyncio.Task[bool] | None = None
    try:
        await broker.start()
        for source in SOURCES:
            if source not in args.sources:
                await broker.publish(source, {"kind": "coverage", "state": "disabled"})
        controller = asyncio.create_task(
            Controllers(kube, broker, tools, tuple(args.sources)).run()
        )
        waiter = asyncio.create_task(stop.wait())
        print(
            json.dumps(
                {
                    "cluster_uid": kube.cluster_uid,
                    "broker_id": store.broker_id,
                    "socket": str(directory / "broker.sock"),
                    "sources": args.sources,
                    "continuous": True,
                }
            ),
            flush=True,
        )
        done, _ = await asyncio.wait((controller, waiter), return_when=asyncio.FIRST_COMPLETED)
        if controller in done:
            controller.result()
    finally:
        if controller is not None:
            controller.cancel()
            results = await asyncio.gather(controller, return_exceptions=True)
        else:
            results = (None,)
        if waiter is not None:
            waiter.cancel()
            await asyncio.gather(waiter, return_exceptions=True)
        await broker.close()
        store.close()
        for result in results:
            if isinstance(result, Exception):
                raise result


async def consume(args: argparse.Namespace) -> None:
    path = args.socket or default_directory(args.cluster_uid) / "broker.sock"
    client = Client(path, args.cluster_uid, args.broker_id)
    if args.operation == "status":
        print(json.dumps(await client.status(), indent=2))
        return
    if args.operation == "export-pcap":
        await export(client, args.output, args.after, args.through, args.metadata_output)
        return
    preview = HttpPreview()
    async for record in client.events(
        args.source, after=args.after, namespace=args.namespace, pod_uid=args.pod_uid
    ):
        if args.format == "http-preview":
            try:
                decoded = preview_record(record, preview)
            except (ValueError, KeyError, TypeError, StopIteration, zlib.error) as error:
                preview = HttpPreview()
                decoded = {
                    **record,
                    "event": {
                        "kind": "viewer-gap",
                        "message": str(error),
                        "source_collection_affected": False,
                    },
                }
            if decoded is not None:
                event = decoded["event"]
                if event.get("kind") == "health" and event.get("dropped") == 0:
                    continue
                if (
                    getattr(args, "response_bodies_only", False)
                    and event.get("kind") == "http"
                    and event.get("phase") != "response_body"
                ):
                    continue
                print(format_preview(decoded), flush=True)
        else:
            print(json.dumps(record, separators=(",", ":")), flush=True)


async def export(
    client: Client, path: Path, after: int, through: int | None, metadata: Path | None = None
) -> None:
    status = (await client.status())["sources"]["packets"]
    end = status["sequence"] if through is None else through
    if not 0 <= after <= end <= status["sequence"]:
        raise ValueError("Invalid packet export sequence range.")
    with Export(
        path,
        metadata,
        {
            "cluster_uid": client.cluster_uid,
            "broker_id": client.broker_id,
            "after": after,
            "through": end,
            "capture_scope": "sandbox-network-namespaces",
            "declared_capture_point": "sandbox-network-namespace-ethernet-af_packet",
            "attachment_metadata": "Only acknowledgements inside this retained range are included.",
        },
    ) as output:
        member = None
        try:
            subscription = await client.request("subscribe", source="packets", after=after)
            member = subscription["member"]
            cursor = after
            while cursor < end:
                batch = await client.request("read", member=member, after=cursor)
                if batch["gap"]:
                    raise ValueError(
                        "Requested packets expired; incomplete export kept as .partial."
                    )
                for record in batch["records"]:
                    if record["sequence"] > end:
                        break
                    output.append(record)
                if batch["cursor"] <= cursor:
                    raise ValueError("Packet replay stopped advancing.")
                cursor = batch["cursor"]
        finally:
            if member:
                await client.request("release", member=member)
        print(json.dumps(output.commit()))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    start = sub.add_parser("serve", help="Run continuous independent source controllers.")
    start.add_argument("--context", required=True)
    start.add_argument("--kubeconfig")
    start.add_argument(
        "--server", help="Expected HTTPS API endpoint; reject kubeconfig retargeting."
    )
    start.add_argument("--cluster-uid", help="Expected cluster UID; reject identity changes.")
    start.add_argument("--directory", type=Path)
    start.add_argument("--sources", nargs="+", choices=SOURCES, default=list(SOURCES))
    start.add_argument("--retention-mib", type=int, default=128, metavar="1..4096")
    start.add_argument("--acknowledge-sensitive-collection", action="store_true")
    start.add_argument("--acknowledge-http-routing", action="store_true")
    start.add_argument("--acknowledge-loopback", action="store_true")
    for name in ("status", "follow", "export-pcap"):
        command = sub.add_parser(name)
        command.add_argument("--cluster-uid", required=True)
        command.add_argument("--socket", type=Path)
        command.add_argument("--broker-id")
        if name == "follow":
            command.add_argument("--source", choices=SOURCES, required=True)
            command.add_argument("--format", choices=("json", "http-preview"), default="json")
            command.add_argument("--response-bodies-only", action="store_true")
            command.add_argument("--after", type=int)
            command.add_argument("--namespace", default="")
            command.add_argument("--pod-uid", default="")
        elif name == "export-pcap":
            command.add_argument("--after", type=int, required=True)
            command.add_argument("--through", type=int)
            command.add_argument("--output", type=Path, required=True)
            command.add_argument("--metadata-output", type=Path)
    args = parser.parse_args()
    if args.operation == "follow" and args.format == "http-preview" and args.source != "http":
        parser.error("--format http-preview requires --source http.")
    if (
        args.operation == "follow"
        and args.response_bodies_only
        and (args.source != "http" or args.format != "http-preview")
    ):
        parser.error("--response-bodies-only requires --source http --format http-preview.")
    if args.operation == "serve" and not 1 <= args.retention_mib <= 4096:
        parser.error("--retention-mib must be 1..4096.")
    os.umask(0o077)

    async def execute() -> None:
        if args.operation == "serve":
            await serve(args)
            return
        task = asyncio.current_task()
        assert task is not None
        loop = asyncio.get_running_loop()
        loop.add_signal_handler(signal.SIGTERM, task.cancel)
        try:
            await consume(args)
        finally:
            loop.remove_signal_handler(signal.SIGTERM)

    try:
        asyncio.run(execute())
    except KeyboardInterrupt:
        pass
    except asyncio.CancelledError as error:
        raise SystemExit(143) from error
    except (RuntimeError, ValueError, OSError, NetworkError) as error:
        print(f"Network telemetry failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error


if __name__ == "__main__":
    main()
