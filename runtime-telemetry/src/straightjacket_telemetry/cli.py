"""Explicit-context CLI; emits versioned NDJSON without a companion service."""

import argparse
import asyncio
import json
import shutil
import signal
import sys

from . import RUNTIME_LEVELS
from .client import envelope
from .kubernetes import Kubernetes
from .wire import TelemetryError


async def run(arguments: argparse.Namespace) -> None:
    binary = shutil.which("kubectl")
    if binary is None:
        raise RuntimeError(
            "kubectl is missing. Run through mise run telemetry with reviewed tools."
        )
    kube = Kubernetes(binary, arguments.context, arguments.kubeconfig, arguments.server)
    await kube.connect()
    session = await kube.session(
        arguments.namespace,
        arguments.pod,
        arguments.pod_uid,
        source=arguments.source,
    )
    try:
        if arguments.command == "policy":
            print(json.dumps({"schema_version": 1, **await session.policy()}), flush=True)
            return
        await session.open()
        if arguments.level:
            result = await session.control("level", arguments.level)
            print(
                json.dumps(
                    {
                        "schema_version": 1,
                        "kind": "runtime-level",
                        "requested_level": result["last_requested_level"],
                        "status": "applied",
                        "revision": result["revision"],
                        "session_id": session.id,
                        "agent_epoch": session.epoch,
                    }
                ),
                flush=True,
            )
        if arguments.command == "set-level":
            return
        duration = asyncio.timeout(arguments.duration)
        try:
            async with duration:
                async for event in session.events():
                    print(
                        json.dumps(
                            envelope(
                                event.message,
                                source="gvisor-runtime"
                                if arguments.source == "runtime"
                                else "gvisor",
                                context=arguments.context,
                                cluster_uid=kube.cluster_uid,
                                namespace=arguments.namespace,
                                pod=arguments.pod,
                                pod_uid=arguments.pod_uid,
                                stream_id=event.session_id,
                                sequence=event.sequence,
                                agent_epoch=event.agent_epoch,
                                received_at=event.received_at,
                            ),
                            separators=(",", ":"),
                        ),
                        flush=True,
                    )
        except TimeoutError:
            if not duration.expired():
                raise
    finally:
        task = asyncio.create_task(session.close())
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                continue
        task.result()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True, help="Explicit Kubernetes context")
    parser.add_argument("--kubeconfig", help="Optional isolated kubeconfig")
    parser.add_argument("--server", help="Optional expected API endpoint; mismatches are rejected")
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--pod", required=True)
    parser.add_argument("--pod-uid", required=True, help="Expected immutable Pod instance UID")
    parser.add_argument("--source", choices=("runtime", "activity"), default="runtime")
    parser.add_argument("--level", choices=RUNTIME_LEVELS)
    parser.add_argument("--duration", type=int, default=900, help="Viewer seconds, 1-900")
    parser.add_argument(
        "command", choices=("stream", "policy", "set-level"), nargs="?", default="stream"
    )
    arguments = parser.parse_args()
    if not 1 <= arguments.duration <= 900:
        parser.error("--duration must be between 1 and 900 seconds")
    if arguments.command == "set-level" and not arguments.level:
        parser.error("set-level requires --level")
    if arguments.level and arguments.source != "runtime":
        parser.error("Native levels apply only to runtime diagnostics")
    if arguments.command == "policy" and arguments.source != "activity":
        parser.error("Policy inspection requires --source activity")

    async def execute() -> None:
        task = asyncio.current_task()
        assert task is not None
        loop = asyncio.get_running_loop()
        loop.add_signal_handler(signal.SIGTERM, task.cancel)
        try:
            await run(arguments)
        finally:
            loop.remove_signal_handler(signal.SIGTERM)

    try:
        asyncio.run(execute())
    except KeyboardInterrupt:
        return
    except asyncio.CancelledError as error:
        raise SystemExit(143) from error
    except (OSError, ValueError, KeyError, RuntimeError, TimeoutError, TelemetryError) as error:
        print("Telemetry failed: " + str(error), file=sys.stderr)
        raise SystemExit(1) from error
