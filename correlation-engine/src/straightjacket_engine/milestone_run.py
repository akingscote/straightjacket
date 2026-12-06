"""One bounded, explicitly approved Ubuntu-to-engine run with owned cleanup."""

import argparse
import asyncio
import base64
import copy
import json
import os
import re
import signal
import sqlite3
import ssl
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from typing import Any, TypedDict
from urllib.parse import urlsplit

import httpx
import yaml
from cryptography import x509
from pydantic import BaseModel, ConfigDict, Field
from straightjacket_telemetry.kubernetes import Kubernetes, capture
from straightjacket_telemetry.network_broker import Broker
from straightjacket_telemetry.network_sources import Controllers, Toolchain
from straightjacket_telemetry.network_store import SOURCES, Store
from straightjacket_telemetry.processes import Processes
from straightjacket_telemetry.readiness import calico_readiness, require_calico_ready

from .bridge import run_bridge
from .config import Settings
from .milestone import manifests
from .native_bridge import run_native_bridge
from .tools import kubectl
from .traffic import ORIGIN

NAMESPACE = "straightjacket-processing"
ACTOR = f"system:serviceaccount:{NAMESPACE}:engine-bridge"


class BridgeConnection(TypedDict):
    context: str
    kubeconfig: str
    cluster_uid: str
    engine_context: str
    engine_kubeconfig: str
    engine_cluster_uid: str
    url: str
    ca: Path


class Target(BaseModel):
    model_config = ConfigDict(extra="forbid")
    context: str = Field(min_length=1, max_length=512, pattern=r"^[^\x00-\x1f\x7f]+$")
    kubeconfig: Path
    cluster_uid: uuid.UUID


class PullAccess(BaseModel):
    model_config = ConfigDict(extra="forbid")
    registry_id: str
    workload_resource_id: str


class RunConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    workload: Target
    engine: Target
    image: str = Field(pattern=r"^[a-zA-Z0-9._:/-]+@sha256:[a-f0-9]{64}$")
    engine_config: Path
    release_file: Path
    duration: int = Field(default=120, ge=30, le=840, strict=True)
    pull_access: PullAccess | None = None

    @classmethod
    def load(cls, path: Path) -> "RunConfig":
        value = cls.model_validate_json(path.read_text())
        for target in (value.workload, value.engine):
            target.kubeconfig = (path.parent / target.kubeconfig).resolve()
            if not target.kubeconfig.is_file():
                raise ValueError("Both explicit, isolated kubeconfigs must exist.")
        if value.workload.cluster_uid == value.engine.cluster_uid:
            raise ValueError("This milestone requires separate workload and processing clusters.")
        value.engine_config = (path.parent / value.engine_config).resolve()
        value.release_file = (path.parent / value.release_file).resolve()
        for file in (value.engine_config, value.release_file):
            if not file.is_file():
                raise ValueError(
                    "Existing canonical engine configuration and release are required."
                )
        if value.pull_access:
            arm(value.pull_access.registry_id, "Microsoft.ContainerRegistry", "registries")
            arm(
                value.pull_access.workload_resource_id,
                "Microsoft.ContainerService",
                "managedClusters",
            )
        return value


def save(path: Path, value: Any) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def arm(identifier: str, provider: str, resource: str) -> tuple[str, str, str]:
    match = re.fullmatch(
        r"/subscriptions/([0-9a-f-]{36})/resourceGroups/([A-Za-z0-9_.()-]+)/providers/"
        + re.escape(provider)
        + "/"
        + re.escape(resource)
        + r"/([A-Za-z0-9_.-]+)",
        identifier,
        re.IGNORECASE,
    )
    if not match:
        raise ValueError("Use one exact reviewed Azure resource ID.")
    uuid.UUID(match[1])
    return match[1], match[2], match[3]


async def azure(*arguments: str) -> Any:
    directory = Path(__file__).resolve().parents[2]
    return json.loads(
        await capture(
            ["mise", "-C", str(directory), "exec", "--", "az", *arguments, "--output", "json"],
            timeout=120,
        )
    )


@asynccontextmanager
async def pull_access(
    config: RunConfig, workload: Kubernetes, directory: Path
) -> AsyncIterator[None]:
    grant: dict[str, Any] | None = None
    access = config.pull_access
    try:
        if access:
            subscription, registry_group, registry_name = arm(
                access.registry_id, "Microsoft.ContainerRegistry", "registries"
            )
            cluster_subscription, cluster_group, cluster_name = arm(
                access.workload_resource_id, "Microsoft.ContainerService", "managedClusters"
            )
            cluster = await azure(
                "aks",
                "show",
                "--subscription",
                cluster_subscription,
                "--resource-group",
                cluster_group,
                "--name",
                cluster_name,
            )
            server = workload.base[workload.base.index("--server") + 1]
            if urlsplit(server).hostname not in (cluster.get("fqdn"), cluster.get("privateFqdn")):
                raise RuntimeError("The Azure workload resource differs from the verified context.")
            registry = await azure(
                "acr",
                "show",
                "--subscription",
                subscription,
                "--resource-group",
                registry_group,
                "--name",
                registry_name,
            )
            if not config.image.startswith(registry["loginServer"] + "/"):
                raise RuntimeError("The Ubuntu image does not belong to the reviewed registry.")
            principal = cluster["identityProfile"]["kubeletidentity"]["objectId"]
            uuid.UUID(principal)
            assignments = await azure(
                "role",
                "assignment",
                "list",
                "--subscription",
                subscription,
                "--scope",
                access.registry_id,
                "--fill-principal-name",
                "false",
            )
            present = any(
                row["principalId"] == principal
                and row["roleDefinitionName"] == "AcrPull"
                and row["scope"].lower() == access.registry_id.lower()
                for row in assignments
            )
            if not present:
                grant = await azure(
                    "role",
                    "assignment",
                    "create",
                    "--subscription",
                    subscription,
                    "--assignee-object-id",
                    principal,
                    "--assignee-principal-type",
                    "ServicePrincipal",
                    "--role",
                    "AcrPull",
                    "--scope",
                    access.registry_id,
                    "--name",
                    str(uuid.uuid4()),
                )
                save(directory / "owned-pull-grant.json", grant)
        yield
    finally:
        if grant and access:
            subscription, _, _ = arm(
                access.registry_id, "Microsoft.ContainerRegistry", "registries"
            )
            current = await azure(
                "role",
                "assignment",
                "list",
                "--subscription",
                subscription,
                "--scope",
                access.registry_id,
                "--fill-principal-name",
                "false",
            )
            owned = next((row for row in current if row["id"].lower() == grant["id"].lower()), None)
            if owned:
                if (
                    owned["principalId"] != grant["principalId"]
                    or owned["scope"].lower() != access.registry_id.lower()
                    or owned["roleDefinitionName"] != "AcrPull"
                ):
                    raise RuntimeError(
                        "Temporary registry grant identity changed; refusing deletion."
                    )
                await capture(
                    [
                        "mise",
                        "-C",
                        str(Path(__file__).resolve().parents[2]),
                        "exec",
                        "--",
                        "az",
                        "role",
                        "assignment",
                        "delete",
                        "--subscription",
                        subscription,
                        "--ids",
                        grant["id"],
                        "--only-show-errors",
                    ],
                    timeout=120,
                )
            remaining = await azure(
                "role",
                "assignment",
                "list",
                "--subscription",
                subscription,
                "--scope",
                access.registry_id,
                "--fill-principal-name",
                "false",
            )
            if any(row["id"].lower() == grant["id"].lower() for row in remaining):
                raise RuntimeError("Temporary registry grant removal was not confirmed.")
            save(directory / "pull-grant-cleanup.json", {"removed": True, "id": grant["id"]})


async def write_resource(
    kube: Kubernetes, directory: Path, name: str, value: dict[str, Any], action: str
) -> dict[str, Any]:
    await kube.check_identity()
    path = directory / (name + ".json")
    save(path, value)
    return json.loads(
        await capture([*kube.base, action, "-f", str(path), "-o", "json"], timeout=45)
    )


@asynccontextmanager
async def tunnel(kube: Kubernetes, processes: Processes, service: str) -> AsyncIterator[str]:
    if service not in ("engine-ingress", "engine-operator"):
        raise ValueError("Only fixed authenticated engine endpoints are permitted.")
    await kube.check_identity()
    async with processes.spawn(
        [
            *kube.base,
            "-n",
            NAMESPACE,
            "port-forward",
            "--address",
            "127.0.0.1",
            "service/" + service,
            ":8443",
        ],
        env={**os.environ, "KUBECTL_PORT_FORWARD_WEBSOCKETS": "false"},
    ) as running:
        output = running.process.stdout
        assert output is not None
        line = await asyncio.wait_for(output.readline(), 15)
        match = re.fullmatch(rb"Forwarding from 127\.0\.0\.1:(\d+) -> 8443\r?\n", line)
        if not match:
            raise RuntimeError("The fixed engine tunnel did not become ready.")

        async def drain() -> None:
            while await output.read(4096):
                pass

        reader = asyncio.create_task(drain())
        try:
            yield "https://127.0.0.1:" + match[1].decode()
            if running.process.returncode is not None:
                raise RuntimeError("The engine tunnel exited during the run.")
        finally:
            reader.cancel()
            await asyncio.gather(reader, return_exceptions=True)


async def enroll(
    config: RunConfig, engine: Kubernetes, directory: Path, producers: list[dict[str, str]]
) -> None:
    current = await engine.raw(f"/api/v1/namespaces/{NAMESPACE}/configmaps/engine-config")
    previous = json.loads(config.engine_config.read_text())
    if json.loads(current["data"]["config.json"]) != previous:
        raise RuntimeError(
            "Canonical and deployed engine configuration differ; review before running."
        )
    if previous["control_enabled"] or previous["targets"]:
        raise RuntimeError(
            "The milestone requires disabled workload control and no action targets."
        )
    updated = {**previous, "producers": [*previous["producers"], *producers]}
    settings = Settings.from_mapping(updated, database_url="unused", evidence_directory=directory)
    if settings.cluster_uid != str(
        config.workload.cluster_uid
    ) or settings.engine_cluster_uid != str(config.engine.cluster_uid):
        raise RuntimeError("Canonical engine identities do not match the reviewed run.")
    release = list(yaml.safe_load_all(config.release_file.read_text()))
    matched = [
        item
        for item in release
        if item["kind"] == "ConfigMap" and item["metadata"]["name"] == "engine-config"
    ]
    if len(matched) != 1:
        raise RuntimeError("Canonical release must contain one engine-config ConfigMap.")
    if json.loads(matched[0]["data"]["config.json"]) != previous:
        raise RuntimeError("Canonical release configuration differs; review before enrolling.")
    if current["metadata"].get("deletionTimestamp"):
        raise RuntimeError("The engine configuration is being deleted.")
    resource = copy.deepcopy(current)
    resource["metadata"].pop("managedFields", None)
    resource["data"]["config.json"] = json.dumps(updated)
    save(directory / "previous-engine-config.json", previous)
    await write_resource(engine, directory, "engine-config-enrollment", resource, "replace")
    if json.loads(config.engine_config.read_text()) != previous:
        raise RuntimeError("Local configuration changed during enrollment; review partial writes.")
    save(config.engine_config, updated)
    matched[0]["data"]["config.json"] = json.dumps(updated)
    temporary = config.release_file.with_suffix(".yaml.tmp")
    descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        yaml.safe_dump_all(release, stream, sort_keys=False)
    temporary.replace(config.release_file)
    await capture(
        [*engine.base, "-n", NAMESPACE, "rollout", "restart", "deployment/engine-ingress"],
        timeout=30,
    )
    await capture(
        [
            *engine.base,
            "-n",
            NAMESPACE,
            "rollout",
            "status",
            "deployment/engine-ingress",
            "--timeout=180s",
        ],
        timeout=190,
    )


async def ready_pod(kube: Kubernetes, namespace: str, name: str) -> dict[str, Any]:
    await capture(
        [
            *kube.base,
            "-n",
            namespace,
            "wait",
            "--for=condition=Ready",
            "pod/" + name,
            "--timeout=300s",
        ],
        timeout=310,
    )
    return await kube.raw(f"/api/v1/namespaces/{namespace}/pods/{name}")


async def remove_namespace(
    kube: Kubernetes, directory: Path, owned: dict[str, Any], run_id: str, pod_uids: set[str]
) -> None:
    namespace = owned["name"]
    await kube.check_identity()
    current = await kube.raw("/api/v1/namespaces/" + namespace)
    if (
        current["metadata"]["uid"] != owned["uid"]
        or current["metadata"].get("labels", {}).get("straightjacket.dev/milestone") != run_id
    ):
        raise RuntimeError("Owned namespace identity changed; cleanup requires review.")
    pods = await kube.raw(f"/api/v1/namespaces/{namespace}/pods")
    if any(pod["metadata"]["uid"] not in pod_uids for pod in pods["items"]):
        raise RuntimeError("Unexpected Pods in the test namespace; cleanup requires review.")
    resources = (
        await capture(
            [*kube.base, "api-resources", "--api-group=sandbox.straightjacket.dev", "-o", "name"]
        )
    ).decode()
    for kind in ("sandboxcontrols", "sandboxoperations"):
        if any(name.startswith(kind + ".") for name in resources.splitlines()):
            objects = await kube.raw(
                f"/apis/sandbox.straightjacket.dev/v1alpha1/namespaces/{namespace}/{kind}"
            )
            if objects["items"]:
                raise RuntimeError("A sandbox operation/hold exists; refusing namespace deletion.")
    options = directory / "namespace-delete-options.json"
    save(
        options,
        {
            "apiVersion": "v1",
            "kind": "DeleteOptions",
            "propagationPolicy": "Foreground",
            "preconditions": {key: current["metadata"][key] for key in ("uid", "resourceVersion")},
        },
    )
    await capture(
        [*kube.base, "delete", "--raw=/api/v1/namespaces/" + namespace, "-f", str(options)],
        timeout=45,
    )
    await capture(
        [*kube.base, "wait", "--for=delete", "namespace/" + namespace, "--timeout=180s"],
        timeout=190,
    )
    save(directory / "namespace-cleanup.json", {"deleted": True, "uid": owned["uid"]})


def cursors(directory: Path) -> dict[str, int]:
    path = directory / "bridge.sqlite"
    if not path.exists():
        return {}
    with sqlite3.connect("file:" + str(path) + "?mode=ro", uri=True) as db:
        return {
            source: int(sequence)
            for source, sequence in db.execute("SELECT source,sequence FROM cursors")
        }


async def application_received(
    engine: Kubernetes, broker: str, run_id: str, deadline: float
) -> dict[str, Any]:
    from .milestone_verify import APPLICATION_COMPLETE

    while time.monotonic() < deadline:
        await engine.check_identity()
        response = json.loads(
            await capture(
                [
                    *engine.base,
                    "-n",
                    NAMESPACE,
                    "exec",
                    "deployment/engine-ingress",
                    "--",
                    "python",
                    "-c",
                    APPLICATION_COMPLETE,
                    json.dumps({"broker": broker, "run_id": run_id}),
                ],
                timeout=15,
            )
        )
        if response["complete"] is True:
            return response
        await asyncio.sleep(2)
    raise RuntimeError(
        "The application's final record was not durably received before capture ended."
    )


async def collection(
    config: RunConfig,
    workload: Kubernetes,
    engine: Kubernetes,
    directory: Path,
    broker: Broker,
    store: Store,
    client_pod: dict[str, Any],
    run_id: str,
    native_id: str,
    network_producer: str,
    native_producer: str,
) -> dict[str, Any]:
    from .milestone_verify import verify

    processes = Processes()
    tasks: list[asyncio.Task[Any]] = []
    secondary = None
    try:
        async with AsyncExitStack() as stack:
            ingress = await stack.enter_async_context(tunnel(engine, processes, "engine-ingress"))
            operator = await stack.enter_async_context(tunnel(engine, processes, "engine-operator"))
            ca = await engine.raw(f"/api/v1/namespaces/{NAMESPACE}/configmaps/engine-ca")
            ca_path = directory / "engine-ca.crt"
            ca_path.write_text(ca["data"]["ca.crt"])
            target = {
                "namespace": client_pod["metadata"]["namespace"],
                "pod": client_pod["metadata"]["name"],
                "pod_uid": client_pod["metadata"]["uid"],
            }
            common: BridgeConnection = {
                "context": config.workload.context,
                "kubeconfig": str(config.workload.kubeconfig),
                "cluster_uid": str(config.workload.cluster_uid),
                "engine_context": config.engine.context,
                "engine_kubeconfig": str(config.engine.kubeconfig),
                "engine_cluster_uid": str(config.engine.cluster_uid),
                "url": ingress,
                "ca": ca_path,
            }
            capture_deadline = time.monotonic() + 900
            native_stop = asyncio.Event()
            controllers = asyncio.create_task(
                Controllers(workload, broker, Toolchain(), tuple(SOURCES)).run()
            )
            bridge = asyncio.create_task(
                run_bridge(
                    **common,
                    broker_id=store.broker_id,
                    producer=network_producer,
                    socket=store.directory / "broker.sock",
                    state=directory / "network-cursors",
                )
            )
            native = asyncio.create_task(
                run_native_bridge(
                    **common,
                    broker_id=native_id,
                    producer=native_producer,
                    state=directory / "native",
                    targets=[target],
                    duration=900,
                    stop_event=native_stop,
                )
            )
            tasks.extend([controllers, bridge, native])
            ready = time.monotonic() + 90
            while time.monotonic() < ready:
                for task in tasks:
                    if task.done():
                        task.result()
                        raise RuntimeError("A telemetry component ended before traffic started.")
                with sqlite3.connect(
                    "file:" + str(directory / "network/events.sqlite") + "?mode=ro", uri=True
                ) as db:
                    http_ready = db.execute(
                        "SELECT count(*) FROM events WHERE source='http' "
                        "AND json_extract(data,'$.event.pod_uid')=? "
                        "AND json_extract(data,'$.event.state')='ready'",
                        (target["pod_uid"],),
                    ).fetchone()[0]
                    packets_ready = db.execute(
                        "SELECT count(*) FROM events WHERE source='packets' "
                        "AND json_extract(data,'$.event.pod_uid')=? "
                        "AND json_extract(data,'$.event.kind')='capture'",
                        (target["pod_uid"],),
                    ).fetchone()[0]
                heads = cursors(directory / "native")
                if (
                    http_ready
                    and packets_ready
                    and heads.get("activity", 0) >= 3
                    and heads.get("runtime", 0) >= 3
                ):
                    break
                await asyncio.sleep(0.5)
            else:
                raise RuntimeError("Not all actual source attachments became ready.")
            if capture_deadline - time.monotonic() < config.duration + 30:
                raise RuntimeError(
                    "Source warmup used too much of the 900-second capture bound. "
                    "Retry with a shorter traffic duration; no traffic was triggered."
                )
            secondary = await workload.session(
                target["namespace"], target["pod"], target["pod_uid"], source="runtime"
            )
            await secondary.open()
            await secondary.control("level", "info")
            await capture(
                [
                    *workload.base,
                    "-n",
                    target["namespace"],
                    "exec",
                    target["pod"],
                    "-c",
                    "ubuntu",
                    "--",
                    "touch",
                    "/tmp/start",
                ]
            )
            started_ns = time.time_ns()
            started = time.monotonic()
            save(
                directory / "traffic-start.json",
                {"started_ns": started_ns, "duration": config.duration},
            )
            token = ""
            token_deadline = 0.0
            samples = []
            async with httpx.AsyncClient(
                verify=ssl.create_default_context(cafile=str(ca_path)), trust_env=False, timeout=20
            ) as http:

                async def get(path: str) -> dict[str, Any]:
                    nonlocal token, token_deadline
                    if time.monotonic() >= token_deadline:
                        await engine.check_identity()
                        token = (
                            (
                                await capture(
                                    [
                                        *engine.base,
                                        "-n",
                                        NAMESPACE,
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
                        token_deadline = time.monotonic() + 480
                    response = await http.get(
                        operator + path, headers={"Authorization": "Bearer " + token}
                    )
                    response.raise_for_status()
                    return response.json()

                await tls_proof(workload, target, run_id, directory)
                print(
                    "All sources attached; real Ubuntu traffic is running. "
                    "Open processing companion :8001.",
                    flush=True,
                )
                stop_at = started + config.duration + 5
                while time.monotonic() < stop_at:
                    for task in tasks:
                        if task.done():
                            task.result()
                            raise RuntimeError("A telemetry component ended during the run.")
                    status = await get("/v1/status")
                    if status["control_enabled"] or status["automatic_release"]:
                        raise RuntimeError("Observe-only control state changed.")
                    telemetry = await get("/v1/telemetry")
                    rows = [
                        row
                        for row in telemetry["sources"]
                        if row["broker_id"] in (store.broker_id, native_id)
                    ]
                    samples.append({"time_ns": time.time_ns(), "sources": rows})
                    save(directory / "samples.json", samples)
                    print(
                        {row["source"]: (row["accepted"], row["projected"]) for row in rows},
                        flush=True,
                    )
                    await asyncio.sleep(min(10, max(0, stop_at - time.monotonic())))
                completed = await application_received(
                    engine, native_id, run_id, min(capture_deadline, time.monotonic() + 45)
                )
                save(directory / "application-complete.json", completed)
                await secondary.control("level", "warning")
                await secondary.close()
                secondary = None
                native_stop.set()
                await native
                controllers.cancel()
                try:
                    await controllers
                except asyncio.CancelledError:
                    pass
                for source in SOURCES:
                    await broker.publish(
                        source,
                        {
                            "kind": "coverage",
                            "state": "stopped",
                            "reason": "bounded-milestone-completed",
                        },
                    )
                heads = {source: int(store.status(source)["sequence"]) for source in SOURCES}
                deadline = time.monotonic() + 120
                while cursors(directory / "network-cursors") != heads:
                    if bridge.done():
                        bridge.result()
                        raise RuntimeError(
                            "Network bridge ended before the final source records drained."
                        )
                    if time.monotonic() >= deadline:
                        raise RuntimeError("Network delivery did not drain; journals retained.")
                    await asyncio.sleep(0.5)
                deadline = time.monotonic() + 120
                while True:
                    telemetry = await get("/v1/telemetry")
                    rows = [
                        row
                        for row in telemetry["sources"]
                        if row["broker_id"] in (store.broker_id, native_id)
                    ]
                    if len({row["source"] for row in rows}) == 8 and all(
                        row["accepted"] == row["projected"] for row in rows
                    ):
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError(
                            "Accepted records have not all reached query projection."
                        )
                    await asyncio.sleep(2)
            save(
                directory / "collection-complete.json",
                {"native_drained": True, "network_heads": heads, "completed_ns": time.time_ns()},
            )
            return await verify(engine, directory, native_id, store.broker_id, run_id, started_ns)
    finally:
        cleanup_results: list[Any] = []
        if secondary is not None:
            cleanup_results.extend(await asyncio.gather(secondary.close(), return_exceptions=True))
        for task in tasks:
            if not task.done():
                task.cancel()
        results = [*cleanup_results, *await asyncio.gather(*tasks, return_exceptions=True)]
        await processes.close()
        failures = [
            result
            for result in results
            if isinstance(result, BaseException) and not isinstance(result, asyncio.CancelledError)
        ]
        if failures:
            raise BaseExceptionGroup(
                "Telemetry components failed; retained journals need review.", failures
            )


async def tls_proof(
    workload: Kubernetes, target: dict[str, str], run_id: str, directory: Path
) -> None:
    public = await workload.raw("/api/v1/namespaces/straightjacket-system/secrets/lab-root-ca")
    if set(public["data"]) != {"ca.crt"}:
        raise RuntimeError("The public CA Secret has an unexpected layout.")
    root = x509.load_pem_x509_certificate(base64.b64decode(public["data"]["ca.crt"]))
    code = (
        "import base64,json,socket,ssl,sys;"
        "s=ssl.create_default_context().wrap_socket(socket.create_connection((sys.argv[1],443),timeout=12),server_hostname=sys.argv[1]);"
        "cert=s.getpeercert(binary_form=True);"
        "s.sendall(('GET /robots.txt?sj_milestone='+sys.argv[2]+"
        "' HTTP/1.1\\r\\nHost: '+sys.argv[1]+"
        "'\\r\\nConnection: close\\r\\n\\r\\n').encode());"
        "reply=s.recv(8192);s.close();"
        "print(json.dumps({'leaf':base64.b64encode(cert).decode(),'status':reply.split(b'\\r\\n',1)[0].decode()}))"
    )
    reply = json.loads(
        await capture(
            [
                *workload.base,
                "-n",
                target["namespace"],
                "exec",
                target["pod"],
                "-c",
                "ubuntu",
                "--",
                "python3",
                "-c",
                code,
                ORIGIN,
                run_id,
            ],
            timeout=35,
        )
    )
    leaf = x509.load_der_x509_certificate(base64.b64decode(reply.pop("leaf")))
    leaf.verify_directly_issued_by(root)
    save(directory / "tls-proof.json", {**reply, "verified_lab_signature": True})


async def run(config: RunConfig, directory: Path) -> None:
    if len(os.fsencode(directory / "network/broker.sock")) >= 104:
        raise ValueError("Use a shorter private run path so the broker Unix socket fits.")
    run_id = str(uuid.uuid4())
    namespace = "sj-milestone-" + run_id[:8]
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    save(
        directory / "run.json",
        {"run_id": run_id, "namespace": namespace, **config.model_dump(mode="json")},
    )
    binary = await kubectl()
    workload = Kubernetes(binary, config.workload.context, str(config.workload.kubeconfig))
    engine = Kubernetes(binary, config.engine.context, str(config.engine.kubeconfig))
    await workload.connect()
    await engine.connect()
    if workload.cluster_uid != str(config.workload.cluster_uid) or engine.cluster_uid != str(
        config.engine.cluster_uid
    ):
        raise RuntimeError("Selected cluster identities differ from the reviewed configuration.")
    network_health = await calico_readiness(engine.raw, api_policy=(NAMESPACE, "engine-api-only"))
    save(directory / "engine-network-readiness.json", network_health)
    require_calico_ready(network_health)
    existing = await workload.raw("/api/v1/pods")
    if any(
        pod["spec"].get("runtimeClassName") == "gvisor"
        and pod["status"]["phase"] not in ("Succeeded", "Failed")
        for pod in existing["items"]
    ):
        raise RuntimeError(
            "This bounded demo requires an otherwise idle workload lab; "
            "existing workloads are untouched."
        )
    baseline_dns = await workload.raw(
        "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/non-system-dns-https-allowlist"
    )
    store = Store(directory / "network", workload.cluster_uid)
    broker = Broker(store)
    native_id = uuid.uuid4().hex
    producers = [
        {
            "producer_id": f"{kind}-{run_id[:8]}",
            "cluster_uid": workload.cluster_uid,
            "broker_id": identity,
            "actor": ACTOR,
            "mode": "live",
        }
        for kind, identity in (("network", store.broker_id), ("native", native_id))
    ]
    save(directory / "enrollments.json", producers)
    namespace_metadata = None
    pod_uids: set[str] = set()
    proof: dict[str, Any] | None = None
    try:
        async with pull_access(config, workload, directory):
            await enroll(config, engine, directory, producers)
            documents = manifests(namespace, config.image, run_id)
            namespace_metadata = (
                await write_resource(workload, directory, "namespace", documents[0], "create")
            )["metadata"]
            for index, document in enumerate(documents[1:], 1):
                created = await write_resource(
                    workload, directory, f"peer-resource-{index}", document, "create"
                )
                if created["kind"] == "Pod":
                    pod_uids.add(created["metadata"]["uid"])
            peer = await ready_pod(workload, namespace, "ubuntu-peer")
            client = manifests(namespace, config.image, run_id, peer_ip=peer["status"]["podIP"])[0]
            client["spec"]["containers"][0]["args"][-1] = str(config.duration)
            created = await write_resource(workload, directory, "client", client, "create")
            pod_uids.add(created["metadata"]["uid"])
            client = await ready_pod(workload, namespace, "ubuntu-client")
            save(
                directory / "native-targets.json",
                [
                    {
                        "namespace": namespace,
                        "pod": client["metadata"]["name"],
                        "pod_uid": client["metadata"]["uid"],
                    }
                ],
            )
            save(
                directory / "pods.json",
                {
                    role: {
                        "name": pod["metadata"]["name"],
                        "uid": pod["metadata"]["uid"],
                        "ip": pod["status"]["podIP"],
                        "namespace": namespace,
                    }
                    for role, pod in (("client", client), ("peer", peer))
                },
            )
            await broker.start()
            proof = await collection(
                config,
                workload,
                engine,
                directory,
                broker,
                store,
                client,
                run_id,
                native_id,
                producers[0]["producer_id"],
                producers[1]["producer_id"],
            )
    finally:
        await broker.close()
        store.close()
        if namespace_metadata:
            await remove_namespace(workload, directory, namespace_metadata, run_id, pod_uids)
        current_dns = await workload.raw(
            "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies/non-system-dns-https-allowlist"
        )
        if (
            current_dns["metadata"]["uid"] != baseline_dns["metadata"]["uid"]
            or current_dns["spec"] != baseline_dns["spec"]
        ):
            raise RuntimeError("Clusterwide DNS changed during verification; review required.")
    if proof is not None:
        save(
            directory / "result.json",
            {
                **proof,
                "cleanup_complete": True,
                "clusterwide_dns_unchanged": True,
                "completed_ns": time.time_ns(),
            },
        )
        print(
            "Verified and cleaned up. Evidence and journals retained at " + str(directory),
            flush=True,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument(
        "--state", type=Path, required=True, help="New private run directory; never reused"
    )
    parser.add_argument(
        "--confirm", action="store_true", help="Approve the bounded plan printed below"
    )
    args = parser.parse_args()
    try:
        config = RunConfig.load(args.config.resolve())
    except (OSError, ValueError):
        parser.error(
            "Invalid run configuration. Use the reviewed example with existing isolated "
            "credentials and exact identities; do not put credentials in the JSON file."
        )
    print(
        json.dumps(
            {
                "workload_context": config.workload.context,
                "engine_context": config.engine.context,
                "duration_seconds": config.duration,
                "external_origin": ORIGIN,
                "writes": [
                    "new owned restricted namespace/Ubuntu Pods and exact peer/DNS policies",
                    "append two live producer enrollments and restart only engine-ingress",
                    "temporary HTTP/packet helpers and runtime diagnostic level on the test Pod",
                    "temporary exact-registry AcrPull if missing"
                    if config.pull_access
                    else "no Azure role changes",
                ],
                "cleanup": (
                    "stop sources, drain journals, delete only UID-checked test resources "
                    "and owned pull grant"
                ),
                "preserved": (
                    "existing workloads, engine data/checkpoints, credentials, "
                    "clusterwide DNS and node sizing"
                ),
            },
            indent=2,
        ),
        flush=True,
    )
    if not args.confirm:
        print("Plan only. Rerun with --confirm after reviewing both targets and these writes.")
        return

    async def approved() -> None:
        task = asyncio.current_task()
        assert task is not None
        loop = asyncio.get_running_loop()
        loop.add_signal_handler(
            signal.SIGTERM, lambda: task.cancel() if not task.cancelling() else None
        )
        try:
            await run(config, args.state.resolve())
        finally:
            loop.remove_signal_handler(signal.SIGTERM)

    asyncio.run(approved())


if __name__ == "__main__":
    main()
