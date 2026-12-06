"""Independent, explicit-context node sampling; no companion or workload controls."""

import argparse
import asyncio
import base64
import json
import logging
import os
import re
import secrets
import signal
import tempfile
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field
from straightjacket_telemetry.kubernetes import Kubernetes, bounded, capture, terminate
from straightjacket_telemetry.processes import Processes

from .bridge import validate_context
from .tools import kubectl

LOGGER = logging.getLogger(__name__)
NAMESPACE = "straightjacket-processing"
ROLE = "engine-node-metrics"
SECRET = "engine-credentials-" + ROLE
MAX_ROWS = 150_000
Cluster = Literal["engine", "workload"]
CLUSTERS: tuple[Cluster, ...] = ("engine", "workload")


class Target(BaseModel):
    model_config = ConfigDict(extra="forbid")
    context: str = Field(min_length=1, max_length=253)
    kubeconfig: Path
    cluster_uid: str = Field(min_length=1, max_length=253, pattern=r"^[a-zA-Z0-9_.:-]+$")


class Configuration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    engine: Target
    workload: Target

    @classmethod
    def read(cls, path: Path) -> "Configuration":
        value = cls.model_validate_json(path.read_text())
        for target in (value.engine, value.workload):
            target.kubeconfig = (path.resolve().parent / target.kubeconfig).resolve()
            validate_context(target.context, str(target.kubeconfig))
        if value.engine.cluster_uid == value.workload.cluster_uid:
            raise ValueError("This sampler requires two independently verified clusters.")
        return value


class IdentityChanged(PermissionError):
    pass


async def identify(kube: Kubernetes, expected: str) -> None:
    if (await kube.raw("/api/v1/namespaces/kube-system"))["metadata"]["uid"] != expected:
        raise IdentityChanged("Cluster identity changed; node collection is stopped.")


def quantity(value: str) -> Decimal:
    match = re.fullmatch(
        r"([0-9]+(?:\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]{1,3}|[numkKMGTPE]|[KMGTPE]i)?",
        value,
    )
    if not match:
        raise ValueError("Invalid nonnegative Kubernetes resource quantity.")
    suffix = match[2] or ""
    scales = {
        "": Decimal(1),
        "n": Decimal("1e-9"),
        "u": Decimal("1e-6"),
        "m": Decimal("1e-3"),
        "k": Decimal(1000),
        "K": Decimal(1000),
        "M": Decimal("1e6"),
        "G": Decimal("1e9"),
        "T": Decimal("1e12"),
        "P": Decimal("1e15"),
        "E": Decimal("1e18"),
        **{letter + "i": Decimal(1024) ** index for index, letter in enumerate("KMGTPE", 1)},
    }
    scale = (
        Decimal(10) ** int(suffix[1:])
        if re.fullmatch(r"[eE][+-]?[0-9]+", suffix)
        else scales[suffix]
    )
    return Decimal(match[1]) * scale


def timestamp(value: str) -> datetime:
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("Metric timestamps require a timezone.")
    return result.astimezone(UTC)


def duration(value: str) -> float:
    part = r"([0-9]+(?:\.[0-9]+)?)(ns|us|\u00b5s|ms|s|m|h)"
    if len(value) > 64 or re.fullmatch(f"(?:{part})+", value) is None:
        raise ValueError("Unsupported node metric measurement window.")
    units = {
        "ns": Decimal("1e-9"),
        "us": Decimal("1e-6"),
        "\u00b5s": Decimal("1e-6"),
        "ms": Decimal(".001"),
        "s": Decimal(1),
        "m": Decimal(60),
        "h": Decimal(3600),
    }
    seconds = sum(Decimal(amount) * units[unit] for amount, unit in re.findall(part, value))
    if not 0 < seconds <= 3600:
        raise ValueError("Node metric measurement window is outside its supported bound.")
    return float(seconds)


def samples(
    nodes: list[dict[str, Any]], metrics: list[dict[str, Any]], at: datetime
) -> list[dict[str, Any]]:
    if not nodes or len(nodes) > 128 or len(metrics) > 128:
        raise ValueError("Node inventory is empty or exceeds its 128-node bound.")
    by_name = {item["metadata"]["name"]: item for item in metrics}
    if len(by_name) != len(metrics):
        raise ValueError("Duplicate node metric identity.")
    result = []
    seen = set()
    for node in nodes:
        metadata, status = node["metadata"], node["status"]
        name, uid = metadata["name"], metadata["uid"]
        if (
            not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", name)
            or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,253}", uid)
            or name in seen
        ):
            raise ValueError("Invalid or duplicate node identity.")
        seen.add(name)
        allocatable = status["allocatable"]
        cpu, memory = quantity(allocatable["cpu"]), quantity(allocatable["memory"])
        if not 0 < cpu <= 65536 or not 0 < memory < 2**63 or memory != int(memory):
            raise ValueError("Invalid allocatable node capacity.")
        pool = metadata.get("labels", {}).get("agentpool", "unlabelled")
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,63}", pool):
            raise ValueError("Invalid node pool label.")
        conditions = {entry["type"]: entry["status"] for entry in status.get("conditions", [])}
        row = {
            "node_uid": uid,
            "node_name": name,
            "pool": pool,
            "metrics_at": None,
            "window_seconds": None,
            "cpu_cores": None,
            "memory_bytes": None,
            "cpu_allocatable": float(cpu),
            "memory_allocatable": int(memory),
            **{
                key: {"True": True, "False": False}.get(conditions.get(kind, "Unknown"))
                for key, kind in (
                    ("ready", "Ready"),
                    ("memory_pressure", "MemoryPressure"),
                    ("disk_pressure", "DiskPressure"),
                    ("pid_pressure", "PIDPressure"),
                )
            },
        }
        metric = by_name.get(name)
        if metric is not None:
            measured = timestamp(metric["timestamp"])
            created = timestamp(metadata["creationTimestamp"])
            if measured < created or measured > at + timedelta(seconds=30):
                raise ValueError("Metric timestamp conflicts with node identity or collector time.")
            window = duration(metric["window"])
            usage_cpu = quantity(metric["usage"]["cpu"])
            usage_memory = quantity(metric["usage"]["memory"])
            if not 0 <= usage_cpu <= 65536 or not 0 <= usage_memory < 2**63:
                raise ValueError("Node usage exceeds its supported bounds.")
            if usage_memory != int(usage_memory):
                raise ValueError("Node memory usage is not an integral byte count.")
            row.update(
                metrics_at=measured,
                window_seconds=window,
                cpu_cores=float(usage_cpu),
                memory_bytes=int(usage_memory),
            )
        result.append(row)
    return result


def record(
    db: psycopg.Connection[dict[str, Any]],
    cluster: Cluster,
    at: datetime,
    rows: list[dict[str, Any]] | None,
    *,
    continuous: bool,
) -> None:
    db.execute("SET LOCAL statement_timeout='15s'")
    db.execute("SELECT pg_advisory_xact_lock(hashtext('straightjacket-node-metrics'))")
    collection = "continuous" if continuous else "snapshot"
    if rows is None:
        db.execute(
            "INSERT INTO engine_node_polls(cluster,checked_at,collection,state,reason,"
            "nodes,measured)"
            " VALUES(%s,%s,%s,'unavailable','collection-failed',0,0) ON CONFLICT(cluster) DO UPDATE"
            " SET checked_at=excluded.checked_at,collection=excluded.collection,"
            "state=excluded.state,reason=excluded.reason,nodes=0,measured=0 "
            "WHERE excluded.checked_at>=engine_node_polls.checked_at",
            (cluster, at, collection),
        )
        return
    db.execute("DELETE FROM engine_node_samples WHERE captured_at<now()-interval '7 days'")
    count = db.execute("SELECT count(*) AS n FROM engine_node_samples").fetchone()
    assert count is not None
    if count["n"] + len(rows) > MAX_ROWS:
        raise ValueError("Node metric history reached its explicit 150000-row capacity.")
    for row in rows:
        db.execute(
            "INSERT INTO engine_node_samples(cluster,captured_at,node_uid,node_name,pool,"
            "metrics_at,window_seconds,cpu_cores,memory_bytes,cpu_allocatable,memory_allocatable,"
            "ready,memory_pressure,disk_pressure,pid_pressure) VALUES "
            "(%(cluster)s,%(captured_at)s,%(node_uid)s,%(node_name)s,%(pool)s,%(metrics_at)s,"
            "%(window_seconds)s,%(cpu_cores)s,%(memory_bytes)s,%(cpu_allocatable)s,"
            "%(memory_allocatable)s,%(ready)s,%(memory_pressure)s,%(disk_pressure)s,"
            "%(pid_pressure)s) ON CONFLICT DO NOTHING",
            {"cluster": cluster, "captured_at": at, **row},
        )
    measured = sum(
        row["metrics_at"] is not None and row["metrics_at"] >= at - timedelta(minutes=3)
        for row in rows
    )
    db.execute(
        "INSERT INTO engine_node_polls(cluster,checked_at,last_success_at,collection,state,"
        "reason,nodes,measured) VALUES(%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(cluster) DO UPDATE "
        "SET checked_at=excluded.checked_at,last_success_at=excluded.last_success_at,"
        "collection=excluded.collection,state=excluded.state,reason=excluded.reason,"
        "nodes=excluded.nodes,measured=excluded.measured "
        "WHERE excluded.checked_at>=engine_node_polls.checked_at",
        (
            cluster,
            at,
            at,
            collection,
            "ready" if measured == len(rows) else "partial",
            "none" if measured == len(rows) else "missing-metrics",
            len(rows),
            measured,
        ),
    )


@asynccontextmanager
async def database(
    engine: Kubernetes, *, provisioning: bool = False
) -> AsyncIterator[psycopg.Connection[dict[str, Any]]]:
    await identify(engine, engine.cluster_uid)
    name = "engine-credentials-engine-bootstrap" if provisioning else SECRET
    secret = await engine.raw(f"/api/v1/namespaces/{NAMESPACE}/secrets/{name}")
    settings = conninfo_to_dict(base64.b64decode(secret["data"]["ENGINE_DATABASE_URL"]).decode())
    if (
        settings.get("user") != ("postgres" if provisioning else ROLE)
        or settings.get("host") != "postgres"
        or settings.get("dbname") != "straightjacket"
        or settings.get("sslmode") != "verify-full"
        or not settings.get("password")
        or set(settings) - {"user", "password", "host", "dbname", "sslmode", "sslrootcert"}
    ):
        raise ValueError("Node collector database credential has unexpected authority or TLS.")
    public = await engine.raw(f"/api/v1/namespaces/{NAMESPACE}/configmaps/engine-ca")
    processes = Processes(limit=1)
    with tempfile.NamedTemporaryFile(mode="w", prefix="engine-metrics-ca-", suffix=".crt") as ca:
        ca.write(public["data"]["ca.crt"])
        ca.flush()
        async with processes.spawn(
            [
                *engine.base,
                "--request-timeout=0",
                "-n",
                NAMESPACE,
                "port-forward",
                "--address=127.0.0.1",
                "service/postgres",
                "0:5432",
            ],
            env={**os.environ, "KUBECTL_PORT_FORWARD_WEBSOCKETS": "false"},
        ) as running:
            assert running.process.stdout is not None
            async with asyncio.timeout(25):
                line = await running.process.stdout.readline()
            port = re.fullmatch(rb"Forwarding from 127\.0\.0\.1:(\d+) -> 5432\s*", line)
            if not port:
                raise RuntimeError("The fixed private PostgreSQL tunnel did not become ready.")
            settings.update(
                hostaddr="127.0.0.1",
                port=port[1].decode(),
                sslrootcert=ca.name,
                connect_timeout="10",
            )
            with psycopg.connect(make_conninfo("", **settings), row_factory=dict_row) as db:
                await identify(engine, engine.cluster_uid)
                yield db


async def provision(engine: Kubernetes) -> None:
    # Explicit setup only. An existing credential or database role is never reset.
    existing = json.loads(
        await capture(
            [
                *engine.base,
                "--request-timeout=20s",
                "-n",
                NAMESPACE,
                "get",
                "secret",
                SECRET,
                "--ignore-not-found",
                "-o",
                "json",
            ]
        )
        or b"null"
    )
    if existing is None:
        password = secrets.token_urlsafe(32)
        value = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": SECRET,
                "namespace": NAMESPACE,
                "labels": {"app.kubernetes.io/part-of": "straightjacket-engine"},
            },
            "type": "Opaque",
            "stringData": {
                "ENGINE_DATABASE_URL": f"postgresql://{ROLE}:{quote(password)}@postgres/straightjacket"
                "?sslmode=verify-full&sslrootcert=/ca/ca.crt"
            },
        }
        async with database(engine, provisioning=True) as db:
            if db.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (ROLE,)).fetchone():
                raise ValueError("Metrics role already exists without its credential; no reset.")
        # kubectl's stdin is used so credential material never appears in argv or a file.
        process = await asyncio.create_subprocess_exec(
            *engine.base,
            "--request-timeout=20s",
            "create",
            "-f",
            "-",
            "-o",
            "name",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        assert process.stdin is not None and process.stdout is not None
        assert process.stderr is not None
        readers = [
            asyncio.create_task(bounded(process.stdout, 4096)),
            asyncio.create_task(bounded(process.stderr, 8192)),
        ]
        try:
            async with asyncio.timeout(25):
                process.stdin.write(json.dumps(value).encode())
                await process.stdin.drain()
                process.stdin.close()
                await asyncio.gather(*readers)
                await process.wait()
            if process.returncode:
                raise RuntimeError("Could not create the scoped metrics credential; setup stopped.")
        finally:
            await terminate(process)
            for reader in readers:
                if not reader.done():
                    reader.cancel()
            await asyncio.gather(*readers, return_exceptions=True)
    else:
        if (
            existing["metadata"].get("labels", {}).get("app.kubernetes.io/part-of")
            != "straightjacket-engine"
        ):
            raise ValueError("Existing metrics credential has unknown ownership.")
        values = conninfo_to_dict(
            base64.b64decode(existing["data"]["ENGINE_DATABASE_URL"]).decode()
        )
        if values.get("user") != ROLE:
            raise ValueError("Existing metrics credential has unexpected authority.")
        existing_password = values.get("password")
        if not isinstance(existing_password, str) or not existing_password:
            raise ValueError("Existing metrics credential has no usable password.")
        password = existing_password
    async with database(engine, provisioning=True) as db:
        if not db.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (ROLE,)).fetchone():
            db.execute(
                sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                    sql.Identifier(ROLE), sql.Literal(password)
                )
            )
        db.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(ROLE)))
        db.execute(
            sql.SQL("GRANT SELECT,INSERT,DELETE ON engine_node_samples TO {}").format(
                sql.Identifier(ROLE)
            )
        )
        db.execute(
            sql.SQL("GRANT SELECT,INSERT,UPDATE ON engine_node_polls TO {}").format(
                sql.Identifier(ROLE)
            )
        )
        db.execute(
            sql.SQL("ALTER ROLE {} SET statement_timeout='15s'").format(sql.Identifier(ROLE))
        )
    async with database(engine) as db:
        denied = db.execute(
            "SELECT has_table_privilege(current_user,'events','SELECT') AS events,"
            "has_table_privilege(current_user,'incidents','SELECT') AS incidents"
        ).fetchone()
        if denied is None or any(denied.values()):
            raise PermissionError("Metrics credential has unexpected raw-data privileges.")
    LOGGER.info("Metrics-only credential ready; no collection has started.")


async def collect(configuration: Configuration, *, once: bool = False, setup: bool = False) -> None:
    binary = await kubectl()
    clients = {}
    for cluster in CLUSTERS:
        target = getattr(configuration, cluster)
        kube = Kubernetes(binary, target.context, str(target.kubeconfig))
        await kube.connect()
        await identify(kube, target.cluster_uid)
        clients[cluster] = kube
    engine = clients["engine"]
    if setup:
        await provision(engine)
        return
    stopped = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(signum, stopped.set)
    while not stopped.is_set():
        started = time.monotonic()
        readings: list[tuple[Cluster, datetime, list[dict[str, Any]] | None]] = []
        for cluster in CLUSTERS:
            kube = clients[cluster]
            at = datetime.now(UTC)
            rows = None
            try:
                await identify(kube, kube.cluster_uid)
                nodes = await kube.raw("/api/v1/nodes?limit=128")
                if nodes.get("metadata", {}).get("continue"):
                    raise ValueError("Node inventory exceeds its page bound.")
                metrics = await kube.raw("/apis/metrics.k8s.io/v1beta1/nodes")
                await identify(kube, kube.cluster_uid)
                rows = samples(nodes["items"], metrics["items"], at)
            except (RuntimeError, ValueError, KeyError, TimeoutError) as error:
                LOGGER.error(
                    "%s node metrics unavailable (%s); recording a gap.",
                    cluster,
                    type(error).__name__,
                )
            readings.append((cluster, at, rows))
        async with database(engine) as db:
            for cluster, at, rows in readings:
                record(db, cluster, at, rows, continuous=not once)
        LOGGER.info(
            "Stored node poll: %s",
            {cluster: len(rows) if rows else 0 for cluster, _, rows in readings},
        )
        if once:
            if any(rows is None for _, _, rows in readings):
                raise RuntimeError("Node snapshot was incomplete; failure remains visible.")
            return
        try:
            await asyncio.wait_for(
                stopped.wait(), timeout=max(10, 60 - (time.monotonic() - started))
            )
        except TimeoutError:
            pass


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="Record a labelled one-time snapshot.")
    mode.add_argument(
        "--provision", action="store_true", help="Explicitly create a scoped credential."
    )
    parser.add_argument(
        "--confirm", action="store_true", help="Approve scoped credential creation."
    )
    args = parser.parse_args()
    if args.provision and not args.confirm:
        parser.error(
            "--provision needs --confirm after reviewing the scoped database/Secret change."
        )
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    asyncio.run(collect(Configuration.read(args.config), once=args.once, setup=args.provision))


if __name__ == "__main__":
    main()
