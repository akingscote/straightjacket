"""Fixed AKS release rendering and bounded, explicit service initialization."""

import argparse
import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import re
import secrets
import ssl
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import yaml
from confluent_kafka import KafkaException
from confluent_kafka.admin import (
    AclBinding,
    AclOperation,
    AclPermissionType,
    AdminClient,
    NewTopic,
    ResourcePatternType,
    ResourceType,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from psycopg import sql
from straightjacket_telemetry.kubernetes import Kubernetes

from .bridge import validate_context
from .config import Settings
from .grafana import dashboard_files, provisioning
from .kafka import configuration
from .store import Store
from .tools import kubectl

NAMESPACE = "straightjacket-processing"
ACCOUNTS = (
    "engine-ingress",
    "engine-operator",
    "engine-coordinator",
    "engine-outbox",
    "engine-judge",
    "engine-query",
    "engine-bootstrap",
    "flink",
    "grafana",
)
TOPICS = (
    "sj.observations.v1",
    "sj.findings.v1",
    "sj.incidents.v1",
    "sj.judge.requests.v1",
    "sj.judge.results.v1",
    "sj.errors.v1",
    "sj.quarantine.v1",
)
IMAGES = {
    "postgres": (
        "postgres:17.12@sha256:223efeb196329b55b3b9a13db144956411dbc18e727e59f681c3e0aede6475cf"
    ),
    "kafka": (
        "apache/kafka:4.1.2@sha256:5cc2a2fd93fa2687b44015eee04fb2c3edd9e526bd64bf8bec5ff1e268772e0e"
    ),
    "clickhouse": (
        "clickhouse/clickhouse-server:25.8.33@sha256:"
        "0152dd511befe6a2c2ef53e930726179669b08116da78500b37c51c96ff5ee77"
    ),
    "grafana": (
        "grafana/grafana-oss:12.4.3@sha256:"
        "2e986801428cd689c2358605289c90ab37d2b39e24808874971f54c99bcdc412"
    ),
}


def initialize_database(store: Store, credentials: dict[str, Any]) -> None:
    store.migrate()
    grants = {
        "engine-ingress": (
            "events",
            "batches",
            "checkpoints",
            "outbox",
            "http_messages",
            "evidence_objects",
            "evidence_usage",
            "evidence_locations",
        ),
        "engine-operator": ("incidents", "transitions", "decisions", "actions", "outbox", "errors"),
        "engine-coordinator": (
            "events",
            "incidents",
            "transitions",
            "actions",
            "assessments",
            "outbox",
            "errors",
            "control_observations",
        ),
        "engine-judge": ("outbox", "errors"),
        "engine-query": ("outbox", "errors", "query_receipts"),
        "engine-outbox": ("outbox",),
    }
    with store.connect() as db:
        db.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        for role, tables in grants.items():
            if not db.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (role,)).fetchone():
                db.execute(
                    sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                        sql.Identifier(role),
                        sql.Literal(credentials[role]["database"]),
                    )
                )
            db.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(role)))
            db.execute(sql.SQL("GRANT SELECT ON engine_schema TO {}").format(sql.Identifier(role)))
            for table in tables:
                privileges = "SELECT,INSERT"
                if table in (
                    "incidents",
                    "actions",
                    "assessments",
                    "checkpoints",
                    "http_messages",
                    "control_observations",
                    "evidence_usage",
                ):
                    privileges += ",UPDATE"
                if role == "engine-coordinator" and table == "events":
                    privileges = "SELECT"
                if role == "engine-outbox":
                    privileges = "SELECT,UPDATE(published_at)"
                db.execute(
                    sql.SQL("GRANT {} ON {} TO {}").format(
                        sql.SQL(privileges), sql.Identifier(table), sql.Identifier(role)
                    )
                )
            db.execute(
                sql.SQL("GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO {}").format(
                    sql.Identifier(role)
                )
            )
        if not db.execute("SELECT 1 FROM pg_roles WHERE rolname='grafana'").fetchone():
            db.execute(
                sql.SQL("CREATE ROLE grafana LOGIN PASSWORD {}").format(
                    sql.Literal(credentials["grafana"]["database"])
                )
            )
        db.execute(Path(__file__).with_name("grafana_access.sql").read_text())
        db.execute(Path(__file__).with_name("telemetry_access.sql").read_text())
        db.execute('GRANT SELECT ON query_receipts TO "engine-operator"')
        db.execute('GRANT SELECT ON control_observations TO "engine-operator"')
        db.execute('GRANT SELECT ON evidence_locations TO "engine-operator"')


def initialize(store: Store) -> None:
    credentials = json.loads(os.environ["ENGINE_ALL_CREDENTIALS"])
    initialize_database(store, credentials)
    admin = AdminClient(configuration())
    futures = admin.create_topics(
        [
            NewTopic(
                name,
                num_partitions=2,
                replication_factor=1,
                config={
                    "retention.ms": "86400000",
                    "retention.bytes": "67108864",
                    "max.message.bytes": "4194304",
                },
            )
            for name in TOPICS
        ],
        request_timeout=20,
    )
    for future in futures.values():
        try:
            future.result()
        except KafkaException as error:
            if error.args[0].name() != "TOPIC_ALREADY_EXISTS":
                raise
    permissions = {
        "engine-outbox": {
            AclOperation.WRITE: [
                "sj.observations.v1",
                "sj.incidents.v1",
                "sj.judge.requests.v1",
                "sj.judge.results.v1",
                "sj.quarantine.v1",
            ]
        },
        "flink": {
            AclOperation.READ: ["sj.observations.v1"],
            AclOperation.WRITE: ["sj.findings.v1", "sj.errors.v1"],
        },
        "engine-coordinator": {
            AclOperation.READ: ["sj.findings.v1", "sj.judge.results.v1", "sj.errors.v1"]
        },
        "engine-judge": {AclOperation.READ: ["sj.judge.requests.v1"]},
        "engine-query": {AclOperation.READ: ["sj.observations.v1"]},
    }
    bindings = []
    for principal, operations in permissions.items():
        for operation, topics in operations.items():
            for topic in topics:
                bindings.append(
                    AclBinding(
                        ResourceType.TOPIC,
                        topic,
                        ResourcePatternType.LITERAL,
                        "User:" + principal,
                        "*",
                        operation,
                        AclPermissionType.ALLOW,
                    )
                )
        group = "straightjacket-" + principal.removeprefix("engine-") + "-v1"
        bindings.append(
            AclBinding(
                ResourceType.GROUP,
                group,
                ResourcePatternType.LITERAL,
                "User:" + principal,
                "*",
                AclOperation.READ,
                AclPermissionType.ALLOW,
            )
        )
    for principal in ("engine-outbox", "flink"):
        bindings.append(
            AclBinding(
                ResourceType.BROKER,
                "kafka-cluster",
                ResourcePatternType.LITERAL,
                "User:" + principal,
                "*",
                AclOperation.IDEMPOTENT_WRITE,
                AclPermissionType.ALLOW,
            )
        )
    for future in admin.create_acls(bindings, request_timeout=20).values():
        future.result()
    context = ssl.create_default_context(cafile=os.environ["ENGINE_CA_FILE"])
    with httpx.Client(
        verify=context,
        timeout=20,
        auth=("bootstrap", credentials["engine-bootstrap"]["clickhouse"]),
    ) as client:
        for statement in (
            "CREATE DATABASE IF NOT EXISTS straightjacket",
            "CREATE TABLE IF NOT EXISTS straightjacket.events "
            "(event_id String,cluster_uid String,signal String,mode String,"
            "ingested_time_ns UInt64,raw_ref String,entities String) "
            "ENGINE=ReplacingMergeTree ORDER BY (cluster_uid,event_id)",
        ):
            client.post("https://clickhouse:8443", content=statement).raise_for_status()


def resource(kind: str, name: str, **fields: Any) -> dict[str, Any]:
    versions = {
        "Deployment": "apps/v1",
        "StatefulSet": "apps/v1",
        "Job": "batch/v1",
        "Role": "rbac.authorization.k8s.io/v1",
        "RoleBinding": "rbac.authorization.k8s.io/v1",
        "ClusterRole": "rbac.authorization.k8s.io/v1",
        "ClusterRoleBinding": "rbac.authorization.k8s.io/v1",
        "NetworkPolicy": "networking.k8s.io/v1",
        "PodDisruptionBudget": "policy/v1",
        "ValidatingAdmissionPolicy": "admissionregistration.k8s.io/v1",
        "ValidatingAdmissionPolicyBinding": "admissionregistration.k8s.io/v1",
    }
    metadata: dict[str, Any] = {
        "name": name,
        "labels": {"app.kubernetes.io/part-of": "straightjacket-engine"},
    }
    if not kind.startswith("Cluster"):
        metadata["namespace"] = NAMESPACE
    return {"apiVersion": versions.get(kind, "v1"), "kind": kind, "metadata": metadata, **fields}


def service(name: str, port: int) -> dict[str, Any]:
    return resource(
        "Service",
        name,
        spec={
            "type": "ClusterIP",
            "selector": {"app.kubernetes.io/component": name},
            "ports": [{"name": "service", "port": port, "targetPort": port}],
        },
    )


def pod(
    app: str,
    account: str,
    image: str,
    *,
    command: list[str] | None = None,
    args: list[str] | None = None,
    env: dict[str, str] | None = None,
    secret: str | None = None,
    mounts: dict[str, dict[str, Any]] | None = None,
    cpu: str = "100m",
    memory: str = "256Mi",
    api: bool = False,
) -> dict[str, Any]:
    volumes = {"tmp": {"emptyDir": {"sizeLimit": "256Mi"}}}
    locations = {"tmp": "/tmp"}
    for location, source in (mounts or {}).items():
        name = "volume-" + str(len(volumes))
        volumes[name], locations[name] = source, location
    container: dict[str, Any] = {
        "name": app,
        "image": image,
        "imagePullPolicy": "IfNotPresent",
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        },
        "resources": {
            "requests": {"cpu": cpu, "memory": memory},
            "limits": {"cpu": "2", "memory": "2Gi"},
        },
        "env": [{"name": key, "value": value} for key, value in (env or {}).items()],
        "volumeMounts": [
            {
                "name": name,
                "mountPath": location,
                "readOnly": (
                    "secret" in volumes[name]
                    or "configMap" in volumes[name]
                    or volumes[name].get("persistentVolumeClaim", {}).get("readOnly", False)
                ),
            }
            for name, location in locations.items()
        ],
    }
    if command:
        container["command"] = command
    if args:
        container["args"] = args
    if secret:
        container["envFrom"] = [{"secretRef": {"name": secret}}]
    return {
        "metadata": {
            "labels": {
                "app": account,
                "app.kubernetes.io/component": app,
                "straightjacket.dev/processing-service": account,
            }
        },
        "spec": {
            "serviceAccountName": account,
            "automountServiceAccountToken": api,
            "nodeSelector": {
                "agentpool": "processing",
                "kubernetes.io/os": "linux",
                "kubernetes.io/arch": "amd64",
            },
            "tolerations": [
                {
                    "key": "straightjacket.dev/processing",
                    "operator": "Equal",
                    "value": "true",
                    "effect": "NoSchedule",
                }
            ],
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 10001,
                "runAsGroup": 10001,
                "fsGroup": 10001,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [container],
            "volumes": [{"name": name, **source} for name, source in volumes.items()],
            "terminationGracePeriodSeconds": 60,
        },
    }


def pvc(
    name: str, size: str, *, shared: bool = False, shared_class: str = "engine-private-files"
) -> dict[str, Any]:
    return resource(
        "PersistentVolumeClaim",
        name,
        spec={
            "accessModes": ["ReadWriteMany" if shared else "ReadWriteOnce"],
            "storageClassName": shared_class if shared else "managed-csi",
            "resources": {"requests": {"storage": size}},
        },
    )


def render(
    engine_image: str,
    flink_image: str,
    config: dict[str, Any],
    *,
    shared_storage_class: str = "engine-private-files",
    grafana_anonymous: bool = False,
) -> list[dict[str, Any]]:
    settings = Settings.from_mapping(
        config, database_url="render-only", evidence_directory=Path("/evidence")
    )
    for image in (engine_image, flink_image):
        if not re.fullmatch(r"[a-zA-Z0-9._:/-]+@sha256:[a-f0-9]{64}", image):
            raise ValueError("Own release images must use reviewed immutable registry digests.")
    if not isinstance(config.get("cluster_uid"), str) or not config["cluster_uid"]:
        raise ValueError("Release requires an exact verified cluster UID.")
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", shared_storage_class):
        raise ValueError("Shared storage class must be an explicit Kubernetes name.")
    objects = [
        resource("ServiceAccount", name)
        for name in (
            *ACCOUNTS,
            "postgres",
            "kafka",
            "clickhouse",
            "engine-bridge",
            "engine-replay",
            "engine-reader",
        )
    ]
    objects.append(resource("ConfigMap", "engine-config", data={"config.json": json.dumps(config)}))
    objects.extend(
        [
            resource("ConfigMap", "engine-grafana-dashboards", data=dashboard_files()),
            resource(
                "ConfigMap",
                "engine-grafana-provisioning",
                data={"dashboards.yaml": yaml.safe_dump(provisioning(), sort_keys=False)},
            ),
            resource(
                "ConfigMap",
                "engine-grafana-schema",
                data={
                    "grafana_access.sql": Path(__file__).with_name("grafana_access.sql").read_text()
                },
            ),
        ]
    )
    if shared_storage_class == "engine-private-files":
        objects.append(
            {
                "apiVersion": "storage.k8s.io/v1",
                "kind": "StorageClass",
                "metadata": {"name": shared_storage_class},
                "provisioner": "file.csi.azure.com",
                "parameters": {"skuName": "Standard_LRS"},
                "allowVolumeExpansion": True,
                "reclaimPolicy": "Retain",
                "volumeBindingMode": "Immediate",
                "mountOptions": [
                    "uid=10001",
                    "gid=10001",
                    "file_mode=0600",
                    "dir_mode=0700",
                    "mfsymlinks",
                    "cache=strict",
                    "nosharesock",
                    "actimeo=30",
                ],
            }
        )
    objects.append(
        resource(
            "ConfigMap",
            "engine-postgres-config",
            data={
                "pg_hba.conf": (
                    "local all all trust\n"
                    "hostssl all all 0.0.0.0/0 scram-sha-256\n"
                    "hostssl all all ::/0 scram-sha-256\n"
                    "hostnossl all all 0.0.0.0/0 reject\n"
                    "hostnossl all all ::/0 reject\n"
                ),
            },
        )
    )
    for name in ("postgres", "kafka", "clickhouse", "grafana"):
        objects.append(pvc("engine-" + name, "8Gi"))
    objects += [
        pvc("engine-evidence", "5Gi", shared=True, shared_class=shared_storage_class),
        pvc("engine-checkpoints", "5Gi", shared=True, shared_class=shared_storage_class),
    ]
    common = {
        "ENGINE_CONFIG": "/config/config.json",
        "ENGINE_EVIDENCE_DIRECTORY": "/evidence/objects",
        "ENGINE_KAFKA_BOOTSTRAP": "kafka:9093",
        "ENGINE_CA_FILE": "/ca/ca.crt",
        "ENGINE_TLS_CERT": "/tls/tls.crt",
        "ENGINE_TLS_KEY": "/tls/tls.key",
        "ENGINE_CLICKHOUSE_URL": "https://clickhouse:8443",
    }
    for name, role in (
        ("engine-ingress", "serve"),
        ("engine-operator", "serve"),
        ("engine-outbox", "outbox"),
        ("engine-coordinator", "coordinator"),
        ("engine-judge", "judge"),
        ("engine-query", "query"),
        ("engine-actions", "actions"),
    ):
        if role == "actions" and not settings.control_enabled:
            continue
        account = "engine-coordinator" if name == "engine-actions" else name
        mounts: dict[str, dict[str, Any]] = {
            "/config": {"configMap": {"name": "engine-config"}},
            "/ca": {"configMap": {"name": "engine-ca"}},
        }
        # Evidence startup only needs a directory; read/write mounts belong to ingress/operator.
        if role == "serve":
            mounts["/evidence"] = {
                "persistentVolumeClaim": {
                    "claimName": "engine-evidence",
                    "readOnly": name == "engine-operator",
                }
            }
            mounts["/tls"] = {"secret": {"secretName": "engine-tls-" + name, "defaultMode": 0o440}}
        else:
            mounts["/evidence"] = {"emptyDir": {"sizeLimit": "1Mi"}}
        if role == "actions" and settings.placement == "standalone":
            mounts["/target"] = {
                "secret": {"secretName": "engine-target-access", "defaultMode": 0o440}
            }
        template = pod(
            name,
            account,
            engine_image,
            args=[role],
            env={**common, "ENGINE_EVIDENCE_READ_ONLY": str(name == "engine-operator").lower()},
            secret="engine-credentials-" + account,
            mounts=mounts,
            api=role == "serve" or (role == "actions" and settings.placement == "colocated"),
        )
        if role == "serve":
            template["spec"]["containers"][0]["readinessProbe"] = {
                "httpGet": {"scheme": "HTTPS", "path": "/healthz", "port": 8443},
                "initialDelaySeconds": 5,
                "periodSeconds": 10,
            }
            objects.append(service(name, 8443))
        objects.append(
            resource(
                "Deployment",
                name,
                spec={
                    "replicas": 1,
                    "selector": {"matchLabels": {"app.kubernetes.io/component": name}},
                    "strategy": {"type": "Recreate"},
                    "template": template,
                },
            )
        )
    bootstrap = pod(
        "engine-bootstrap",
        "engine-bootstrap",
        engine_image,
        args=["initialize"],
        env=common,
        secret="engine-credentials-engine-bootstrap",
        mounts={
            "/config": {"configMap": {"name": "engine-config"}},
            "/ca": {"configMap": {"name": "engine-ca"}},
            "/evidence": {"emptyDir": {"sizeLimit": "1Mi"}},
        },
    )
    bootstrap["spec"]["restartPolicy"] = "Never"
    bootstrap_revision = hashlib.sha256(json.dumps(bootstrap, sort_keys=True).encode()).hexdigest()[
        :12
    ]
    objects.append(
        resource(
            "Job",
            "engine-initialize-" + bootstrap_revision,
            spec={
                "backoffLimit": 3,
                "activeDeadlineSeconds": 300,
                "template": bootstrap,
            },
        )
    )
    for name, port, command, args, env, extra in (
        (
            "postgres",
            5432,
            None,
            [
                "postgres",
                "-c",
                "ssl=on",
                "-c",
                "ssl_cert_file=/tls/tls.crt",
                "-c",
                "ssl_key_file=/tls/tls.key",
                "-c",
                "hba_file=/config/pg_hba.conf",
            ],
            {"PGDATA": "/var/lib/postgresql/data/pgdata", "POSTGRES_DB": "straightjacket"},
            {
                "/var/lib/postgresql/data": {
                    "persistentVolumeClaim": {"claimName": "engine-postgres"}
                },
                "/var/run/postgresql": {"emptyDir": {"sizeLimit": "16Mi"}},
                "/config": {"configMap": {"name": "engine-postgres-config"}},
            },
        ),
        (
            "kafka",
            9093,
            ["/bin/sh", "-ec"],
            [
                "/opt/kafka/bin/kafka-storage.sh format --ignore-formatted "
                '--cluster-id "$CLUSTER_ID" -c /config/server.properties && '
                "exec /opt/kafka/bin/kafka-server-start.sh /config/server.properties"
            ],
            {"KAFKA_HEAP_OPTS": "-Xms512m -Xmx1g"},
            {
                "/data": {"persistentVolumeClaim": {"claimName": "engine-kafka"}},
                "/config": {"secret": {"secretName": "engine-kafka-config"}},
                "/opt/kafka/logs": {"emptyDir": {"sizeLimit": "128Mi"}},
            },
        ),
        (
            "clickhouse",
            8443,
            ["/usr/bin/clickhouse-server"],
            ["--config-file=/config/config.xml"],
            {},
            {
                "/var/lib/clickhouse": {
                    "persistentVolumeClaim": {"claimName": "engine-clickhouse"}
                },
                "/config": {"secret": {"secretName": "engine-clickhouse-config"}},
            },
        ),
        (
            "grafana",
            3000,
            None,
            None,
            {
                "GF_SERVER_PROTOCOL": "https",
                "GF_SERVER_CERT_FILE": "/tls/tls.crt",
                "GF_SERVER_CERT_KEY": "/tls/tls.key",
                "GF_AUTH_ANONYMOUS_ENABLED": str(grafana_anonymous).lower(),
                "GF_AUTH_ANONYMOUS_ORG_NAME": "Main Org.",
                "GF_AUTH_ANONYMOUS_ORG_ROLE": "Viewer",
                "GF_USERS_ALLOW_SIGN_UP": "false",
                "GF_ANALYTICS_REPORTING_ENABLED": "false",
                "GF_ANALYTICS_CHECK_FOR_UPDATES": "false",
                "GF_PATHS_DATA": "/var/lib/grafana",
                "GF_PATHS_LOGS": "/tmp",
                "GF_PATHS_PLUGINS": "/var/lib/grafana/plugins",
                "GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH": (
                    "/etc/grafana/straightjacket-dashboards/sj-overview.json"
                ),
                "GF_DASHBOARDS_MIN_REFRESH_INTERVAL": "1m",
            },
            {
                "/var/lib/grafana": {"persistentVolumeClaim": {"claimName": "engine-grafana"}},
                "/etc/grafana/provisioning/datasources": {
                    "secret": {"secretName": "engine-grafana-config"}
                },
            },
        ),
    ):
        template = pod(
            name,
            name,
            IMAGES[name],
            command=command,
            args=args,
            env=env,
            secret="engine-credentials-" + name,
            mounts={
                **extra,
                "/tls": {"secret": {"secretName": "engine-tls-" + name, "defaultMode": 0o440}},
                "/ca": {"configMap": {"name": "engine-ca"}},
            },
            cpu="250m",
            memory="512Mi",
        )
        if name == "grafana":
            for volume, configmap, path in (
                (
                    "dashboard-provider",
                    "engine-grafana-provisioning",
                    "/etc/grafana/provisioning/dashboards",
                ),
                (
                    "dashboard-files",
                    "engine-grafana-dashboards",
                    "/etc/grafana/straightjacket-dashboards",
                ),
            ):
                template["spec"]["volumes"].append(
                    {"name": volume, "configMap": {"name": configmap}}
                )
                template["spec"]["containers"][0]["volumeMounts"].append(
                    {"name": volume, "mountPath": path, "readOnly": True}
                )
        objects += [
            service(name, port),
            resource(
                "StatefulSet",
                name,
                spec={
                    "replicas": 1,
                    "serviceName": name,
                    "selector": {"matchLabels": {"app.kubernetes.io/component": name}},
                    "template": template,
                },
            ),
        ]
        if name == "kafka":
            objects[-2]["spec"]["ports"].append(
                {
                    "name": "controller",
                    "port": 9094,
                    "targetPort": 9094,
                }
            )
    flink_common = {
        "SJ_KAFKA_BOOTSTRAP_SERVERS": "kafka:9093",
        "SJ_KAFKA_GROUP_ID": "straightjacket-flink-v1",
        "SJ_KAFKA_SECURITY_PROTOCOL": "SASL_SSL",
        "SJ_KAFKA_SASL_MECHANISM": "PLAIN",
        "SJ_KAFKA_SSL_TRUSTSTORE_LOCATION": "/ca/ca.crt",
        "SJ_KAFKA_SSL_TRUSTSTORE_TYPE": "PEM",
        "SJ_FLINK_CHECKPOINT_URI": "file:///checkpoints/state",
        "SJ_FLINK_CHECKPOINT_STORAGE_DURABLE": "true",
        "FLINK_PROPERTIES": (
            "jobmanager.rpc.address: flink-jobmanager\n"
            "taskmanager.numberOfTaskSlots: 2\nparallelism.default: 1\n"
            "taskmanager.rpc.port: 6121\ntaskmanager.data.port: 6122\n"
            "blob.server.port: 6124\n"
            "jobmanager.memory.process.size: 1024m\ntaskmanager.memory.process.size: 1536m\n"
            "state.checkpoints.dir: file:///checkpoints\nexecution.checkpointing.interval: 10s\n"
            "high-availability.type: kubernetes\n"
            "high-availability.storageDir: file:///checkpoints/recovery\n"
            "kubernetes.cluster-id: sj-engine-detector\n"
            "kubernetes.namespace: straightjacket-processing\n"
        ),
    }
    for name, role in (
        ("flink-jobmanager", "standalone-job"),
        ("flink-taskmanager", "taskmanager"),
    ):
        template = pod(
            name,
            "flink",
            flink_image,
            args=(
                [role, "--job-classname", "io.straightjacket.correlation.DetectionJob"]
                if role == "standalone-job"
                else [role]
            ),
            env=flink_common,
            secret="engine-credentials-flink",
            mounts={
                "/ca": {"configMap": {"name": "engine-ca"}},
                "/checkpoints": {"persistentVolumeClaim": {"claimName": "engine-checkpoints"}},
                "/opt/flink/log": {"emptyDir": {"sizeLimit": "128Mi"}},
            },
            cpu="500m",
            memory="1536Mi",
            api=True,
        )
        # The official entrypoint renders its owned runtime config before dropping into the job.
        template["spec"]["containers"][0]["securityContext"]["readOnlyRootFilesystem"] = False
        if role == "standalone-job":
            template["spec"]["containers"][0]["readinessProbe"] = {
                "httpGet": {"scheme": "HTTP", "path": "/overview", "port": 8081},
                "initialDelaySeconds": 10,
                "periodSeconds": 5,
                "timeoutSeconds": 2,
            }
        objects.append(
            resource(
                "Deployment",
                name,
                spec={
                    "replicas": 1,
                    "strategy": {"type": "Recreate"},
                    "selector": {"matchLabels": {"app.kubernetes.io/component": name}},
                    "template": template,
                },
            )
        )
    objects += [service("flink-jobmanager", 6123), service("flink-rest", 8081)]
    objects[-2]["spec"]["ports"].append(
        {
            "name": "blob",
            "port": 6124,
            "targetPort": 6124,
        }
    )
    objects[-1]["spec"]["selector"] = {"app.kubernetes.io/component": "flink-jobmanager"}
    objects.extend(access_rules(settings))
    for namespace in sorted(
        {target.namespace for target in settings.targets}
        if settings.control_enabled and settings.placement == "colocated"
        else set()
    ):
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", namespace):
            raise ValueError("Invalid target namespace.")
        operation_role = resource(
            "Role",
            "straightjacket-engine-operations",
            rules=[
                {
                    "apiGroups": ["sandbox.straightjacket.dev"],
                    "resources": ["sandboxoperations"],
                    "verbs": ["create"],
                }
            ],
        )
        operation_role["metadata"]["namespace"] = namespace
        binding = resource(
            "RoleBinding",
            "straightjacket-engine-operations",
            roleRef={
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": operation_role["metadata"]["name"],
            },
            subjects=[
                {"kind": "ServiceAccount", "namespace": NAMESPACE, "name": "engine-coordinator"}
            ],
        )
        binding["metadata"]["namespace"] = namespace
        objects.extend([operation_role, binding])
    return objects


def access_rules(settings: Settings) -> list[dict[str, Any]]:
    review = resource(
        "ClusterRole",
        "straightjacket-engine-tokenreview",
        rules=[
            {
                "apiGroups": ["authentication.k8s.io"],
                "resources": ["tokenreviews"],
                "verbs": ["create"],
            },
            {
                "apiGroups": [""],
                "resources": ["namespaces"],
                "resourceNames": ["kube-system"],
                "verbs": ["get"],
            },
        ],
    )
    binding = resource(
        "ClusterRoleBinding",
        "straightjacket-engine-tokenreview",
        roleRef={
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": review["metadata"]["name"],
        },
        subjects=[
            {"kind": "ServiceAccount", "namespace": NAMESPACE, "name": name}
            for name in ("engine-ingress", "engine-operator")
        ],
    )
    control = resource(
        "ClusterRole",
        "straightjacket-engine-controls",
        rules=[
            {
                "apiGroups": ["sandbox.straightjacket.dev"],
                "resources": ["sandboxcontrols", "sandboxoperations"],
                "verbs": ["get", "list"],
            },
            {"apiGroups": [""], "resources": ["pods", "namespaces"], "verbs": ["get", "list"]},
            {"apiGroups": ["apps"], "resources": ["daemonsets"], "verbs": ["get"]},
            {
                "apiGroups": ["apiextensions.k8s.io"],
                "resources": ["customresourcedefinitions"],
                "resourceNames": [
                    "sandboxcontrols.sandbox.straightjacket.dev",
                    "sandboxoperations.sandbox.straightjacket.dev",
                ],
                "verbs": ["get"],
            },
        ],
    )
    control_binding = resource(
        "ClusterRoleBinding",
        "straightjacket-engine-controls",
        roleRef={
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": control["metadata"]["name"],
        },
        subjects=[{"kind": "ServiceAccount", "namespace": NAMESPACE, "name": "engine-coordinator"}],
    )
    # Creation authority is bound per explicitly enrolled workload namespace by the renderer.
    rules = [review, binding]
    if settings.placement == "colocated" and settings.control_enabled:
        rules.extend([control, control_binding])
    rules.extend(
        [
            resource(
                "Role",
                "engine-flink-recovery",
                rules=[
                    {
                        "apiGroups": [""],
                        "resources": ["configmaps"],
                        "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"],
                    }
                ],
            ),
            resource(
                "RoleBinding",
                "engine-flink-recovery",
                roleRef={
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "Role",
                    "name": "engine-flink-recovery",
                },
                subjects=[{"kind": "ServiceAccount", "namespace": NAMESPACE, "name": "flink"}],
            ),
        ]
    )
    policy = resource(
        "ValidatingAdmissionPolicy",
        "straightjacket-flink-recovery-scope",
        spec={
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [
                    {
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "resources": ["configmaps"],
                        "operations": ["CREATE", "UPDATE", "DELETE"],
                    }
                ]
            },
            "matchConditions": [
                {
                    "name": "flink-service-account",
                    "expression": (
                        f"request.userInfo.username == 'system:serviceaccount:{NAMESPACE}:flink'"
                    ),
                }
            ],
            "validations": [
                {
                    "expression": (
                        f"request.namespace == '{NAMESPACE}' && "
                        "(request.operation == 'DELETE' ? oldObject.metadata.name "
                        ": object.metadata.name)"
                        ".startsWith('sj-engine-detector-')"
                    ),
                    "message": "Flink can mutate only its own namespaced recovery ConfigMaps.",
                }
            ],
        },
    )
    policy["metadata"].pop("namespace", None)
    policy_binding = resource(
        "ValidatingAdmissionPolicyBinding",
        "straightjacket-flink-recovery-scope",
        spec={
            "policyName": policy["metadata"]["name"],
            "validationActions": ["Deny"],
        },
    )
    policy_binding["metadata"].pop("namespace", None)
    rules.extend([policy, policy_binding])
    connections = {
        "postgres": (
            5432,
            [
                "engine-ingress",
                "engine-operator",
                "engine-coordinator",
                "engine-outbox",
                "engine-judge",
                "engine-query",
                "engine-bootstrap",
                "grafana",
            ],
        ),
        "kafka": (
            9093,
            [
                "engine-outbox",
                "engine-coordinator",
                "engine-judge",
                "engine-query",
                "engine-bootstrap",
                "flink",
                "kafka",
            ],
        ),
        "clickhouse": (8443, ["engine-query", "engine-bootstrap"]),
        "flink": (6123, ["flink"]),
    }
    for destination, (port, sources) in connections.items():
        selector = {"podSelector": {"matchLabels": {"app": destination}}}
        ports = [{"protocol": "TCP", "port": port}]
        if destination == "flink":
            ports += [{"protocol": "TCP", "port": number} for number in (6121, 6122, 6124, 8081)]
        rules.append(
            resource(
                "NetworkPolicy",
                "engine-to-" + destination,
                spec={
                    "podSelector": selector["podSelector"],
                    "policyTypes": ["Ingress"],
                    "ingress": [
                        {
                            "from": [
                                {
                                    "podSelector": {
                                        "matchExpressions": [
                                            {
                                                "key": "app",
                                                "operator": "In",
                                                "values": sources,
                                            }
                                        ]
                                    }
                                }
                            ],
                            "ports": ports,
                        }
                    ],
                },
            )
        )
        rules.append(
            resource(
                "NetworkPolicy",
                "engine-egress-" + destination,
                spec={
                    "podSelector": {
                        "matchExpressions": [{"key": "app", "operator": "In", "values": sources}]
                    },
                    "policyTypes": ["Egress"],
                    "egress": [{"to": [selector], "ports": ports}],
                },
            )
        )
    rules.append(
        resource(
            "NetworkPolicy",
            "engine-kafka-controller",
            spec={
                "podSelector": {"matchLabels": {"app": "kafka"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [
                    {
                        "from": [{"podSelector": {"matchLabels": {"app": "kafka"}}}],
                        "ports": [{"protocol": "TCP", "port": 9094}],
                    }
                ],
                "egress": [
                    {
                        "to": [{"podSelector": {"matchLabels": {"app": "kafka"}}}],
                        "ports": [{"protocol": "TCP", "port": 9094}],
                    }
                ],
            },
        )
    )
    rules.append(
        resource(
            "NetworkPolicy",
            "engine-api-only",
            spec={
                "podSelector": {
                    "matchExpressions": [
                        {
                            "key": "app",
                            "operator": "In",
                            "values": ["engine-ingress", "engine-operator", "flink"],
                        }
                    ]
                },
                "policyTypes": ["Egress"],
                "egress": [
                    {
                        "to": [{"ipBlock": {"cidr": cidr}} for cidr in settings.engine_api_cidrs],
                        "ports": [{"protocol": "TCP", "port": 443}],
                    }
                ],
            },
        )
    )
    if settings.control_enabled:
        peers = (
            settings.target_api_cidrs
            if settings.placement == "standalone"
            else settings.engine_api_cidrs
        )
        rules.append(
            resource(
                "NetworkPolicy",
                "engine-target-api-only",
                spec={
                    "podSelector": {
                        "matchLabels": {"app.kubernetes.io/component": "engine-actions"}
                    },
                    "policyTypes": ["Egress"],
                    "egress": [
                        {
                            "to": [{"ipBlock": {"cidr": cidr}} for cidr in peers],
                            "ports": [{"protocol": "TCP", "port": 443}],
                        }
                    ],
                },
            )
        )
    return rules


def certificate_bundle() -> tuple[str, dict[str, dict[str, str]]]:
    now = datetime.now(UTC)
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Straightjacket engine dev CA")])
    root = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(root_key, hashes.SHA256())
    )
    ca = root.public_bytes(serialization.Encoding.PEM).decode()
    bundles = {}
    for name in ("engine-ingress", "engine-operator", "postgres", "kafka", "clickhouse", "grafana"):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(root_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=14))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName(name),
                        x509.DNSName(f"{name}.{NAMESPACE}.svc"),
                        x509.DNSName(f"{name}.{NAMESPACE}.svc.cluster.local"),
                        x509.DNSName("localhost"),
                        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    ]
                ),
                critical=False,
            )
            .sign(root_key, hashes.SHA256())
        )
        private = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        public = cert.public_bytes(serialization.Encoding.PEM).decode()
        bundles[name] = {"tls.key": private, "tls.crt": public, "server.pem": private + public}
    # The disposable signing key is never persisted, sent to Kubernetes or returned.
    return ca, bundles


def bootstrap_objects() -> list[dict[str, Any]]:
    ca, certificates = certificate_bundle()
    credentials = {
        name: {kind: secrets.token_urlsafe(32) for kind in ("database", "kafka", "clickhouse")}
        for name in (*ACCOUNTS, "broker")
    }
    admin_password = secrets.token_urlsafe(32)
    result = [resource("ConfigMap", "engine-ca", data={"ca.crt": ca})]
    result.extend(
        resource("Secret", "engine-tls-" + name, type="Opaque", stringData=data)
        for name, data in certificates.items()
    )
    for name in ACCOUNTS:
        db_user = "postgres" if name == "engine-bootstrap" else name
        db_password = (
            admin_password if name == "engine-bootstrap" else credentials[name]["database"]
        )
        data = {
            "ENGINE_DATABASE_URL": f"postgresql://{db_user}:{quote(db_password)}@postgres/"
            "straightjacket?sslmode=verify-full&sslrootcert=/ca/ca.crt",
            "ENGINE_KAFKA_USERNAME": name,
            "ENGINE_KAFKA_PASSWORD": credentials[name]["kafka"],
            "ENGINE_CLICKHOUSE_USERNAME": "writer",
            "ENGINE_CLICKHOUSE_PASSWORD": credentials["engine-query"]["clickhouse"],
        }
        if name == "engine-bootstrap":
            data["ENGINE_ALL_CREDENTIALS"] = json.dumps(credentials)
        if name == "flink":
            data = {
                "SJ_KAFKA_SASL_JAAS_CONFIG": (
                    "org.apache.kafka.common.security.plain.PlainLoginModule required "
                    f'username="flink" password="{credentials[name]["kafka"]}";'
                ),
            }
        if name == "grafana":
            data["GF_SECURITY_ADMIN_USER"] = "operator"
            data["GF_SECURITY_ADMIN_PASSWORD"] = secrets.token_urlsafe(32)
        result.append(
            resource("Secret", "engine-credentials-" + name, type="Opaque", stringData=data)
        )
    result += [
        resource(
            "Secret",
            "engine-credentials-postgres",
            type="Opaque",
            stringData={"POSTGRES_PASSWORD": admin_password},
        ),
        resource(
            "Secret",
            "engine-credentials-kafka",
            type="Opaque",
            stringData={
                "CLUSTER_ID": base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip("=")
            },
        ),
        resource("Secret", "engine-credentials-clickhouse", type="Opaque", stringData={}),
    ]
    # Generated values are URL-safe tokens, never operator-supplied JAAS/SQL fragments.
    users = " ".join(f'user_{name}="{value["kafka"]}"' for name, value in credentials.items())
    jaas = (
        "org.apache.kafka.common.security.plain.PlainLoginModule required "
        f'username="broker" password="{credentials["broker"]["kafka"]}" {users};'
    )
    properties = {
        "process.roles": "broker,controller",
        "node.id": "1",
        "controller.quorum.voters": "1@kafka:9094",
        "listeners": "CLIENT://:9093,CONTROLLER://:9094",
        "advertised.listeners": f"CLIENT://kafka.{NAMESPACE}.svc:9093",
        "controller.listener.names": "CONTROLLER",
        "inter.broker.listener.name": "CLIENT",
        "listener.security.protocol.map": "CLIENT:SASL_SSL,CONTROLLER:SASL_SSL",
        "sasl.enabled.mechanisms": "PLAIN",
        "sasl.mechanism.inter.broker.protocol": "PLAIN",
        "sasl.mechanism.controller.protocol": "PLAIN",
        "listener.name.client.plain.sasl.jaas.config": jaas,
        "listener.name.controller.plain.sasl.jaas.config": jaas,
        "ssl.keystore.type": "PEM",
        "ssl.keystore.location": "/tls/server.pem",
        "ssl.truststore.type": "PEM",
        "ssl.truststore.location": "/ca/ca.crt",
        "ssl.endpoint.identification.algorithm": "https",
        "authorizer.class.name": "org.apache.kafka.metadata.authorizer.StandardAuthorizer",
        "super.users": "User:broker;User:engine-bootstrap",
        "allow.everyone.if.no.acl.found": "false",
        "auto.create.topics.enable": "false",
        "offsets.topic.replication.factor": "1",
        "transaction.state.log.replication.factor": "1",
        "transaction.state.log.min.isr": "1",
        "log.dirs": "/data/logs",
        "log.retention.hours": "24",
        "log.retention.bytes": "67108864",
        "message.max.bytes": "4194304",
        "replica.fetch.max.bytes": "4194304",
    }
    result.append(
        resource(
            "Secret",
            "engine-kafka-config",
            type="Opaque",
            stringData={"server.properties": "\n".join(f"{k}={v}" for k, v in properties.items())},
        )
    )
    user_xml = "".join(
        f"<{name}><password_sha256_hex>{hashlib.sha256(password.encode()).hexdigest()}</password_sha256_hex>"
        f"<networks><ip>::/0</ip></networks><profile>default</profile><quota>default</quota>"
        f"<grants><query>{grant}</query></grants></{name}>"
        for name, password, grant in (
            ("bootstrap", credentials["engine-bootstrap"]["clickhouse"], "GRANT ALL ON *.*"),
            (
                "writer",
                credentials["engine-query"]["clickhouse"],
                "GRANT INSERT ON straightjacket.events",
            ),
        )
    )
    clickhouse = (
        "<clickhouse><logger><level>warning</level><console>true</console></logger>"
        "<listen_host>0.0.0.0</listen_host><https_port>8443</https_port>"
        "<path>/var/lib/clickhouse/</path><tmp_path>/tmp/</tmp_path>"
        "<max_server_memory_usage>1073741824</max_server_memory_usage>"
        "<openSSL><server><certificateFile>/tls/tls.crt</certificateFile>"
        "<privateKeyFile>/tls/tls.key</privateKeyFile></server></openSSL>"
        f"<users>{user_xml}</users><profiles><default><max_memory_usage>536870912</max_memory_usage>"
        "</default></profiles><quotas><default/></quotas></clickhouse>"
    )
    result.append(
        resource(
            "Secret",
            "engine-clickhouse-config",
            type="Opaque",
            stringData={"config.xml": clickhouse},
        )
    )
    datasource = {
        "apiVersion": 1,
        "datasources": [
            {
                "name": "Engine operations",
                "uid": "engine-postgres",
                "type": "postgres",
                "url": "postgres:5432",
                "user": "grafana",
                "access": "proxy",
                "editable": False,
                "jsonData": {
                    "database": "straightjacket",
                    "sslmode": "verify-full",
                    "tlsConfigurationMethod": "file-path",
                    "sslRootCertFile": "/ca/ca.crt",
                    "postgresVersion": 1700,
                    "maxOpenConns": 2,
                    "maxIdleConns": 2,
                    "maxIdleConnsAuto": False,
                    "connMaxLifetime": 600,
                },
                "secureJsonData": {"password": credentials["grafana"]["database"]},
            }
        ],
    }
    result += [
        resource(
            "Secret",
            "engine-grafana-config",
            type="Opaque",
            stringData={"datasource.yaml": yaml.safe_dump(datasource)},
        ),
    ]
    return result


async def provision_secrets(context: str, expected_uid: str, kubeconfig: str | None) -> None:
    validate_context(context, kubeconfig)
    binary = await kubectl()
    kube = Kubernetes(binary, context, kubeconfig)
    await kube.connect()
    if kube.cluster_uid != expected_uid:
        raise ValueError("Refusing secret creation in a different cluster.")
    await kube.raw(f"/api/v1/namespaces/{NAMESPACE}")
    objects = bootstrap_objects()
    # Create-only: never replace an existing CA, credential, or running service identity.
    for value in objects:
        process = subprocess.run(
            [*kube.base, "-n", NAMESPACE, "create", "-f", "-"],
            input=json.dumps(value).encode(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
        if process.returncode:
            raise RuntimeError(
                f"Create-only bootstrap stopped at {value['kind']}/{value['metadata']['name']}. "
                "Earlier objects may exist; inspect metadata. "
                "Existing secrets were not overwritten."
            )
        print(f"Created {value['kind']}/{value['metadata']['name']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    render_parser = sub.add_parser("render")
    render_parser.add_argument("--engine-image", required=True)
    render_parser.add_argument("--flink-image", required=True)
    render_parser.add_argument("--config", type=Path, required=True)
    render_parser.add_argument("--shared-storage-class", default="engine-private-files")
    render_parser.add_argument(
        "--grafana-anonymous",
        action="store_true",
        help="Explicitly allow unauthenticated Viewer access to the private Grafana service.",
    )
    bootstrap = sub.add_parser("bootstrap-secrets")
    bootstrap.add_argument("--engine-context", required=True)
    bootstrap.add_argument("--engine-cluster-uid", required=True)
    bootstrap.add_argument("--engine-kubeconfig")
    bootstrap.add_argument("--confirm-create", action="store_true", required=True)
    args = parser.parse_args()
    if args.action == "render":
        print(
            yaml.safe_dump_all(
                render(
                    args.engine_image,
                    args.flink_image,
                    json.loads(args.config.read_text()),
                    shared_storage_class=args.shared_storage_class,
                    grafana_anonymous=args.grafana_anonymous,
                ),
                sort_keys=False,
            )
        )
    else:
        asyncio.run(
            provision_secrets(
                args.engine_context,
                args.engine_cluster_uid,
                args.engine_kubeconfig,
            )
        )


if __name__ == "__main__":
    main()
