import json
import os
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from fastapi import HTTPException

from straightjacket_companion.commands import allowed_domains
from straightjacket_companion.models import (
    ClusterInput,
    NodeSizingInput,
    PolicyInput,
    ProductConfigInput,
    documents,
    identity,
)
from straightjacket_companion.networking import validate_network_draft


class Store:
    def __init__(self, path: Path, repository: Path) -> None:
        self.path, self.repository = path, repository
        self.profile_directory = Path(
            os.environ.get("STRAIGHTJACKET_PROFILE_DIRECTORY", str(repository / "assets/profiles"))
        )
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS policies (
                    id TEXT PRIMARY KEY, kind TEXT NOT NULL, namespace TEXT NOT NULL,
                    name TEXT NOT NULL, yaml TEXT NOT NULL,
                    stage TEXT NOT NULL, notes TEXT NOT NULL,
                    revision INTEGER NOT NULL, updated_at TEXT NOT NULL,
                    UNIQUE(kind, namespace, name)
                );
                CREATE TABLE IF NOT EXISTS technologies (
                    id TEXT PRIMARY KEY, data TEXT NOT NULL,
                    stage TEXT NOT NULL, notes TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS links (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, technology_id TEXT NOT NULL,
                    url TEXT NOT NULL, command TEXT NOT NULL,
                    FOREIGN KEY(technology_id) REFERENCES technologies(id)
                );
                CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS clusters (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
                    environment TEXT NOT NULL, notes TEXT NOT NULL,
                    context TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS product_configs (
                    cluster_id TEXT NOT NULL REFERENCES clusters(id),
                    technology_id TEXT NOT NULL REFERENCES technologies(id),
                    yaml TEXT NOT NULL, notes TEXT NOT NULL, revision INTEGER NOT NULL,
                    updated_at TEXT NOT NULL, PRIMARY KEY(cluster_id, technology_id)
                );
                CREATE TABLE IF NOT EXISTS azure_clusters (
                    key TEXT PRIMARY KEY, data TEXT NOT NULL
                );
            """)
            columns = {row["name"] for row in db.execute("PRAGMA table_info(clusters)")}
            if "context" not in columns:
                db.execute("ALTER TABLE clusters ADD COLUMN context TEXT NOT NULL DEFAULT ''")
        path.chmod(0o600)
        self.seed()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    def seed(self) -> None:
        catalog = yaml.safe_load(
            (self.repository / "companions/workload/assets/catalog.yaml").read_text()
        )
        with self.connect() as db:
            db.execute(
                """INSERT OR IGNORE INTO clusters (id, name, environment, notes)
                VALUES ('dev', 'straightjacket-dev', 'dev', ?)""",
                ("Local configuration profile. No live cluster discovery or credentials.",),
            )
            for item in catalog["technologies"]:
                db.execute(
                    """INSERT INTO technologies VALUES (?, ?, ?, '')
                    ON CONFLICT(id) DO UPDATE SET data=excluded.data""",
                    (item["id"], json.dumps(item), item["stage"]),
                )
            for item in catalog["policies"]:
                text = (self.repository / item["source"]).read_text()
                doc = documents(text)[0]
                kind, namespace, name = identity(doc)
                db.execute(
                    "INSERT OR IGNORE INTO policies VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)",
                    (
                        str(uuid.uuid4()),
                        kind,
                        namespace,
                        name,
                        text,
                        item["stage"],
                        item["notes"],
                        self.now(),
                    ),
                )
            if db.execute("SELECT 1 FROM metadata WHERE key='links-seeded'").fetchone() is None:
                for item in catalog["links"]:
                    db.execute(
                        "INSERT INTO links VALUES (?, ?, ?, ?, ?)",
                        (
                            str(uuid.uuid4()),
                            item["name"],
                            item["technology_id"],
                            item["url"],
                            item["command"],
                        ),
                    )
                db.execute("INSERT INTO metadata VALUES ('links-seeded', 'true')")

    @staticmethod
    def now() -> str:
        return datetime.now(UTC).isoformat()

    def policies(
        self, search: str = "", kind: str = "", namespace: str = ""
    ) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM policies WHERE (name LIKE ? OR notes LIKE ? OR yaml LIKE ?)
                AND (? = '' OR kind = ?) AND (? = '' OR namespace = ?)
                ORDER BY kind, namespace, name""",
                (f"%{search}%", f"%{search}%", f"%{search}%", kind, kind, namespace, namespace),
            )
            return [dict(row) for row in rows]

    def policy(self, policy_id: str) -> dict[str, Any]:
        with self.connect() as db:
            row = db.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Policy not found.")
        return dict(row)

    def save(
        self, value: PolicyInput, policy_id: str | None = None, revision: int | None = None
    ) -> dict[str, Any]:
        parsed = documents(value.yaml)
        if len(parsed) != 1:
            raise ValueError("Use bulk import for multi-document YAML.")
        kind, namespace, name = identity(parsed[0])
        result_id = policy_id or str(uuid.uuid4())
        try:
            with self.connect() as db:
                if policy_id is None:
                    db.execute(
                        "INSERT INTO policies VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)",
                        (
                            result_id,
                            kind,
                            namespace,
                            name,
                            value.yaml,
                            value.stage,
                            value.notes,
                            self.now(),
                        ),
                    )
                else:
                    cursor = db.execute(
                        """UPDATE policies SET kind=?, namespace=?, name=?, yaml=?,
                        stage=?, notes=?,
                        revision=revision+1, updated_at=? WHERE id=? AND revision=?""",
                        (
                            kind,
                            namespace,
                            name,
                            value.yaml,
                            value.stage,
                            value.notes,
                            self.now(),
                            policy_id,
                            revision,
                        ),
                    )
                    if cursor.rowcount == 0:
                        self.policy(policy_id)
                        raise HTTPException(
                            409, "Policy changed in another editor. Reload before saving."
                        )
        except sqlite3.IntegrityError as error:
            raise HTTPException(
                409, "A policy with that kind, namespace and name already exists."
            ) from error
        return self.policy(result_id)

    def import_policies(self, value: PolicyInput) -> int:
        parsed = documents(value.yaml)
        try:
            with self.connect() as db:
                for doc in parsed:
                    kind, namespace, name = identity(doc)
                    db.execute(
                        "INSERT INTO policies VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)",
                        (
                            str(uuid.uuid4()),
                            kind,
                            namespace,
                            name,
                            yaml.safe_dump(doc, sort_keys=False),
                            value.stage,
                            value.notes,
                            self.now(),
                        ),
                    )
        except sqlite3.IntegrityError as error:
            raise HTTPException(
                409, "Import conflicts with an existing policy; no policies were imported."
            ) from error
        return len(parsed)

    def technologies(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            return [
                {**json.loads(row["data"]), "stage": row["stage"], "notes": row["notes"]}
                for row in db.execute("SELECT * FROM technologies ORDER BY id")
            ]

    def clusters(self) -> list[dict[str, Any]]:
        with self.connect() as db:
            return [dict(row) for row in db.execute("SELECT * FROM clusters ORDER BY name")]

    def cluster(self, cluster_id: str) -> dict[str, Any]:
        with self.connect() as db:
            row = db.execute("SELECT * FROM clusters WHERE id=?", (cluster_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Cluster profile not found.")
        return dict(row)

    def azure_clusters(self) -> dict[str, dict[str, Any]]:
        with self.connect() as db:
            return {
                row["key"]: json.loads(row["data"])
                for row in db.execute("SELECT key, data FROM azure_clusters")
            }

    def save_azure_cluster(self, cluster: dict[str, Any]) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT INTO azure_clusters(key,data) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET data=excluded.data",
                (cluster["key"], json.dumps(cluster)),
            )

    def azure_discovery(self) -> dict[str, Any] | None:
        with self.connect() as db:
            row = db.execute("SELECT value FROM metadata WHERE key='azure-discovery'").fetchone()
        return json.loads(row["value"]) if row else None

    def save_azure_discovery(self, discovery: dict[str, Any]) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT INTO metadata(key,value) VALUES('azure-discovery',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (json.dumps(discovery),),
            )

    def overview(self, cluster_id: str) -> dict[str, Any]:
        cluster = self.cluster(cluster_id)
        with self.connect() as db:
            rows = db.execute(
                """SELECT t.id, t.data, p.yaml, p.revision, p.updated_at
                FROM technologies t LEFT JOIN product_configs p
                ON p.technology_id=t.id AND p.cluster_id=? ORDER BY t.id""",
                (cluster_id,),
            ).fetchall()
        return {
            "cluster": cluster,
            "live": False,
            "running_nodes": None,
            "configurations": {
                row["id"]: {
                    "values": (
                        yaml.safe_load(row["yaml"])
                        if row["yaml"] is not None
                        else json.loads(row["data"]).get("configuration", {})
                    ),
                    "revision": row["revision"] if row["revision"] is not None else 0,
                    "origin": "local override"
                    if row["yaml"] is not None
                    else "repository template",
                    "updated_at": row["updated_at"],
                }
                for row in rows
            },
        }

    def save_node_sizing(self, cluster_id: str, value: NodeSizingInput) -> dict[str, Any]:
        detail = self.product(cluster_id, "aks")
        configuration = detail["configuration_values"]
        scaling = configuration.get("workload_autoscaling", {})
        if not isinstance(scaling, dict):
            raise ValueError("Fix workload_autoscaling in the AKS configuration: use a mapping.")
        configuration["workload_nodes"] = value.initial_nodes
        configuration["workload_autoscaling"] = {
            **scaling,
            "min": value.min_nodes,
            "max": value.max_nodes,
        }
        return self.save_product(
            cluster_id,
            "aks",
            ProductConfigInput(
                yaml=yaml.safe_dump(configuration, sort_keys=False),
                notes=detail["configuration"]["notes"],
                revision=value.revision,
            ),
        )

    def save_cluster(self, value: ClusterInput, cluster_id: str | None = None) -> dict[str, Any]:
        result_id = cluster_id or str(uuid.uuid4())
        context = value.context
        if cluster_id is not None and "context" not in value.model_fields_set:
            context = self.cluster(cluster_id)["context"]
        try:
            with self.connect() as db:
                if cluster_id is None:
                    db.execute(
                        """INSERT INTO clusters (id, name, environment, notes, context)
                        VALUES (?, ?, ?, ?, ?)""",
                        (result_id, value.name, value.environment, value.notes, context),
                    )
                elif (
                    db.execute(
                        "UPDATE clusters SET name=?, environment=?, notes=?, context=? WHERE id=?",
                        (value.name, value.environment, value.notes, context, cluster_id),
                    ).rowcount
                    == 0
                ):
                    raise HTTPException(404, "Cluster profile not found.")
        except sqlite3.IntegrityError as error:
            raise HTTPException(409, "A cluster profile with that name already exists.") from error
        return self.cluster(result_id)

    def import_context(self, context: str) -> dict[str, Any]:
        existing = self.clusters()
        for profile in existing:
            if profile["context"] == context:
                return profile
        matching = next(
            (
                profile
                for profile in existing
                if profile["name"] == context and not profile["context"]
            ),
            None,
        )
        if matching is not None:
            return self.save_cluster(
                ClusterInput(
                    name=matching["name"],
                    environment=matching["environment"],
                    notes=matching["notes"],
                    context=context,
                ),
                matching["id"],
            )
        name, number = context[:100], 2
        names = {profile["name"] for profile in existing}
        while name in names:
            suffix = f" ({number})"
            name = context[: 100 - len(suffix)] + suffix
            number += 1
        return self.save_cluster(
            ClusterInput(
                name=name,
                environment="local",
                context=context,
                notes=(
                    "Imported local context name only. "
                    "Configuration is a repository template, not live state."
                ),
            )
        )

    def product(self, cluster_id: str, technology_id: str) -> dict[str, Any]:
        cluster = self.cluster(cluster_id)
        technology = next(
            (item for item in self.technologies() if item["id"] == technology_id), None
        )
        if technology is None:
            raise HTTPException(404, "Product not found.")
        with self.connect() as db:
            row = db.execute(
                "SELECT * FROM product_configs WHERE cluster_id=? AND technology_id=?",
                (cluster_id, technology_id),
            ).fetchone()
        configuration: dict[str, Any] = (
            dict(row)
            if row is not None
            else {
                "yaml": yaml.safe_dump(technology.get("configuration", {}), sort_keys=False),
                "notes": "",
                "revision": 0,
                "updated_at": None,
            }
        )
        policy_kinds = technology.get("policy_kinds", [])
        return {
            "product": technology,
            "cluster": cluster,
            "configuration": configuration,
            "configuration_origin": "local override" if row is not None else "repository template",
            "configuration_values": yaml.safe_load(configuration["yaml"]),
            "shared_policies": [
                policy for policy in self.policies() if policy["kind"] in policy_kinds
            ],
        }

    def save_product(
        self, cluster_id: str, technology_id: str, value: ProductConfigInput
    ) -> dict[str, Any]:
        self.product(cluster_id, technology_id)
        configuration = yaml.safe_load(value.yaml)
        if technology_id == "dns":
            allowed_domains(configuration.get("allowed_domains"))
        validate_network_draft(technology_id, configuration)
        try:
            with self.connect() as db:
                if value.revision == 0:
                    db.execute(
                        "INSERT INTO product_configs VALUES (?, ?, ?, ?, 1, ?)",
                        (cluster_id, technology_id, value.yaml, value.notes, self.now()),
                    )
                elif (
                    db.execute(
                        """UPDATE product_configs SET yaml=?, notes=?,
                        revision=revision+1, updated_at=?
                    WHERE cluster_id=? AND technology_id=? AND revision=?""",
                        (
                            value.yaml,
                            value.notes,
                            self.now(),
                            cluster_id,
                            technology_id,
                            value.revision,
                        ),
                    ).rowcount
                    == 0
                ):
                    raise HTTPException(409, "Configuration changed. Reload before saving.")
        except sqlite3.IntegrityError as error:
            raise HTTPException(409, "Configuration changed. Reload before saving.") from error
        return self.product(cluster_id, technology_id)
