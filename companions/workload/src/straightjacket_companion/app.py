import asyncio
import os
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import yaml
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from straightjacket_profiles.policies import POLICY_KINDS, content_digest, policy_id

from straightjacket_companion.commands import allowed_domains, sections
from straightjacket_companion.contexts import ContextDiscovery, resolve_context
from straightjacket_companion.domains import DnsPreview, DomainListInput
from straightjacket_companion.library import BASIC_PODSPEC, LibraryInput, LibraryUpdate, PodLibrary
from straightjacket_companion.live import Live
from straightjacket_companion.live_api import routes
from straightjacket_companion.models import (
    ClusterInput,
    ContextInput,
    LinkInput,
    NodeSizingInput,
    PolicyInput,
    PolicyUpdate,
    ProductConfigInput,
    TechnologyUpdate,
    documents,
)
from straightjacket_companion.networking import FirewallDraft
from straightjacket_companion.operations import Operations, StaleCredentialsError
from straightjacket_companion.policy_catalog import PolicyReleaseInput
from straightjacket_companion.processes import OperationError, Processes
from straightjacket_companion.profile_summary import analyze_saved_profile, summarize
from straightjacket_companion.profiles import (
    PolicyProfiles,
    ProfileImport,
    ProfileInput,
    ProfileSelection,
)
from straightjacket_companion.store import Store
from straightjacket_companion.tools import Tools

STATIC = Path(__file__).parent / "static"


def create_app(
    database: Path | None = None,
    repository: Path | None = None,
    context_reader: Callable[[], ContextDiscovery] | None = None,
    live: Live | None = None,
) -> FastAPI:
    repository = repository or Path(
        os.environ.get("STRAIGHTJACKET_REPOSITORY", str(Path(__file__).resolve().parents[4]))
    )
    store = Store(
        database or Path(os.environ.get("STRAIGHTJACKET_DATABASE", ".data/companion.db")),
        repository,
    )
    processes = live.processes if live else Processes()
    live = live or Live(Tools(repository, processes), processes, store.path.parent / "live")
    operations = Operations(live, store)
    profiles = PolicyProfiles(store)
    library = PodLibrary(store)

    async def read_contexts() -> ContextDiscovery:
        if context_reader is not None:
            return await asyncio.to_thread(context_reader)
        return await live.contexts()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async def maintain() -> None:
            while True:
                await asyncio.sleep(10)
                await live.reap()

        maintenance = asyncio.create_task(maintain())
        try:
            yield
        finally:
            maintenance.cancel()
            await asyncio.gather(maintenance, return_exceptions=True)
            await operations.close()
            await live.close()
            await processes.close()

    app = FastAPI(
        title="Straightjacket Companion",
        description="Local cluster management with explicit targets and bounded operations.",
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.middleware("http")
    async def browser_boundary(request: Request, call_next: Any) -> Response:
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            expected = f"{request.url.scheme}://{request.url.netloc}"
            if origin and origin != expected:
                return JSONResponse(
                    {"detail": "Cross-origin writes are not allowed."}, status_code=403
                )
            length = request.headers.get("content-length")
            if length and (not length.isdigit() or int(length) > 2_097_152):
                return JSONResponse({"detail": "Request exceeds the 2 MiB limit."}, status_code=413)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path == "/" or request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(ValueError)
    async def validation_error(_request: Request, error: ValueError) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, status_code=422)

    @app.exception_handler(OperationError)
    async def operation_error(_request: Request, error: OperationError) -> JSONResponse:
        content = {"detail": error.detail}
        if isinstance(error, StaleCredentialsError):
            content["refresh_credentials"] = error.cluster_key
        return JSONResponse(content, status_code=error.status)

    app.include_router(routes(live, operations, store, profiles, library))

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @app.get("/license")
    def license_text() -> FileResponse:
        return FileResponse(repository / "LICENSE", media_type="text/plain")

    @app.get("/api/library")
    def library_entries() -> list[dict[str, Any]]:
        return library.entries()

    @app.get("/api/library/template")
    def library_template() -> dict[str, str]:
        return {"yaml": (repository / BASIC_PODSPEC).read_text()}

    def library_detail(entry: dict[str, Any]) -> dict[str, Any]:
        path = str(library.file_path(entry))
        deployment_path = str(library.deployment_manifest(entry))
        return {
            **entry,
            "path": path,
            "deployment_path": deployment_path,
            "deployment_yaml": yaml.safe_dump(library.deployment_document(entry), sort_keys=False),
            "command_template": ""
            if entry["is_bundle"]
            else live.tools.recipe(
                "kubectl",
                [
                    "--kubeconfig",
                    "<KUBECONFIG>",
                    "--context",
                    "<CONTEXT>",
                    "--namespace",
                    "<NAMESPACE>",
                    "create",
                    "-f",
                    deployment_path,
                ],
            ),
        }

    @app.get("/api/library/{identifier}")
    def library_entry(identifier: str) -> dict[str, Any]:
        return library_detail(library.get(identifier))

    @app.post("/api/library", status_code=201)
    def create_library_entry(value: LibraryInput) -> dict[str, Any]:
        return library_detail(library.save(value))

    @app.put("/api/library/{identifier}")
    def update_library_entry(identifier: str, value: LibraryUpdate) -> dict[str, Any]:
        return library_detail(library.save(value, identifier))

    @app.delete("/api/library/{identifier}", status_code=204)
    def delete_library_entry(identifier: str, revision: int = Query(ge=1)) -> Response:
        library.delete(identifier, revision)
        return Response(status_code=204)

    @app.get("/api/library/{identifier}/manifest")
    def library_manifest(
        identifier: str,
        revision: int | None = Query(default=None, ge=1),
        deployment: bool = False,
    ) -> FileResponse:
        entry = library.get(identifier, revision)
        return FileResponse(
            library.deployment_manifest(entry) if deployment else library.manifest(entry),
            media_type="application/yaml",
            filename=entry["pod_name"] + ("-deploy.yaml" if deployment else ".yaml"),
        )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "access": "trusted-localhost",
            "cluster_connected": bool(live.connections),
            "streaming": any(
                connection.stream is not None
                and connection.stream.state not in ("stopped", "error")
                for connection in live.connections.values()
            ),
        }

    @app.get("/api/policies")
    def list_policies(
        search: str = "", kind: str = "", namespace: str = ""
    ) -> list[dict[str, Any]]:
        return [profiles.catalog.template(item) for item in store.policies(search, kind, namespace)]

    def publish_template(
        saved: dict[str, Any], value: PolicyInput, *, changed: bool = True
    ) -> dict[str, Any]:
        if saved["kind"] not in POLICY_KINDS:
            return saved
        try:
            if not changed:
                existing = profiles.catalog.template(saved)
                if existing.get("policy_version") is not None:
                    return existing
            document = documents(saved["yaml"])[0]
            identifier = policy_id(document)
            current = (
                profiles.catalog.get(identifier)
                if (profiles.catalog.files.directory(identifier) / "latest.json").exists()
                else None
            )
            profiles.catalog.publish(
                PolicyReleaseInput(
                    yaml=saved["yaml"],
                    revision=(
                        value.policy_revision
                        if value.policy_revision is not None
                        else profiles.catalog.revision(identifier)
                        if current
                        else 0
                    ),
                    bump=value.bump,
                )
            )
            return profiles.catalog.template(saved)
        except (HTTPException, ValueError) as error:
            detail = error.detail if isinstance(error, HTTPException) else str(error)
            raise HTTPException(
                error.status_code if isinstance(error, HTTPException) else 422,
                "The local template was saved, but its policy release was not published. "
                f"Reload before retrying. {detail}",
            ) from error

    @app.post("/api/policies", status_code=201)
    def create_policy(value: PolicyInput) -> dict[str, Any]:
        return publish_template(store.save(value), value)

    @app.put("/api/policies/{policy_id}")
    def update_policy(policy_id: str, value: PolicyUpdate) -> dict[str, Any]:
        previous = store.policy(policy_id)
        following = documents(value.yaml)[0]
        changed = (
            previous["kind"] not in POLICY_KINDS
            or following["kind"] not in POLICY_KINDS
            or content_digest(documents(previous["yaml"])[0]) != content_digest(following)
        )
        return publish_template(
            store.save(value, policy_id, value.revision), value, changed=changed
        )

    @app.delete("/api/policies/{policy_id}", status_code=204)
    def delete_policy(policy_id: str, revision: int = Query(ge=1)) -> Response:
        with store.connect() as db:
            cursor = db.execute(
                "DELETE FROM policies WHERE id=? AND revision=?", (policy_id, revision)
            )
            if cursor.rowcount == 0:
                store.policy(policy_id)
                raise HTTPException(409, "Policy changed. Reload before deleting.")
        return Response(status_code=204)

    @app.get("/api/policies/{policy_id}/manifest")
    def manifest(policy_id: str) -> Response:
        policy = store.policy(policy_id)
        return Response(
            policy["yaml"],
            media_type="application/yaml",
            headers={
                "Content-Disposition": f'attachment; filename="{policy["name"]}.yaml"',
            },
        )

    @app.post("/api/import")
    def import_policies(value: PolicyInput) -> dict[str, int]:
        imported = store.import_policies(value)
        try:
            for item in documents(value.yaml):
                if item["kind"] in POLICY_KINDS:
                    profiles.catalog.ensure(yaml.safe_dump(item, sort_keys=False))
        except (HTTPException, ValueError) as error:
            detail = error.detail if isinstance(error, HTTPException) else str(error)
            raise HTTPException(
                error.status_code if isinstance(error, HTTPException) else 422,
                "Templates were imported, but policy release publication stopped. "
                f"Existing releases remain. {detail}",
            ) from error
        return {"imported": imported}

    @app.get("/api/policy-catalog")
    def policy_catalog() -> list[dict[str, Any]]:
        return profiles.catalog.list()

    @app.get("/api/policy-catalog/{identifier}")
    def policy_release(identifier: str, version: str = "latest") -> dict[str, Any]:
        return profiles.catalog.describe(profiles.catalog.get(identifier, version))

    @app.post("/api/policy-catalog", status_code=201)
    def publish_policy_release(value: PolicyReleaseInput) -> dict[str, Any]:
        return profiles.catalog.describe(profiles.catalog.publish(value))

    @app.get("/api/export")
    def export() -> Response:
        text = "\n---\n".join(policy["yaml"].strip() for policy in store.policies()) + "\n"
        return Response(
            text,
            media_type="application/yaml",
            headers={
                "Content-Disposition": 'attachment; filename="straightjacket-policies.yaml"',
            },
        )

    @app.get("/api/technologies")
    def technologies() -> list[dict[str, Any]]:
        return store.technologies()

    @app.get("/api/policy-profiles")
    def policy_profiles() -> list[dict[str, Any]]:
        return profiles.list()

    @app.get("/api/policy-profiles/compare")
    def compare_policy_profiles(
        before: str = Query(min_length=1, max_length=100),
        after: str = Query(min_length=1, max_length=100),
    ) -> dict[str, Any]:
        return profiles.compare(before, after)

    @app.get("/api/policy-profiles/{identifier}/export")
    def export_policy_profile(identifier: str) -> JSONResponse:
        return JSONResponse(
            profiles.export(identifier),
            headers={
                "Content-Disposition": f'attachment; filename="straightjacket-{identifier}.json"'
            },
        )

    @app.get("/api/policy-profiles/{identifier}/summary")
    def policy_profile_summary(identifier: str, revision: int = Query(ge=1)) -> dict[str, Any]:
        return summarize(profiles, identifier, revision)

    @app.get("/api/policy-profiles/{identifier}/analysis")
    def policy_profile_analysis(identifier: str, revision: int = Query(ge=1)) -> dict[str, Any]:
        return analyze_saved_profile(profiles, identifier, revision)[1].report

    @app.post("/api/policy-profiles/import", status_code=201)
    def import_policy_profile(value: ProfileImport) -> dict[str, Any]:
        return profiles.import_profile(value)

    @app.post("/api/policy-profiles", status_code=201)
    def create_policy_profile(value: ProfileInput) -> dict[str, Any]:
        return profiles.save(value)

    @app.put("/api/policy-profiles/{identifier}")
    def update_policy_profile(identifier: str, value: ProfileInput) -> dict[str, Any]:
        return profiles.save(value, identifier)

    @app.delete("/api/policy-profiles/{identifier}", status_code=204)
    def delete_policy_profile(identifier: str, revision: int = Query(ge=1)) -> Response:
        profiles.delete(identifier, revision)
        return Response(status_code=204)

    @app.get("/api/domain-lists")
    def domain_lists() -> list[dict[str, Any]]:
        return profiles.domains.list()

    @app.post("/api/domain-lists", status_code=201)
    def create_domain_list(value: DomainListInput) -> dict[str, Any]:
        return profiles.domains.publish(value)

    @app.get("/api/domain-lists/{identifier}")
    def domain_list(
        identifier: str, version: int | None = Query(default=None, ge=1)
    ) -> dict[str, Any]:
        return profiles.domains.get(identifier, version)

    @app.put("/api/domain-lists/{identifier}")
    def publish_domain_list(identifier: str, value: DomainListInput) -> dict[str, Any]:
        published = profiles.domains.publish(value, identifier)
        try:
            updated = profiles.domain_published(identifier)
        except (HTTPException, ValueError) as error:
            raise HTTPException(
                error.status_code if isinstance(error, HTTPException) else 422,
                f"Domain list v{published['version']} was published, but a dependent "
                f"profile could not be updated: "
                f"{error.detail if isinstance(error, HTTPException) else str(error)}. "
                "Reload and save that profile.",
            ) from error
        return {**published, "updated_profiles": updated}

    @app.post("/api/networking/dns-preview")
    def dns_preview(value: DnsPreview) -> dict[str, Any]:
        return profiles.preview_dns(value)

    @app.get("/api/clusters/{cluster_id}/policy-profile")
    def selected_policy_profile(cluster_id: str) -> dict[str, Any]:
        return profiles.selection(cluster_id)

    @app.put("/api/clusters/{cluster_id}/policy-profile")
    def select_policy_profile(cluster_id: str, value: ProfileSelection) -> dict[str, Any]:
        return profiles.select(cluster_id, value.profile)

    @app.post("/api/networking/firewall-preview")
    def firewall_preview(value: FirewallDraft) -> dict[str, Any]:
        return value.preview()

    @app.get("/api/clusters")
    def clusters() -> list[dict[str, Any]]:
        return store.clusters()

    @app.get("/api/contexts")
    async def contexts() -> ContextDiscovery:
        return await read_contexts()

    @app.post("/api/clusters/import-context")
    async def import_context(value: ContextInput) -> dict[str, Any]:
        discovery = await read_contexts()
        if discovery["status"] == "unavailable":
            raise HTTPException(503, discovery["error"])
        if value.context not in discovery["contexts"]:
            raise HTTPException(
                422, "That context is not configured in the companion host's kubeconfig."
            )
        return store.import_context(value.context)

    @app.post("/api/clusters", status_code=201)
    def create_cluster(value: ClusterInput) -> dict[str, Any]:
        return store.save_cluster(value)

    @app.put("/api/clusters/{cluster_id}")
    def update_cluster(cluster_id: str, value: ClusterInput) -> dict[str, Any]:
        return store.save_cluster(value, cluster_id)

    @app.get("/api/clusters/{cluster_id}/overview")
    def overview(cluster_id: str) -> dict[str, Any]:
        return store.overview(cluster_id)

    @app.put("/api/clusters/{cluster_id}/node-sizing")
    def update_node_sizing(cluster_id: str, value: NodeSizingInput) -> dict[str, Any]:
        return store.save_node_sizing(cluster_id, value)

    @app.get("/api/clusters/{cluster_id}/products/{technology_id}")
    def product(cluster_id: str, technology_id: str) -> dict[str, Any]:
        return store.product(cluster_id, technology_id)

    @app.get("/api/clusters/{cluster_id}/products/{technology_id}/commands")
    async def product_commands(
        cluster_id: str,
        technology_id: str,
        namespace: str = "workloads",
        pod_name: str = "sj-network-debug",
    ) -> dict[str, Any]:
        detail = store.product(cluster_id, technology_id)
        discovery = await read_contexts()
        if discovery["status"] == "unavailable":
            raise HTTPException(503, discovery["error"])
        context = resolve_context(detail["cluster"], discovery)
        if context is None:
            raise HTTPException(
                409,
                "Link this profile to an available local kubeconfig context to generate commands.",
            )
        dns = store.product(cluster_id, "dns")["configuration_values"]
        toolbox = store.product(cluster_id, "network-tests")["configuration_values"]
        if not isinstance(toolbox.get("image"), str):
            raise ValueError("The network test profile needs a non-empty image reference.")
        gvisor = next(item for item in store.technologies() if item["id"] == "gvisor")
        return {
            "context": context,
            "namespace": namespace,
            "pod_name": pod_name,
            "mode": "copy-only",
            "warning": (
                "Recipes assume the Straightjacket baseline. "
                "Profile configuration is not live discovery."
            ),
            "sections": sections(
                technology_id,
                context,
                namespace,
                pod_name,
                allowed_domains(dns.get("allowed_domains")),
                gvisor["configuration"]["system_namespaces"],
                toolbox.get("image"),
                command_prefix=(
                    "mise",
                    "-C",
                    str(repository / "companions/workload"),
                    "-E",
                    "live",
                    "exec",
                    "--",
                ),
                kubeconfig=live.credential_file(context),
            ),
        }

    @app.put("/api/clusters/{cluster_id}/products/{technology_id}")
    def update_product(
        cluster_id: str, technology_id: str, value: ProductConfigInput
    ) -> dict[str, Any]:
        return store.save_product(cluster_id, technology_id, value)

    @app.put("/api/technologies/{technology_id}")
    def update_technology(technology_id: str, value: TechnologyUpdate) -> dict[str, bool]:
        with store.connect() as db:
            cursor = db.execute(
                "UPDATE technologies SET stage=?, notes=? WHERE id=?",
                (value.stage, value.notes, technology_id),
            )
            if cursor.rowcount == 0:
                raise HTTPException(404, "Technology not found.")
        return {"saved": True}

    @app.get("/api/links")
    def links() -> list[dict[str, Any]]:
        with store.connect() as db:
            return [dict(row) for row in db.execute("SELECT * FROM links ORDER BY name")]

    @app.post("/api/links", status_code=201)
    def create_link(value: LinkInput) -> dict[str, str]:
        link_id = str(uuid.uuid4())
        with store.connect() as db:
            if (
                db.execute(
                    "SELECT 1 FROM technologies WHERE id=?", (value.technology_id,)
                ).fetchone()
                is None
            ):
                raise HTTPException(422, "Unknown technology.")
            db.execute(
                "INSERT INTO links VALUES (?, ?, ?, ?, ?)",
                (link_id, value.name, value.technology_id, value.url, value.command),
            )
        return {"id": link_id}

    @app.delete("/api/links/{link_id}", status_code=204)
    def delete_link(link_id: str) -> Response:
        with store.connect() as db:
            if db.execute("DELETE FROM links WHERE id=?", (link_id,)).rowcount == 0:
                raise HTTPException(404, "Link not found.")
        return Response(status_code=204)

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app
