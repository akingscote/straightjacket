"""Private ingestion and operator API; no command or arbitrary-resource endpoints."""

import json
import uuid
from typing import Any

import httpx
import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from .auth import Authenticator, Principal
from .models import Batch, Decision
from .store import CapacityError, Conflict, Store


def create_app(store: Store, authentication: Authenticator) -> FastAPI:
    app = FastAPI(title="Straightjacket independent engine", docs_url=None, redoc_url=None)

    def authorize(request: Request, permission: str) -> Principal:
        origin = request.headers.get("origin")
        expected = f"{request.url.scheme}://{request.url.netloc}"
        if origin is not None and origin != expected:
            raise PermissionError("Cross-origin engine requests are refused.")
        header = request.headers.get("authorization", "")
        if not header.startswith("Bearer "):
            raise PermissionError("An audience-bound engine bearer token is required.")
        principal = authentication.authenticate(header[7:])
        if permission not in principal.permissions:
            raise PermissionError("This identity cannot perform the requested engine operation.")
        return principal

    async def bounded_body(request: Request, limit: int) -> Any:
        body = bytearray()
        async for part in request.stream():
            body.extend(part)
            if len(body) > limit:
                raise ValueError("Request body exceeds its explicit byte budget.")
        return json.loads(body)

    @app.exception_handler(PermissionError)
    async def permission_error(_request: Request, error: PermissionError) -> JSONResponse:
        return JSONResponse({"error": str(error)}, status_code=403)

    @app.exception_handler(Conflict)
    async def conflict_error(_request: Request, error: Conflict) -> JSONResponse:
        return JSONResponse({"error": str(error)}, status_code=409)

    @app.exception_handler(ValueError)
    async def value_error(_request: Request, error: ValueError) -> JSONResponse:
        detail = "Invalid versioned message." if isinstance(error, ValidationError) else str(error)
        return JSONResponse({"error": detail}, status_code=422)

    @app.exception_handler(KeyError)
    async def missing_error(_request: Request, _error: KeyError) -> JSONResponse:
        return JSONResponse({"error": "Requested record does not exist."}, status_code=404)

    @app.exception_handler(CapacityError)
    async def capacity_error(_request: Request, error: CapacityError) -> JSONResponse:
        return JSONResponse({"error": str(error)}, status_code=507)

    @app.exception_handler(OSError)
    async def storage_error(_request: Request, _error: OSError) -> JSONResponse:
        return JSONResponse(
            {"error": "Evidence storage failed; no durable acceptance."}, status_code=503
        )

    @app.exception_handler(psycopg.Error)
    async def database_error(_request: Request, _error: psycopg.Error) -> JSONResponse:
        return JSONResponse(
            {"error": "Database transaction failed; retry the same identity."}, status_code=503
        )

    @app.exception_handler(httpx.HTTPError)
    async def upstream_error(_request: Request, _error: httpx.HTTPError) -> JSONResponse:
        return JSONResponse(
            {"error": "Identity service unavailable; access refused."}, status_code=503
        )

    @app.middleware("http")
    async def private_headers(request: Request, call_next: Any) -> Response:
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        )
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/healthz")
    def health() -> dict[str, str]:
        with store.connect() as db:
            db.execute("SELECT version FROM engine_schema")
        return {"status": "ready"}

    @app.post("/v1/ingest/batches")
    async def ingest(request: Request) -> dict[str, Any]:
        principal = authorize(request, "ingest")
        batch = Batch.model_validate(await bounded_body(request, 4_194_304))
        return await run_in_threadpool(store.ingest, batch, principal.actor)

    @app.get("/v1/ingest/producers/{producer_id}/checkpoint")
    def checkpoint(producer_id: str, request: Request) -> dict[str, Any]:
        principal = authorize(request, "ingest")
        return store.checkpoint(producer_id, principal.actor)

    @app.get("/v1/incidents")
    def incidents(request: Request, after: str = "", pod_uid: str = "") -> dict[str, Any]:
        authorize(request, "read")
        if len(after) > 253 or len(pod_uid) > 253:
            raise ValueError("Invalid pagination cursor.")
        rows = store.list_incidents(after, pod_uid)
        return {"incidents": rows, "next": rows[-1]["id"] if len(rows) == 100 else None}

    @app.get("/v1/incidents/{incident_id}")
    def incident(incident_id: str, request: Request) -> dict[str, Any]:
        authorize(request, "read")
        return store.incident(incident_id)

    @app.get("/v1/incidents/{incident_id}/timeline")
    def timeline(incident_id: str, request: Request) -> dict[str, Any]:
        authorize(request, "read")
        return {"transitions": store.timeline(incident_id), "limit": 200}

    @app.get("/v1/incidents/{incident_id}/graph")
    def graph(incident_id: str, request: Request) -> dict[str, Any]:
        authorize(request, "read")
        row = store.incident(incident_id)
        finding = row["data"]["finding"]
        return {
            "nodes": [
                {"id": incident_id, "kind": "incident"},
                {"id": finding["subject"]["pod_uid"], "kind": "pod", "basis": "source_reported"},
                *({"id": key, "kind": "evidence"} for key in finding["evidence_ids"]),
            ],
            "edges": [
                {
                    "from": incident_id,
                    "to": finding["subject"]["pod_uid"],
                    "relation": "subject",
                    "basis": "source_reported",
                }
            ]
            + [
                {"from": key, "to": incident_id, "relation": "rule-evidence", "basis": "observed"}
                for key in finding["evidence_ids"]
            ],
            "uncertainty": row["data"]["coverage_reasons"],
        }

    @app.get("/v1/incidents/{incident_id}/evidence")
    def evidence(incident_id: str, request: Request) -> dict[str, Any]:
        authorize(request, "read")
        row = store.incident(incident_id)
        return {"objects": row["data"]["evidence"], "complete": row["data"]["evidence_complete"]}

    @app.get("/v1/incidents/{incident_id}/projections")
    def projections(incident_id: str, request: Request) -> dict[str, Any]:
        authorize(request, "read")
        row = store.incident(incident_id)
        expected = row["data"]["finding"]["evidence_ids"]
        with store.connect() as db:
            found = db.execute(
                "SELECT event_id,projected_at FROM query_receipts WHERE event_id=ANY(%s)",
                (expected,),
            ).fetchall()
        return {
            "expected": expected,
            "projected": found,
            "complete": len(found) == len(set(expected)),
        }

    @app.get("/v1/incidents/{incident_id}/evidence/{reference}")
    def raw_evidence(incident_id: str, reference: str, request: Request) -> Response:
        principal = authorize(request, "evidence")
        row = store.incident(incident_id)
        if reference not in {e["raw_ref"] for e in row["data"]["evidence"]}:
            raise PermissionError("Evidence is not linked to this incident.")
        with store.connect() as db:
            # Audit before revealing; audit-storage failure must fail closed.
            store.error(
                db,
                "evidence-access",
                f"{principal.actor}:{incident_id}:{reference}",
                uuid.uuid4().hex,
            )
        return Response(store.evidence.read(reference), media_type="application/json")

    @app.post("/v1/incidents/{incident_id}/decisions")
    async def decide(incident_id: str, request: Request) -> dict[str, Any]:
        principal = authorize(request, "decide")
        decision = Decision.model_validate(await bounded_body(request, 8192))
        return store.decide(incident_id, decision, principal.actor)

    @app.get("/v1/status")
    def status(request: Request) -> dict[str, Any]:
        authorize(request, "read")
        with store.connect() as db:
            result = db.execute(
                "SELECT (SELECT count(*) FROM outbox WHERE published_at IS NULL) AS pending,"
                "(SELECT count(*) FROM errors) AS errors,"
                "(SELECT count(*) FROM actions WHERE state='pending') AS pending_actions"
            ).fetchone()
        return {
            "control_enabled": store.settings.control_enabled,
            "judge": "deterministic-review-only-v1",
            "automatic_release": False,
            "pipeline": result,
        }

    @app.get("/v1/telemetry")
    def telemetry(request: Request) -> dict[str, Any]:
        authorize(request, "read")
        with store.connect() as db:
            rows = db.execute(
                "SELECT * FROM engine_telemetry_metrics ORDER BY source,broker_id,mode"
            ).fetchall()
        return {"sources": rows, "control_enabled": store.settings.control_enabled}

    return app
