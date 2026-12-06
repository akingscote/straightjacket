"""Trusted-localhost API for the processing companion, not the workload lab."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from straightjacket_telemetry.processes import OperationError

from .engine import Connection, Engine
from .processing import Processing
from .processing_interfaces import Interface, ProcessingInterfaces

STATIC = Path(__file__).parent / "static"


class ReadInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    acknowledge_loopback: bool = Field(strict=True)


class InterfaceInput(ReadInput):
    acknowledge_admin: bool = Field(default=False, strict=True)


class ConnectInput(BaseModel):
    model_config = ConfigDict(extra="forbid")


def create_app(engine: Engine) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async def maintain() -> None:
            while True:
                await asyncio.sleep(10)
                await engine.reap()

        task = asyncio.create_task(maintain())
        try:
            yield
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            await engine.close()

    app = FastAPI(
        title="Straightjacket Processing Companion",
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    processing, interfaces = Processing(engine), ProcessingInterfaces(engine)

    @app.middleware("http")
    async def boundary(request: Request, call_next: Any) -> Response:
        expected = f"{request.url.scheme}://{request.url.netloc}"
        origin = request.headers.get("origin")
        if request.url.path.startswith("/api/") and (
            (origin is not None and origin != expected)
            or request.headers.get("sec-fetch-site") not in (None, "same-origin", "none")
            or (request.method not in ("GET", "HEAD") and origin != expected)
        ):
            return JSONResponse(
                {"detail": "Same-origin console access is required."}, status_code=403
            )
        length = request.headers.get("content-length")
        if length and (not length.isdigit() or int(length) > 16_384):
            return JSONResponse({"detail": "Request exceeds the 16 KiB limit."}, status_code=413)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.exception_handler(OperationError)
    async def operation_error(_request: Request, error: OperationError) -> JSONResponse:
        return JSONResponse({"detail": error.detail}, status_code=error.status)

    @app.exception_handler(TimeoutError)
    async def timeout_error(_request: Request, _error: TimeoutError) -> JSONResponse:
        return JSONResponse(
            {"detail": "Engine request timed out. Retry explicitly."}, status_code=504
        )

    async def owner(x_processing_tab: Annotated[str, Header(min_length=1, max_length=100)]) -> str:
        return x_processing_tab

    Owner = Annotated[str, Depends(owner)]

    def snapshot(connection: Connection) -> dict[str, Any]:
        return {
            "id": connection.id,
            "context": connection.context,
            "cluster_uid": connection.cluster_uid,
            "name": engine.settings.name,
            "fresh": True,
            "networking": connection.networking,
        }

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @app.get("/api/target")
    def target() -> dict[str, str]:
        return {"name": engine.settings.name, "context": engine.settings.context}

    @app.post("/api/connections", status_code=201)
    async def connect(_value: ConnectInput, tab: Owner) -> dict[str, Any]:
        return snapshot(await engine.connect(tab))

    @app.get("/api/connections/{identifier}")
    async def status(identifier: str, tab: Owner) -> dict[str, Any]:
        connection = engine.get(identifier, tab)
        try:
            async with asyncio.timeout(20):
                await engine.check_identity(connection)
                await engine.networking(connection)
        except OperationError:
            await engine.disconnect(connection)
            raise
        return snapshot(connection)

    @app.delete("/api/connections/{identifier}", status_code=204)
    async def disconnect(identifier: str, tab: Owner) -> None:
        connection = engine.connections.get(identifier)
        if connection and connection.owner == tab:
            await engine.disconnect(connection)

    @app.post("/api/release", status_code=204)
    async def release(tab: Owner) -> None:
        for connection in tuple(engine.connections.values()):
            if connection.owner == tab:
                await engine.disconnect(connection)

    @app.post("/api/connections/{identifier}/processing")
    async def read(identifier: str, value: ReadInput, tab: Owner) -> dict[str, Any]:
        if not value.acknowledge_loopback:
            raise OperationError("Confirm temporary local access first.", 422)
        return await processing.read(engine.get(identifier, tab))

    @app.get("/api/connections/{identifier}/processing/interfaces")
    def interface_status(identifier: str, tab: Owner) -> list[dict[str, Any]]:
        return [
            tunnel.snapshot()
            for tunnel in engine.get(identifier, tab).processing_interfaces.values()
        ]

    @app.post("/api/connections/{identifier}/processing/interfaces/{service}")
    async def open_interface(
        identifier: str, service: Interface, value: InterfaceInput, tab: Owner
    ) -> dict[str, Any]:
        if not value.acknowledge_loopback or (service == "flink" and not value.acknowledge_admin):
            raise OperationError("Acknowledge local access and Flink job controls first.", 422)
        async with asyncio.timeout(25):
            return await interfaces.connect(engine.get(identifier, tab), service)

    @app.delete("/api/connections/{identifier}/processing/interfaces/{service}", status_code=204)
    async def close_interface(
        identifier: str,
        service: Interface,
        tab: Owner,
        tunnel: str = Query(min_length=1, max_length=100),
    ) -> None:
        await interfaces.disconnect(engine.get(identifier, tab), service, tunnel)

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app
