"""FastAPI factory for the local API."""

import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException
from starlette.responses import Response

from app.contracts import API_PREFIX, CORRELATION_HEADER
from app.database import Database
from app.health import router as health_router
from app.problems import problem_response
from app.settings import Settings

logger = logging.getLogger("quantumguard.api")


def create_app(settings: Settings | None = None) -> FastAPI:
    database = Database(settings if settings is not None else Settings.from_env())

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            database.engine.dispose()

    app = FastAPI(
        title="QuantumGuard API",
        version="1.0.0",
        openapi_url=f"{API_PREFIX}/openapi.json",
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
        telemetry={
            "tracing": False,
            "metrics": False,
            "logs": False,
            "auto_configure": False,
        },
    )
    app.state.database = database
    app.include_router(health_router)

    @app.middleware("http")
    async def correlate(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        correlation_id = str(uuid4())
        request.state.correlation_id = correlation_id
        try:
            response = await call_next(request)
        except Exception:  # noqa: BLE001
            # Stop unexpected errors at the HTTP boundary before server logging.
            logger.error("internal_error correlation_id=%s", correlation_id)
            response = problem_response(
                request, 500, "internal_error", "The request failed."
            )
        response.headers[CORRELATION_HEADER] = correlation_id
        return response

    @app.exception_handler(HTTPException)
    async def handle_http_error(request: Request, error: HTTPException) -> Response:
        headers = {
            name: value
            for name, value in (error.headers or {}).items()
            if name.lower() in {"allow", "www-authenticate", "retry-after"}
        }
        return problem_response(
            request,
            error.status_code,
            f"http_{error.status_code}",
            "The HTTP request could not be completed.",
            headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, _: RequestValidationError
    ) -> Response:
        return problem_response(
            request, 422, "validation_error", "Request validation failed."
        )

    return app
