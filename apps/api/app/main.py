"""FastAPI factory for the local API."""

import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.responses import Response

from app.access import AccessError, audit_denial
from app.agents.routes import router as agent_runs_router
from app.approvals.routes import router as approvals_router
from app.assets import router as assets_router
from app.auth import router as auth_router
from app.cbom_versions import router as cbom_versions_router
from app.contracts import API_PREFIX, CORRELATION_HEADER
from app.dashboard import router as dashboard_router
from app.database import Database
from app.evaluations.routes import router as evaluations_router
from app.evidence.routes import router as evidence_router
from app.evidence.trust import (
    TrustedKeyRegistry,
    default_trusted_key_registry,
    load_trusted_keys,
)
from app.health import router as health_router
from app.integrations.kms_signer import KmsEvidenceSigner
from app.inventory import router as inventory_router
from app.knowledge.routes import router as knowledge_router
from app.members import router as members_router
from app.migration_plans.routes import router as migration_plans_router
from app.migration_plans.safety import load_validation_policy
from app.observability.audit_usage import router as observability_router
from app.problems import ProblemDetails, problem_contract, problem_response
from app.remediations.routes import router as remediations_router
from app.risk.readiness_routes import router as readiness_router
from app.risk.routes import router as risk_router
from app.scans import SCAN_SECURITY_SCHEMES
from app.scans import router as scans_router
from app.settings import Settings
from app.tls_scans import router as tls_scans_router

logger = logging.getLogger("quantumguard.api")


class QuantumGuardAPI(FastAPI):
    def openapi(self) -> dict[str, Any]:
        schema = super().openapi()
        schema["components"]["schemas"]["ProblemDetails"] = ProblemDetails.model_json_schema()
        schema["components"].setdefault("securitySchemes", {}).update(
            SCAN_SECURITY_SCHEMES
        )
        return schema


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings if settings is not None else Settings.from_env()
    database = Database(settings)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            database.engine.dispose()

    app = QuantumGuardAPI(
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
    app.state.settings = settings
    app.state.migration_plan_policy = None
    if settings.migration_plan_policy_file is not None:
        try:
            app.state.migration_plan_policy = load_validation_policy(
                settings.migration_plan_policy_file
            )
        except (OSError, ValueError, RecursionError):
            logger.warning("migration_plan_policy_unavailable")
    if settings.evidence_trusted_keys_file is not None:
        try:
            app.state.evidence_trusted_keys = load_trusted_keys(
                settings.evidence_trusted_keys_file
            )
        except (OSError, ValueError):
            logger.warning("evidence_trusted_keys_unavailable")
            app.state.evidence_trusted_keys = TrustedKeyRegistry(())
    else:
        app.state.evidence_trusted_keys = default_trusted_key_registry()
    app.state.evidence_kms_signer = (
        KmsEvidenceSigner(settings.kms) if settings.kms is not None else None
    )
    app.include_router(health_router)
    app.include_router(auth_router, responses=problem_contract(401, 403, 404, 409, 422, 429))
    app.include_router(assets_router, responses=problem_contract(401, 403, 404, 409, 422))
    app.include_router(members_router, responses=problem_contract(401, 403, 404, 409, 422))
    app.include_router(
        scans_router, responses=problem_contract(401, 403, 404, 409, 422, 503)
    )
    app.include_router(
        inventory_router, responses=problem_contract(401, 403, 404, 409, 410, 422, 503)
    )
    app.include_router(
        cbom_versions_router, responses=problem_contract(401, 403, 404, 409, 410, 422, 500, 503)
    )
    app.include_router(tls_scans_router, responses=problem_contract(401, 403, 404, 409, 422, 500, 503))
    app.include_router(risk_router, responses=problem_contract(401, 403, 404, 409, 410, 422, 500, 503))
    app.include_router(readiness_router, responses=problem_contract(401, 403, 404, 409, 422, 500, 503))
    app.include_router(dashboard_router, responses=problem_contract(401, 403, 404, 409, 422, 500, 503))
    app.include_router(knowledge_router, responses=problem_contract(401, 409, 422, 500))
    app.include_router(agent_runs_router, responses=problem_contract(401, 403, 404, 409, 422, 500, 503))
    app.include_router(
        migration_plans_router, responses=problem_contract(401, 403, 404, 409, 422, 500, 503)
    )
    app.include_router(
        approvals_router, responses=problem_contract(401, 403, 404, 409, 422, 500, 503)
    )
    app.include_router(
        remediations_router, responses=problem_contract(401, 403, 404, 409, 410, 422, 500, 503)
    )
    app.include_router(
        evidence_router, responses=problem_contract(401, 403, 404, 409, 410, 422, 500, 503)
    )
    app.include_router(
        evaluations_router, responses=problem_contract(401, 403, 404, 409, 422, 500, 503)
    )
    app.include_router(
        observability_router, responses=problem_contract(401, 403, 404, 409, 422, 500, 503)
    )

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
        if request.url.path.startswith(f"{API_PREFIX}/") and request.url.path != app.openapi_url:
            response.headers["Cache-Control"] = "private, no-store"
        return response

    @app.exception_handler(AccessError)
    async def handle_access_error(request: Request, error: AccessError) -> Response:
        try:
            await run_in_threadpool(audit_denial, request, error)
        except SQLAlchemyError:
            logger.warning("audit_unavailable correlation_id=%s", request.state.correlation_id)
        headers = {"Retry-After": "60"} if error.status == 429 else None
        return problem_response(request, error.status, error.code, error.detail, headers)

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
