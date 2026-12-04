"""Minimal unversioned process and dependency probes."""

import logging
from typing import Literal, cast

from fastapi import APIRouter, Request
from pydantic import BaseModel
from starlette.responses import JSONResponse

from app.database import Database
from app.problems import PROBLEM_MEDIA_TYPE, ProblemDetails, problem_response

router = APIRouter(prefix="/health", tags=["health"])
logger = logging.getLogger("quantumguard.health")


class LivenessStatus(BaseModel):
    status: Literal["live"] = "live"


class ReadinessStatus(BaseModel):
    status: Literal["ready"] = "ready"


@router.get("/live")
def liveness() -> LivenessStatus:
    return LivenessStatus()


@router.get(
    "/ready",
    response_model=ReadinessStatus,
    responses={
        503: {
            "description": "Database unavailable",
            "content": {
                PROBLEM_MEDIA_TYPE: {"schema": ProblemDetails.model_json_schema()}
            },
        }
    },
)
def readiness(request: Request) -> ReadinessStatus | JSONResponse:
    database = cast(Database, request.app.state.database)
    if database.is_ready():
        return ReadinessStatus()
    logger.warning(
        "database_unavailable correlation_id=%s", request.state.correlation_id
    )
    return problem_response(
        request, 503, "database_unavailable", "The database is unavailable."
    )
