"""Scoped read-only evaluation run routes (never executes on view)."""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request
from sqlalchemy.exc import OperationalError, TimeoutError

from app.access import AccessError
from app.contracts import API_PREFIX, Cursor
from app.evaluations.store import (
    EvaluationRunDetail,
    EvaluationRunPage,
    ProviderModeFilter,
    SplitFilter,
    list_evaluation_runs,
    read_evaluation_run,
)
from app.scans import SESSION_SECURITY, WORKSPACE_HEADER

router = APIRouter(prefix=API_PREFIX, tags=["Evaluations"])
READ_PARAMETERS = [WORKSPACE_HEADER]


@contextmanager
def _service() -> Iterator[None]:
    try:
        yield
    except (OperationalError, TimeoutError):
        raise AccessError(
            503,
            "evaluations_unavailable",
            "The evaluation service is temporarily unavailable.",
        ) from None


@router.get(
    "/evaluation-runs",
    operation_id="listEvaluationRuns",
    summary="List recorded evaluation runs in the active organization (read-only)",
    openapi_extra={"security": SESSION_SECURITY, "parameters": READ_PARAMETERS},
)
def get_evaluation_runs(
    request: Request,
    corpus_id: str | None = None,
    corpus_version: str | None = None,
    split_filter: SplitFilter | None = None,
    provider_mode: ProviderModeFilter | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    cursor: Annotated[Cursor | None, Query()] = None,
) -> EvaluationRunPage:
    with _service():
        return list_evaluation_runs(
            request,
            corpus_id=corpus_id,
            corpus_version=corpus_version,
            split_filter=split_filter,
            provider_mode=provider_mode,
            limit=limit,
            cursor=cursor,
        )


@router.get(
    "/evaluation-runs/{id}",
    operation_id="readEvaluationRun",
    summary="Read one recorded evaluation run report and per-case outcomes",
    openapi_extra={"security": SESSION_SECURITY, "parameters": READ_PARAMETERS},
)
def get_evaluation_run(id: UUID, request: Request) -> EvaluationRunDetail:
    with _service():
        return read_evaluation_run(request, run_id=id)
