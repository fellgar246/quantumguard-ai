"""Expose guarded lab remediation, its rescan and the explicit reassessment."""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID

from fastapi import APIRouter, Request, Response
from sqlalchemy.exc import OperationalError, TimeoutError

from app.access import AccessError
from app.contracts import API_PREFIX
from app.migration_plans.safety import ValidationPolicy
from app.remediations.contracts import (
    RemediationCommand,
    RemediationPage,
    RemediationView,
)
from app.remediations.store import (
    execute_remediation,
    find_remediation,
    read_remediation,
    reassess_remediation,
    start_remediation,
)
from app.scans import CSRF_HEADER, ORIGIN_HEADER, SESSION_SECURITY, WORKSPACE_HEADER
from app.settings import Settings

router = APIRouter(prefix=API_PREFIX, tags=["Remediations"])
WRITE_PARAMETERS = [WORKSPACE_HEADER, ORIGIN_HEADER, CSRF_HEADER]
LOCATION = {
    "Location": {
        "required": True,
        "schema": {"type": "string", "format": "uri-reference"},
    }
}


def _policy(request: Request) -> ValidationPolicy | None:
    policy: ValidationPolicy | None = request.app.state.migration_plan_policy
    return policy


def _lab_root(request: Request) -> Path | None:
    settings: Settings = request.app.state.settings
    return settings.remediation_lab_root


@contextmanager
def _service() -> Iterator[None]:
    try:
        yield
    except (OperationalError, TimeoutError):
        raise AccessError(
            503,
            "remediation_unavailable",
            "The remediation service is temporarily unavailable.",
        ) from None


@router.post(
    "/remediations",
    operation_id="startRemediation",
    summary="Claim an approval and generate its reviewed lab patch",
    description=(
        "Returns 201 for a new remediation and 200 when the same operator replays the "
        "approval, which resumes an interrupted execution. No external system is written."
    ),
    status_code=201,
    responses={
        200: {
            "model": RemediationView,
            "description": "Existing remediation.",
            "headers": LOCATION,
        },
        201: {"description": "Claimed remediation.", "headers": LOCATION},
    },
    openapi_extra={"security": SESSION_SECURITY, "parameters": WRITE_PARAMETERS},
)
def post_remediation(
    payload: RemediationCommand, request: Request, response: Response
) -> RemediationView:
    with _service():
        started = start_remediation(
            request,
            approval_id=payload.approval_id,
            expected_binding=payload.binding_sha256,
            policy=_policy(request),
        )
        execute_remediation(
            request,
            remediation_id=started.remediation_id,
            policy=_policy(request),
            lab_root=_lab_root(request),
        )
        view = read_remediation(request, remediation_id=started.remediation_id)
    response.status_code = 201 if started.created else 200
    response.headers["Location"] = f"{API_PREFIX}/remediations/{view.id}"
    return view


@router.get(
    "/remediations",
    operation_id="findRemediation",
    summary="Find the remediation that claimed an approval",
    openapi_extra={"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]},
)
def get_remediations(approval_id: UUID, request: Request) -> RemediationPage:
    with _service():
        found = find_remediation(request, approval_id=approval_id)
    return RemediationPage(items=() if found is None else (found,))


@router.get(
    "/remediations/{id}",
    operation_id="readRemediation",
    summary="Read a remediation, its patch, check, rescan and reassessment",
    openapi_extra={"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]},
)
def get_remediation(id: UUID, request: Request) -> RemediationView:
    with _service():
        return read_remediation(request, remediation_id=id)


@router.post(
    "/remediations/{id}/reassessment",
    operation_id="reassessRemediation",
    summary="Publish the base and rescan CBOMs and record their comparison",
    openapi_extra={"security": SESSION_SECURITY, "parameters": WRITE_PARAMETERS},
)
def post_reassessment(id: UUID, request: Request) -> RemediationView:
    with _service():
        reassess_remediation(request, remediation_id=id)
        return read_remediation(request, remediation_id=id)
