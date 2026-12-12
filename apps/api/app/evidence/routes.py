"""Protected signed evidence routes (sign, verify, list and detail)."""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from sqlalchemy.exc import OperationalError, TimeoutError

from app.access import AccessError
from app.contracts import API_PREFIX, Cursor
from app.evidence.contracts import EvidenceSubjectKind
from app.evidence.store import (
    SignArtifactCommand,
    SignedArtifactPage,
    SignedArtifactVerificationView,
    SignedArtifactView,
    VerifyArtifactCommand,
    list_signed_artifacts,
    read_signed_artifact,
    sign_artifact,
    verify_stored_artifact,
)
from app.evidence.trust import TrustedKeyRegistry
from app.integrations.kms_signer import KmsEvidenceSigner
from app.scans import CSRF_HEADER, ORIGIN_HEADER, SESSION_SECURITY, WORKSPACE_HEADER

router = APIRouter(prefix=API_PREFIX, tags=["Signed Evidence"])
READ_PARAMETERS = [WORKSPACE_HEADER]
WRITE_PARAMETERS = [WORKSPACE_HEADER, ORIGIN_HEADER, CSRF_HEADER]
LOCATION = {
    "Location": {
        "required": True,
        "schema": {"type": "string", "format": "uri-reference"},
    }
}


def _registry(request: Request) -> TrustedKeyRegistry:
    registry: TrustedKeyRegistry = request.app.state.evidence_trusted_keys
    return registry


def _kms_signer(request: Request) -> KmsEvidenceSigner | None:
    signer: KmsEvidenceSigner | None = getattr(
        request.app.state, "evidence_kms_signer", None
    )
    return signer


@contextmanager
def _service() -> Iterator[None]:
    try:
        yield
    except (OperationalError, TimeoutError):
        raise AccessError(
            503,
            "evidence_unavailable",
            "The signed evidence service is temporarily unavailable.",
        ) from None


@router.get(
    "/artifacts",
    operation_id="listSignedArtifacts",
    summary="List signed evidence artifacts in the active organization",
    openapi_extra={"security": SESSION_SECURITY, "parameters": READ_PARAMETERS},
)
def get_signed_artifacts(
    request: Request,
    application_id: UUID | None = None,
    subject_kind: EvidenceSubjectKind | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    cursor: Annotated[Cursor | None, Query()] = None,
) -> SignedArtifactPage:
    with _service():
        return list_signed_artifacts(
            request,
            application_id=application_id,
            subject_kind=subject_kind,
            limit=limit,
            cursor=cursor,
        )


@router.get(
    "/artifacts/{id}",
    operation_id="readSignedArtifact",
    summary="Read a signed evidence manifest and detached signature metadata",
    openapi_extra={"security": SESSION_SECURITY, "parameters": READ_PARAMETERS},
)
def get_signed_artifact(id: UUID, request: Request) -> SignedArtifactView:
    with _service():
        return read_signed_artifact(request, signed_artifact_id=id)


@router.post(
    "/artifacts/{id}/sign",
    operation_id="signArtifact",
    summary="Build a canonical evidence manifest for an exported object and sign it",
    status_code=201,
    responses={201: {"description": "Signed evidence manifest created.", "headers": LOCATION}},
    openapi_extra={"security": SESSION_SECURITY, "parameters": WRITE_PARAMETERS},
)
def post_sign_artifact(
    id: UUID,
    payload: SignArtifactCommand,
    request: Request,
    response: Response,
) -> SignedArtifactView:
    with _service():
        view = sign_artifact(
            request,
            object_id=id,
            command=payload,
            registry=_registry(request),
            kms_signer=_kms_signer(request),
        )
    response.headers["Location"] = f"{API_PREFIX}/artifacts/{view.id}"
    return view


@router.post(
    "/artifacts/{id}/verify",
    operation_id="verifySignedArtifact",
    summary="Verify a stored signed evidence manifest, artifacts and detached signature",
    openapi_extra={"security": SESSION_SECURITY, "parameters": WRITE_PARAMETERS},
)
def post_verify_artifact(
    id: UUID,
    payload: VerifyArtifactCommand,
    request: Request,
) -> SignedArtifactVerificationView:
    with _service():
        return verify_stored_artifact(
            request,
            signed_artifact_id=id,
            require_real=payload.require_real,
            registry=_registry(request),
            kms_signer=_kms_signer(request),
        )
