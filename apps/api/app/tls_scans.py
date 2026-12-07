"""Submit and read TLS jobs within an authorized workspace."""

from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Request, Response
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import AccessError, audit, not_found
from app.auth import Command
from app.contracts import API_PREFIX
from app.scans import (
    CSRF_HEADER,
    ORIGIN_HEADER,
    SESSION_SECURITY,
    WORKSPACE_HEADER,
    UtcTime,
    scan_access,
)
from app.tls_evidence import TLSEvidence, TLSProfile, valid_fixture_evidence
from app.tls_executor import TLSFailure
from app.tls_worker import TLSAttemptStatus

router = APIRouter(prefix=f"{API_PREFIX}/tls-scans", tags=["TLS scans"])


class TLSSubmission(Command):
    application_id: UUID
    endpoint_id: UUID
    authorization_id: UUID
    profile_id: TLSProfile


class TLSAttempt(Command):
    id: UUID
    status: TLSAttemptStatus
    started_at: UtcTime
    finished_at: UtcTime
    failure_code: TLSFailure | None
    evidence: TLSEvidence | None


class TLSJob(Command):
    id: UUID
    requested_by: UUID
    correlation_id: UUID
    scope: TLSSubmission
    status: TLSAttemptStatus | Literal["queued"]
    queued_at: UtcTime
    attempt: TLSAttempt | None


def tls_job(session: Session, organization: UUID, job_id: UUID, *, application_id: UUID | None = None) -> TLSJob:
    row = (
        session.execute(
            text("""
        SELECT job.id, job.requested_by, job.correlation_id, job.queued_at,
               scope.application_id, scope.endpoint_id, scope.authorization_id,
               scope.profile_id, scope.trust_bundle_id,
               attempt.id AS attempt_id, attempt.status, attempt.started_at,
               attempt.finished_at, attempt.failure_code, attempt.evidence
        FROM quantumguard.tls_jobs AS job
        JOIN quantumguard.tls_fixture_scopes AS scope
          ON (scope.organization_id, scope.id) = (job.organization_id, job.scope_id)
        LEFT JOIN quantumguard.tls_attempts AS attempt
          ON (attempt.organization_id, attempt.job_id) = (job.organization_id, job.id)
        WHERE job.organization_id = :org AND job.id = :job
          AND (CAST(:application_id AS uuid) IS NULL OR scope.application_id = :application_id)
    """),
            {"org": organization, "job": job_id, "application_id": application_id},
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise not_found()

    attempt = None
    if row["attempt_id"] is not None:
        if row["evidence"] is not None and not valid_fixture_evidence(
            row["evidence"],
            profile=row["profile_id"],
            trust_bundle=row["trust_bundle_id"],
        ):
            raise RuntimeError("Stored TLS evidence failed validation.")
        attempt = TLSAttempt(
            id=row["attempt_id"],
            status=row["status"],
            started_at=row["started_at"],
            finished_at=row["finished_at"],
            failure_code=row["failure_code"],
            evidence=row["evidence"],
        )
    return TLSJob(
        id=row["id"],
        requested_by=row["requested_by"],
        correlation_id=row["correlation_id"],
        queued_at=row["queued_at"],
        status=row["status"] or "queued",
        attempt=attempt,
        scope=TLSSubmission(
            application_id=row["application_id"],
            endpoint_id=row["endpoint_id"],
            authorization_id=row["authorization_id"],
            profile_id=row["profile_id"],
        ),
    )


@router.post(
    "",
    status_code=202,
    responses={202: {"headers": {"Location": {"schema": {"type": "string"}}}}},
    openapi_extra={
        "security": SESSION_SECURITY,
        "parameters": [WORKSPACE_HEADER, ORIGIN_HEADER, CSRF_HEADER],
    },
)
def submit_tls_scan(
    payload: TLSSubmission, request: Request, response: Response
) -> TLSJob:
    with scan_access(request) as (session, principal):
        keys = {**payload.model_dump(), "org": principal.organization_id}
        authorization = (
            session.execute(
                text("""
            SELECT grant_row.expires_at, grant_row.revoked_at, endpoint.host, endpoint.port
            FROM quantumguard.authorizations AS grant_row
            JOIN quantumguard.endpoints AS endpoint
              ON (endpoint.organization_id, endpoint.application_id, endpoint.id)
               = (grant_row.organization_id, grant_row.application_id, grant_row.endpoint_id)
            WHERE grant_row.organization_id = :org AND grant_row.id = :authorization_id
              AND grant_row.application_id = :application_id AND grant_row.endpoint_id = :endpoint_id
            FOR SHARE OF grant_row
        """),
                keys,
            )
            .mappings()
            .one_or_none()
        )
        if authorization is None:
            raise not_found()
        if authorization["revoked_at"] is not None or not session.scalar(
            text("SELECT clock_timestamp() < :expires"),
            {"expires": authorization["expires_at"]},
        ):
            raise AccessError(
                409, "authorization_inactive", "The authorization is no longer active."
            )

        scope_id = session.scalar(
            text("""
            SELECT id FROM quantumguard.tls_fixture_scopes
            WHERE organization_id = :org AND authorization_id = :authorization_id
              AND application_id = :application_id AND endpoint_id = :endpoint_id AND profile_id = :profile_id
              AND host = :host AND port = :port AND authorization_expires_at = :expires_at
        """),
            {**keys, **authorization},
        )
        if scope_id is None:
            raise AccessError(
                409,
                "tls_scope_unavailable",
                "An approved TLS fixture scope is required.",
            )

        job_id = uuid4()
        session.execute(
            text("""
            INSERT INTO quantumguard.tls_jobs (organization_id, id, scope_id, requested_by, correlation_id)
            VALUES (:org, :job, :scope, :requester, :correlation)
        """),
            {
                "org": principal.organization_id,
                "job": job_id,
                "scope": scope_id,
                "requester": principal.user_id,
                "correlation": UUID(request.state.correlation_id),
            },
        )
        audit(session, request, "tls_scan.requested", resource_id=job_id)
        response.headers["Location"] = f"{API_PREFIX}/tls-scans/{job_id}"
        return tls_job(session, principal.organization_id, job_id)


@router.get(
    "/{id}",
    openapi_extra={"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]},
)
def read_tls_scan(id: UUID, request: Request) -> TLSJob:
    with scan_access(request) as (session, principal):
        return tls_job(session, principal.organization_id, id)
