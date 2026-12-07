"""Protected scan submission, lifecycle and evidence endpoints."""

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request, Response
from pydantic import AfterValidator, AwareDatetime, BaseModel, Field, WithJsonSchema
from sqlalchemy import RowMapping, text
from sqlalchemy.exc import OperationalError, TimeoutError
from sqlalchemy.orm import Session

from app.access import AccessError, Principal, audit, authorized, not_found
from app.assets import application_record
from app.auth import Command
from app.cbom import CBOM_MEDIA_TYPE, MAPPING_VERSION, CBOMCoverage, render_cbom
from app.cbom.validation import SPEC_VERSION, InvalidCBOM
from app.contracts import (
    API_PREFIX,
    Cursor,
    CursorQuery,
    Snapshot,
    decode_text_cursor,
    decode_uuid_cursor,
    encode_text_cursor,
    encode_uuid_cursor,
    invalid_cursor,
)
from app.problems import problem_contract
from app.scan_jobs import enqueue_scan
from app.scanner_contract import (
    FORMAT_NAMES,
    Count,
    Coverage,
    Digest,
    DiscoveryEvidence,
    DiscoveryWarning,
    FormatCoverage,
)

router = APIRouter(prefix=f"{API_PREFIX}/scans", tags=["Scans"])
cbom_logger = logging.getLogger("uvicorn.error.quantumguard.cbom")
SCAN_SECURITY_SCHEMES = {
    "LocalSession": {"type": "apiKey", "in": "cookie", "name": "qg_session_local"},
    "SecureSession": {"type": "apiKey", "in": "cookie", "name": "__Host-qg_session"},
}
SESSION_SECURITY: list[dict[str, list[str]]] = [
    {"LocalSession": []},
    {"SecureSession": []},
]
WORKSPACE_HEADER = {
    "name": "X-QG-Workspace",
    "in": "header",
    "required": True,
    "schema": {"type": "string", "format": "uuid"},
}
ORIGIN_HEADER = {
    "name": "Origin",
    "in": "header",
    "required": True,
    "schema": {"type": "string", "format": "uri"},
}
CSRF_HEADER = {
    "name": "X-QG-CSRF",
    "in": "header",
    "required": True,
    "schema": {"type": "string", "minLength": 1},
}


def as_utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


UtcTime = Annotated[
    AwareDatetime,
    AfterValidator(as_utc),
    WithJsonSchema({"type": "string", "format": "date-time", "pattern": "Z$"}),
]
ScanStatus = Literal["queued", "running", "completed", "partial", "failed", "cancelled"]
PublishedScanStatus = Literal["completed", "partial"]
FailureCode = Literal[
    "authorization_inactive",
    "requester_not_permitted",
    "snapshot_unavailable",
    "snapshot_mismatch",
    "scanner_rejected",
    "scanner_failed",
    "invalid_report",
    "runner_unavailable",
    "runner_interrupted",
    "lease_expired",
    "attempts_exhausted",
]


class ScanRequest(Command):
    authorization_id: UUID


class ScanScope(Command):
    authorization_id: UUID
    application_id: UUID
    repository_id: UUID
    snapshot: Snapshot
    authorization_expires_at: UtcTime


class Attempt(Command):
    id: UUID
    number: Annotated[int, Field(ge=1, le=3)]
    status: Literal[
        "running", "completed", "partial", "failed", "lease_expired", "cancelled"
    ]
    claimed_at: UtcTime
    finished_at: UtcTime | None
    failure_code: FailureCode | None


class ScanReportSummary(Command):
    schema_version: Literal["1.3"]
    scanner_version: Annotated[str, Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")]
    input_manifest_digest: Digest
    processed_manifest_digest: Digest
    config_hash: Digest
    registry_version: Annotated[str, Field(pattern=r"^1\.[0-9]+\.[0-9]+$")]
    registry_digest: Digest
    started_at: UtcTime
    duration_ms: Count
    coverage: Coverage
    language_coverage: Annotated[
        list[FormatCoverage],
        Field(min_length=len(FORMAT_NAMES), max_length=len(FORMAT_NAMES)),
    ]
    warnings: Annotated[list[DiscoveryWarning], Field(max_length=32)]
    evidence_count: Annotated[int, Field(ge=0, le=4096)]


@dataclass(frozen=True)
class ScanEvidenceSource:
    application_id: UUID
    repository_id: UUID
    snapshot: str
    status: PublishedScanStatus
    finished_at: datetime
    report: ScanReportSummary
    observations: list[str]
    authorization_active: bool

    def render(self) -> bytes:
        return render_cbom(
            self.application_id,
            self.snapshot,
            (DiscoveryEvidence.model_validate_json(observation) for observation in self.observations),
            scan_coverage=CBOMCoverage(self.report.coverage, self.report.language_coverage, self.report.warnings),
        )


class ScanSummary(BaseModel):
    id: UUID
    requested_by: UUID
    correlation_id: UUID
    scope: ScanScope
    status: ScanStatus
    queued_at: UtcTime
    started_at: UtcTime | None
    finished_at: UtcTime | None
    cancel_requested_at: UtcTime | None
    failure_code: FailureCode | None
    evidence_status: Literal["unavailable", "available", "expired"]
    evidence_expires_at: UtcTime | None


class Scan(ScanSummary):
    attempts: Annotated[list[Attempt], Field(max_length=3)]
    report: ScanReportSummary | None


class ScanHistoryQuery(CursorQuery):
    application_id: UUID | None = None
    status: ScanStatus | None = None


class ScanPage(Command):
    items: Annotated[list[ScanSummary], Field(max_length=100)]
    next_cursor: Cursor | None


class EvidenceQuery(CursorQuery):
    asset_id: Digest | None = None


class EvidenceItem(Command):
    id: UUID
    observation: DiscoveryEvidence


class EvidencePage(Command):
    items: Annotated[list[EvidenceItem], Field(max_length=100)]
    next_cursor: Cursor | None


@contextmanager
def scan_access(request: Request) -> Iterator[tuple[Session, Principal]]:
    try:
        with authorized(request) as (session, principal):
            if principal.role not in {"admin", "analyst"}:
                raise AccessError(
                    403,
                    "role_denied",
                    "This action requires an administrator or analyst.",
                )
            yield session, principal
    except (OperationalError, TimeoutError):
        raise AccessError(
            503,
            "scan_service_unavailable",
            "The scan service is temporarily unavailable.",
        ) from None


def scan_scope(row: RowMapping) -> ScanScope:
    return ScanScope(
        authorization_id=row["authorization_id"],
        application_id=row["application_id"],
        repository_id=row["repository_id"],
        snapshot=row["snapshot"],
        authorization_expires_at=row["authorization_expires_at"],
    )


def require_readable_evidence(row: RowMapping | None) -> PublishedScanStatus:
    if row is None:
        raise not_found()
    if row["status"] not in {"completed", "partial"}:
        raise AccessError(
            409, "evidence_unavailable", "This scan has no published evidence."
        )
    if row["expired"]:
        raise AccessError(
            410, "evidence_expired", "The evidence retention period has ended."
        )
    if not row["retained"]:
        raise RuntimeError("The published evidence is unavailable.")
    return cast(PublishedScanStatus, row["status"])


def scan_report_summary(row: RowMapping) -> ScanReportSummary:
    if row["summary"] is None:
        raise RuntimeError("The published report summary is unavailable.")
    return ScanReportSummary.model_validate(
        {
            **row["summary"],
            "input_manifest_digest": row["input_manifest_digest"],
            "processed_manifest_digest": row["processed_manifest_digest"],
            "evidence_count": row["evidence_count"],
        }
    )


def scan_record(session: Session, organization_id: UUID, scan_id: UUID) -> Scan:
    # Read the job, attempts and report summary in one database snapshot.
    row = (
        session.execute(
            text("""
        SELECT job.id, job.requested_by, job.correlation_id, job.authorization_id, job.application_id,
            job.repository_id, job.snapshot, job.authorization_expires_at, job.status, job.queued_at,
            job.started_at, job.finished_at, job.cancel_requested_at, job.failure_code,
            run.evidence_expires_at,
            CASE WHEN run.evidence_expires_at IS NULL THEN 'unavailable'
                 WHEN run.evidence_expires_at <= statement_timestamp() THEN 'expired'
                 ELSE 'available' END AS evidence_status,
            stored.summary, stored.input_manifest_digest, stored.processed_manifest_digest, stored.evidence_count,
            COALESCE((
                SELECT jsonb_agg(jsonb_build_object(
                    'id', attempt.id, 'number', attempt.number, 'status', attempt.status,
                    'claimed_at', attempt.claimed_at, 'finished_at', attempt.finished_at,
                    'failure_code', attempt.failure_code
                ) ORDER BY attempt.number)
                FROM quantumguard.scan_attempts AS attempt
                WHERE (attempt.organization_id, attempt.scan_id) = (job.organization_id, job.id)
            ), '[]'::jsonb) AS attempts
        FROM quantumguard.scan_jobs AS job
        LEFT JOIN quantumguard.scan_runs AS run
            ON (run.organization_id, run.scan_id) = (job.organization_id, job.id)
        LEFT JOIN quantumguard.scan_reports AS stored
            ON (stored.organization_id, stored.scan_id) = (job.organization_id, job.id)
            AND run.evidence_expires_at > statement_timestamp()
        WHERE job.organization_id = :organization_id AND job.id = :scan_id
    """),
            {"organization_id": organization_id, "scan_id": scan_id},
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise not_found()
    report = scan_report_summary(row) if row["evidence_status"] == "available" else None
    return Scan.model_validate({**row, "scope": scan_scope(row), "report": report})


def history_position(
    cursor: str | None, principal: Principal, key: str
) -> tuple[datetime | None, UUID | None]:
    if cursor is None:
        return None, None
    position = decode_text_cursor(cursor, principal, key)
    if position is not None:
        try:
            queued_at, scan_id = position.split("/")
            return datetime.fromisoformat(queued_at), UUID(scan_id)
        except ValueError:
            pass
    raise invalid_cursor()


@router.get(
    "",
    operation_id="listScans",
    summary="List scan history in the active organization",
    openapi_extra={"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]},
)
def list_scans(
    request: Request, query: Annotated[ScanHistoryQuery, Query()]
) -> ScanPage:
    """List newest scans first, using scan ID to break ties in queue time."""
    with scan_access(request) as (session, principal):
        key = (
            f"{API_PREFIX}/scans?application_id={query.application_id or ''}"
            f"&status={query.status or ''}"
        )
        queued_at, scan_id = history_position(query.cursor, principal, key)
        if query.application_id is not None:
            application_record(session, principal, query.application_id)
        rows = (
            session.execute(
                text("""
            SELECT job.id, job.requested_by, job.correlation_id, job.authorization_id, job.application_id,
                job.repository_id, job.snapshot, job.authorization_expires_at, job.status, job.queued_at,
                job.started_at, job.finished_at, job.cancel_requested_at, job.failure_code,
                run.evidence_expires_at,
                CASE WHEN run.evidence_expires_at IS NULL THEN 'unavailable'
                     WHEN run.evidence_expires_at <= statement_timestamp() THEN 'expired'
                     ELSE 'available' END AS evidence_status
            FROM quantumguard.scan_jobs AS job
            LEFT JOIN quantumguard.scan_runs AS run
                ON (run.organization_id, run.scan_id) = (job.organization_id, job.id)
            WHERE job.organization_id = :organization_id
                AND (CAST(:application_id AS uuid) IS NULL OR job.application_id = :application_id)
                AND (CAST(:status AS text) IS NULL OR job.status = :status)
                AND (CAST(:queued_at AS timestamptz) IS NULL OR (job.queued_at, job.id) < (:queued_at, :scan_id))
            ORDER BY job.queued_at DESC, job.id DESC
            LIMIT :limit
        """),
                {
                    "organization_id": principal.organization_id,
                    "application_id": query.application_id,
                    "status": query.status,
                    "queued_at": queued_at,
                    "scan_id": scan_id,
                    "limit": query.limit + 1,
                },
            )
            .mappings()
            .all()
        )
        items = [
            ScanSummary.model_validate({**row, "scope": scan_scope(row)})
            for row in rows[: query.limit]
        ]
        next_cursor = None
        if len(rows) > query.limit:
            last = items[-1]
            next_cursor = encode_text_cursor(
                f"{last.queued_at.isoformat()}/{last.id}", principal, key
            )
        return ScanPage(items=items, next_cursor=next_cursor)


@router.post(
    "",
    status_code=202,
    operation_id="createScan",
    summary="Enqueue an authorized repository scan",
    responses={
        202: {
            "description": "Scan accepted or idempotently reconciled.",
            "headers": {
                "Location": {
                    "required": True,
                    "schema": {"type": "string", "format": "uri-reference"},
                }
            },
        }
    },
    openapi_extra={
        "security": SESSION_SECURITY,
        "parameters": [WORKSPACE_HEADER, ORIGIN_HEADER, CSRF_HEADER],
    },
)
def create_scan(
    payload: ScanRequest,
    request: Request,
    response: Response,
    idempotency_key: Annotated[
        str,
        Header(
            alias="Idempotency-Key",
            min_length=1,
            max_length=128,
            pattern=r"^[A-Za-z0-9._~-]+$",
        ),
    ],
) -> Scan:
    """A matching replay returns the original ID and the current scan state."""
    with scan_access(request) as (session, principal):
        if request.headers.getlist("idempotency-key") != [idempotency_key]:
            raise AccessError(
                422, "validation_error", "Supply a single valid idempotency key."
            )
        submission = enqueue_scan(
            session,
            principal,
            authorization_id=payload.authorization_id,
            idempotency_key=idempotency_key,
            correlation_id=UUID(request.state.correlation_id),
        )
        if submission.created:
            audit(session, request, "scan.requested", resource_id=submission.scan_id)
        record = scan_record(session, principal.organization_id, submission.scan_id)
    response.headers["Location"] = f"{API_PREFIX}/scans/{record.id}"
    return record


@router.get(
    "/{scan_id}",
    operation_id="getScan",
    summary="Read scan status, attempts and report summary",
    openapi_extra={"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]},
)
def get_scan(scan_id: UUID, request: Request) -> Scan:
    with scan_access(request) as (session, principal):
        return scan_record(session, principal.organization_id, scan_id)


def read_scan_evidence_source(
    session: Session, organization_id: UUID, scan_id: UUID, *, application_id: UUID | None = None,
    require_current_authorization: bool = False,
) -> ScanEvidenceSource:
    # Read scope, retention, summary and observations in one database snapshot.
    row = (
        session.execute(
            text("""
                SELECT job.application_id, job.repository_id, job.snapshot, job.status, job.finished_at,
                    run.evidence_expires_at <= statement_timestamp() AS expired,
                    current_grant.active AS authorization_active,
                    stored.scan_id IS NOT NULL AS retained, stored.summary, stored.evidence_count,
                    stored.input_manifest_digest, stored.processed_manifest_digest,
                    ARRAY(
                        SELECT evidence.observation::text
                        FROM quantumguard.scan_evidence AS evidence
                        WHERE (evidence.organization_id, evidence.scan_id) = (stored.organization_id, stored.scan_id)
                    ) AS observations
                FROM quantumguard.scan_jobs AS job
                LEFT JOIN quantumguard.scan_runs AS run
                    ON (run.organization_id, run.scan_id) = (job.organization_id, job.id)
                LEFT JOIN quantumguard.scan_reports AS stored
                    ON (stored.organization_id, stored.scan_id) = (job.organization_id, job.id)
                    AND run.evidence_expires_at > statement_timestamp()
                CROSS JOIN LATERAL (SELECT EXISTS (
                    SELECT 1 FROM quantumguard.authorizations AS grant_row
                    WHERE (grant_row.organization_id, grant_row.application_id, grant_row.id)
                        = (job.organization_id, job.application_id, job.authorization_id)
                        AND grant_row.repository_id = job.repository_id
                        AND grant_row.snapshot = job.snapshot
                        AND grant_row.expires_at = job.authorization_expires_at
                        AND grant_row.revoked_at IS NULL
                        AND grant_row.expires_at > statement_timestamp()
                ) AS active) AS current_grant
                WHERE job.organization_id = :organization_id AND job.id = :scan_id
                    AND (CAST(:application_id AS uuid) IS NULL OR job.application_id = :application_id)
                    AND (NOT :require_current_authorization OR current_grant.active)
                """),
            {
                "organization_id": organization_id, "scan_id": scan_id,
                "application_id": application_id,
                "require_current_authorization": require_current_authorization,
            },
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise not_found()
    status = require_readable_evidence(row)
    report = scan_report_summary(row)
    if (
        report.evidence_count != len(row["observations"])
        or report.coverage.traversal_complete != (status == "completed")
    ):
        raise RuntimeError("The published scan evidence is inconsistent.")
    return ScanEvidenceSource(
        row["application_id"], row["repository_id"], row["snapshot"], status, row["finished_at"],
        report, row["observations"], row["authorization_active"],
    )


@router.get(
    "/{scan_id}/cbom",
    operation_id="downloadScanCBOM",
    summary="Download the validated CycloneDX CBOM for a completed or partial scan",
    description=(
        "Requires an administrator or analyst in the active workspace. "
        "The CBOM metadata properties include `quantumguard:scanStatus` and "
        "`quantumguard:coverage`. The latter contains JSON with `coverage`, "
        "`language_coverage`, and `warnings` from the retained report. "
        "Evidence expiry makes the download unavailable, including after purge."
    ),
    response_class=Response,
    responses={
        200: {
            "description": "CycloneDX 1.7 JSON attachment with scan status and reported coverage.",
            "content": {CBOM_MEDIA_TYPE: {"schema": {"type": "object"}}},
            "headers": {"Content-Disposition": {"schema": {"type": "string"}}},
        },
        **problem_contract(410, 500),
    },
    openapi_extra={"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]},
)
def download_scan_cbom(scan_id: UUID, request: Request) -> Response:
    with scan_access(request) as (session, principal):
        source = read_scan_evidence_source(session, principal.organization_id, scan_id)
    correlation_id = request.state.correlation_id
    try:
        content = source.render()
    except InvalidCBOM:
        cbom_logger.warning(
            "cbom_validation_failed schema_version=%s mapping_version=%s correlation_id=%s",
            SPEC_VERSION, MAPPING_VERSION, correlation_id,
        )
        raise
    cbom_logger.info(
        "cbom_validated schema_version=%s mapping_version=%s artifact_bytes=%d correlation_id=%s",
        SPEC_VERSION, MAPPING_VERSION, len(content), correlation_id,
    )
    return Response(
        content,
        media_type=CBOM_MEDIA_TYPE,
        headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}.cbom.json"'},
    )


@router.get(
    "/{scan_id}/evidence",
    operation_id="listScanEvidence",
    summary="Read redacted evidence for a completed or partial scan",
    responses=problem_contract(410),
    openapi_extra={"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]},
)
def list_scan_evidence(
    scan_id: UUID, request: Request, query: Annotated[EvidenceQuery, Query()]
) -> EvidencePage:
    """Page by persisted observation ID within the scan and optional asset filter."""
    with scan_access(request) as (session, principal):
        key = f"{API_PREFIX}/scans/{scan_id}/evidence?asset_id={query.asset_id or ''}"
        position = (
            decode_uuid_cursor(query.cursor, principal, key)
            if query.cursor is not None
            else UUID(int=0)
        )
        # Check visibility, expiry and the bounded page in the same database snapshot.
        rows = (
            session.execute(
                text("""
                SELECT job.status, run.evidence_expires_at <= statement_timestamp() AS expired,
                    stored.scan_id IS NOT NULL AS retained, page.id, page.observation
                FROM quantumguard.scan_jobs AS job
                LEFT JOIN quantumguard.scan_runs AS run
                    ON (run.organization_id, run.scan_id) = (job.organization_id, job.id)
                LEFT JOIN quantumguard.scan_reports AS stored
                    ON (stored.organization_id, stored.scan_id) = (job.organization_id, job.id)
                    AND run.evidence_expires_at > statement_timestamp()
                LEFT JOIN LATERAL (
                    SELECT evidence.id, evidence.observation::text AS observation
                    FROM quantumguard.scan_evidence AS evidence
                    WHERE (evidence.organization_id, evidence.scan_id) = (job.organization_id, job.id)
                        AND stored.scan_id IS NOT NULL AND evidence.id > CAST(:position AS uuid)
                        AND (CAST(:asset_id AS text) IS NULL OR evidence.asset_id = :asset_id)
                    ORDER BY evidence.id
                    LIMIT :limit
                ) AS page ON true
                WHERE job.organization_id = :organization_id AND job.id = :scan_id
                ORDER BY page.id
            """),
                {
                    "organization_id": principal.organization_id,
                    "scan_id": scan_id,
                    "position": position,
                    "asset_id": query.asset_id,
                    "limit": query.limit + 1,
                },
            )
            .mappings()
            .all()
        )
        require_readable_evidence(rows[0] if rows else None)
        if position is None:
            raise invalid_cursor()
        items = [
            EvidenceItem(
                id=row["id"],
                observation=DiscoveryEvidence.model_validate_json(row["observation"]),
            )
            for row in rows[: query.limit]
            if row["id"] is not None
        ]
        next_cursor = (
            encode_uuid_cursor(items[-1].id, principal, key)
            if len(rows) > query.limit
            else None
        )
        return EvidencePage(items=items, next_cursor=next_cursor)


@router.post(
    "/{scan_id}/cancel",
    operation_id="cancelScan",
    summary="Request cancellation of an eligible scan",
    responses={
        202: {
            "model": Scan,
            "description": "Cancellation accepted. Poll scan status to confirm the outcome.",
        }
    },
    openapi_extra={
        "security": SESSION_SECURITY,
        "parameters": [WORKSPACE_HEADER, ORIGIN_HEADER, CSRF_HEADER],
    },
)
def cancel_scan(scan_id: UUID, request: Request, response: Response) -> Scan:
    """Cancel a queued scan immediately or request a stop for its running attempt."""
    with scan_access(request) as (session, principal):
        session.execute(text("SET LOCAL lock_timeout = '3s'"))
        result, changed = session.execute(
            text("SELECT * FROM quantumguard.request_scan_cancellation(:scan_id)"),
            {"scan_id": scan_id},
        ).one()
        if result == "not_found":
            raise not_found()
        if result == "forbidden":
            raise AccessError(403, "role_denied", "You cannot cancel this scan.")
        if result == "terminal":
            raise AccessError(409, "scan_terminal", "This scan has already finished.")
        if changed:
            audit(session, request, "scan.cancel_requested", resource_id=scan_id)
        record = scan_record(session, principal.organization_id, scan_id)
    response.status_code = 202 if result == "running" else 200
    return record
