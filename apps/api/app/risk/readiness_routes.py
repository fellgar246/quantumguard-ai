"""Read application readiness using the latest scoped assessment and retained evidence."""

import logging
from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Query, Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import AccessError
from app.assets import application_record
from app.contracts import (
    API_PREFIX,
    CursorQuery,
    decode_uuid_cursor,
    encode_uuid_cursor,
    invalid_cursor,
)
from app.risk.catalog import PolicyModel, Version
from app.risk.findings import Finding
from app.risk.priorities import (
    PRIORITY_VERSION,
    PrioritizedFinding,
    PriorityContext,
    prioritize_findings,
    priority_context,
)
from app.risk.readiness import Readiness
from app.risk.readiness_evidence import application_scope, measure_readiness
from app.risk.readiness_history import (
    ReadinessHistoryEntry,
    ReadinessHistoryPage,
    ReadinessMeasurement,
    compare_measurements,
)
from app.risk.readiness_portfolio import ReadinessPortfolio, read_readiness_portfolio
from app.risk.routes import READ, Assessment, assessment_record
from app.scanner_contract import Digest
from app.scans import (
    ScanEvidenceSource,
    UtcTime,
    read_scan_evidence_source,
    scan_access,
)

router = APIRouter(prefix=API_PREFIX, tags=["Application readiness"])
logger = logging.getLogger("uvicorn.error.quantumguard.risk")

InventoryState = Literal[
    "not_assessed", "scope_incomplete", "unavailable", "expired", "retained"
]


class ReadinessAssessment(PolicyModel):
    id: UUID
    created_at: UtcTime
    input_digest: Digest
    catalog_version: Version
    catalog_digest: Digest
    inventory_scan_id: UUID | None


class ApplicationReadiness(Readiness):
    application_id: UUID
    assessment: ReadinessAssessment | None
    inventory_state: InventoryState
    tls_fixture_endpoints: int
    priority_version: Version
    priority_context: PriorityContext
    prioritized_findings: tuple[PrioritizedFinding, ...]


def read_inventory(
    session: Session,
    organization_id: UUID,
    assessment: Assessment | None,
    repositories: int,
) -> tuple[ScanEvidenceSource | None, InventoryState]:
    if assessment is None or assessment.scan_id is None:
        return None, "not_assessed"
    if repositories != 1:
        return None, "scope_incomplete"
    try:
        source = read_scan_evidence_source(
            session,
            organization_id,
            assessment.scan_id,
            application_id=assessment.application_id,
            require_current_authorization=True,
        )
    except AccessError as error:
        if error.status == 410:
            return None, "expired"
        if error.status == 404:
            return None, "unavailable"
        raise
    if (
        source.snapshot != assessment.approved_snapshot
        or assessment.inventory_coverage is None
        or source.report.processed_manifest_digest
        != assessment.inventory_coverage.snapshot_id
    ):
        raise RuntimeError("The assessment inventory snapshot is inconsistent.")
    if not source.report.coverage.traversal_complete:
        return None, "scope_incomplete"
    return source, "retained"


def read_findings_for_readiness(
    session: Session, organization_id: UUID, assessment: Assessment | None
) -> list[Finding]:
    if assessment is None:
        return []
    documents = session.scalars(
        text("""
        SELECT finding::text FROM quantumguard.risk_findings
        WHERE organization_id = :org AND assessment_id = :id
        ORDER BY position
        """),
        {"org": organization_id, "id": assessment.id},
    ).all()
    if len(documents) != assessment.finding_count:
        raise RuntimeError("The assessment finding count is inconsistent.")
    return [Finding.model_validate_json(document) for document in documents]


def count_tls_fixtures(
    session: Session, organization_id: UUID, assessment: Assessment | None
) -> int:
    if assessment is None or not assessment.tls_sources:
        return 0
    return cast(
        int,
        session.execute(
            text("""
        SELECT count(DISTINCT scope.endpoint_id)
        FROM quantumguard.risk_assessments AS assessment
        CROSS JOIN LATERAL jsonb_to_recordset(assessment.tls_sources) AS link(tls_scan_id uuid, attempt_id uuid)
        JOIN quantumguard.tls_jobs AS job ON job.id = link.tls_scan_id
        JOIN quantumguard.tls_attempts AS attempt
            ON (attempt.organization_id, attempt.job_id, attempt.id) = (job.organization_id, job.id, link.attempt_id)
        JOIN quantumguard.tls_fixture_scopes AS scope
            ON (scope.organization_id, scope.id) = (job.organization_id, job.scope_id)
        JOIN quantumguard.authorizations AS grant_row
            ON (grant_row.organization_id, grant_row.application_id, grant_row.id, grant_row.endpoint_id)
             = (scope.organization_id, scope.application_id, scope.authorization_id, scope.endpoint_id)
        WHERE assessment.organization_id = :org AND assessment.id = :id
            AND job.organization_id = assessment.organization_id AND scope.application_id = assessment.application_id
            AND grant_row.revoked_at IS NULL AND grant_row.expires_at = scope.authorization_expires_at
            AND grant_row.expires_at > statement_timestamp()
            AND attempt.evidence ->> 'source' = 'fixture'
        """),
            {"org": organization_id, "id": assessment.id},
        ).scalar_one(),
    )


@router.get(
    "/applications/{application_id}/readiness",
    operation_id="readApplicationReadiness",
    summary="Read an application's readiness and critical findings",
    description=(
        "Requires an administrator or analyst in the active workspace. The latest application "
        "assessment supplies findings, including critical IDs when the score is unavailable. "
        "Prioritized findings include their original severity and versioned business context adjustments. "
        "Only currently authorized, retained evidence can contribute coverage. TLS fixtures "
        "are counted separately from operational TLS coverage. Scores and weighted coverage "
        "are in basis points (10,000 equals 100%)."
    ),
    openapi_extra=READ,
)
def read_application_readiness(
    application_id: UUID, request: Request
) -> ApplicationReadiness:
    with scan_access(request) as (session, principal):
        app = application_record(session, principal, application_id)
        organization_id = principal.organization_id
        scope = application_scope(session, organization_id, application_id)
        assessment_id = session.scalar(
            text("""
            SELECT id FROM quantumguard.risk_assessments
            WHERE organization_id = :org AND application_id = :app
            ORDER BY created_at DESC, id DESC LIMIT 1
            """),
            {"org": organization_id, "app": application_id},
        )
        assessment = (
            assessment_record(session, organization_id, assessment_id)
            if assessment_id is not None
            else None
        )
        findings = read_findings_for_readiness(session, organization_id, assessment)
        source, inventory_state = read_inventory(
            session, organization_id, assessment, len(scope.repositories)
        )
        result = measure_readiness(app, scope, source, findings)
        context = priority_context(
            app, assessment.assessed_on if assessment is not None else None
        )
        provenance = (
            ReadinessAssessment(
                id=assessment.id,
                created_at=assessment.created_at,
                input_digest=assessment.input_digest,
                catalog_version=assessment.policy.version,
                catalog_digest=assessment.policy.digest,
                inventory_scan_id=assessment.scan_id,
            )
            if assessment is not None
            else None
        )
        response = ApplicationReadiness(
            application_id=application_id,
            assessment=provenance,
            inventory_state=inventory_state,
            tls_fixture_endpoints=count_tls_fixtures(
                session, organization_id, assessment
            ),
            priority_version=PRIORITY_VERSION,
            priority_context=context,
            prioritized_findings=prioritize_findings(context, findings),
            **result.model_dump(mode="python", round_trip=True),
        )
    logger.info(
        "readiness.read correlation_id=%s formula_version=%s status=%s coverage_basis_points=%d reason=%s",
        request.state.correlation_id,
        response.formula_version,
        response.status,
        response.weighted_coverage_basis_points,
        response.insufficient_reason,
    )
    return response


@router.get(
    "/applications/{application_id}/readiness/history",
    operation_id="listApplicationReadinessHistory",
    summary="Read recorded application readiness with comparisons between adjacent assessments",
    description=(
        "Lists immutable measurement summaries in reverse chronological order. Each comparison "
        "uses the immediately older assessment, including across page boundaries. A score change "
        "is returned only when both scores have matching formulas, scope, coverage and risk policy. "
        "The critical finding count is included even when a measurement or comparison is unavailable."
    ),
    openapi_extra=READ,
)
def list_application_readiness_history(
    application_id: UUID,
    query: Annotated[CursorQuery, Query()],
    request: Request,
) -> ReadinessHistoryPage:
    with scan_access(request) as (session, principal):
        application_record(session, principal, application_id)
        key = f"readiness-history/{application_id}"
        position = None
        if query.cursor is not None:
            position = decode_uuid_cursor(query.cursor, principal, key)
            if position is None:
                raise invalid_cursor()
        rows = session.execute(
            text("""
            WITH page AS (
                SELECT assessment.id, assessment.created_at, assessment.readiness_measurement
                FROM quantumguard.risk_assessments AS assessment
                WHERE assessment.organization_id = :org AND assessment.application_id = :app
                    AND (CAST(:position AS uuid) IS NULL OR (assessment.created_at, assessment.id) < (
                        SELECT anchor.created_at, anchor.id FROM quantumguard.risk_assessments AS anchor
                        WHERE anchor.organization_id = :org AND anchor.application_id = :app AND anchor.id = :position
                    ))
                ORDER BY assessment.created_at DESC, assessment.id DESC LIMIT :limit
            )
            SELECT page.id, page.created_at, page.readiness_measurement::text AS measurement,
                CASE WHEN page.readiness_measurement IS NULL THEN (
                    SELECT count(*) FROM quantumguard.risk_findings AS finding
                    WHERE finding.organization_id = :org AND finding.assessment_id = page.id
                        AND finding.finding ->> 'disposition' = 'risk'
                        AND finding.finding ->> 'base_severity' = 'critical'
                ) END AS legacy_critical_count
            FROM page ORDER BY page.created_at DESC, page.id DESC
            """),
            {
                "org": principal.organization_id,
                "app": application_id,
                "position": position,
                "limit": query.limit + 1,
            },
        ).all()
        entries = []
        for row in rows:
            measurement = (
                ReadinessMeasurement.model_validate_json(row.measurement)
                if row.measurement is not None
                else None
            )
            entries.append(
                ReadinessHistoryEntry(
                    assessment_id=row.id,
                    assessed_at=row.created_at,
                    measurement=measurement,
                    critical_finding_count=measurement.critical_finding_count
                    if measurement is not None
                    else row.legacy_critical_count,
                )
            )
        return ReadinessHistoryPage(
            items=tuple(
                entry.model_copy(
                    update={
                        "comparison": compare_measurements(entry, entries[index + 1])
                    }
                )
                if index + 1 < len(entries)
                else entry
                for index, entry in enumerate(entries[: query.limit])
            ),
            next_cursor=encode_uuid_cursor(
                entries[query.limit - 1].assessment_id, principal, key
            )
            if len(entries) > query.limit
            else None,
        )


@router.get(
    "/readiness/portfolio",
    operation_id="readReadinessPortfolio",
    summary="Read a workspace's latest recorded readiness",
    description=(
        "Requires an administrator or analyst in the active workspace. The score gives equal weight "
        "to each registered application's latest recorded score. The workspace score requires a "
        "score for every application under the current formula and the same risk policy. "
        "Application denominators and critical finding counts are available in every result."
    ),
    openapi_extra=READ,
)
def read_workspace_portfolio(request: Request) -> ReadinessPortfolio:
    with scan_access(request) as (session, principal):
        return read_readiness_portfolio(session, principal.organization_id)
