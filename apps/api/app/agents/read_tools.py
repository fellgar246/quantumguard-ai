"""Read references to authorized application evidence."""

from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import AccessError, Principal, not_found
from app.agents.boundary import VerifiedReadAccess, read_target
from app.agents.compatibility import read_compatibility
from app.agents.contracts import (
    ApplicationCall,
    ApplicationEvidence,
    ApplicationScope,
    AvailableRead,
    CompatibilityCall,
    FindingsCall,
    FindingsEvidence,
    InventoryCall,
    InventoryEvidence,
    MissingReason,
    ResourceKind,
    ResourceScope,
    SearchCall,
    SearchEvidence,
    TLSCall,
    TLSEvidenceReference,
    ToolCall,
    ToolName,
    ToolResult,
    UnavailableRead,
)
from app.assets import application_record
from app.inventory import read_inventory
from app.knowledge.retrieval import search_knowledge_in_session
from app.tls_scans import tls_job

CONNECTED_TOOLS: tuple[ToolName, ...] = (
    "get_application_context",
    "get_crypto_inventory",
    "get_risk_findings",
    "get_tls_scan_results",
    "search_security_documents",
    "check_library_compatibility",
)


def resolve_read_scope(
    session: Session, scope: ApplicationScope, kind: ResourceKind, resource_id: UUID
) -> ResourceScope | None:
    match kind:
        case "scan":
            statement = text("""
                SELECT 1 FROM quantumguard.scan_jobs
                WHERE organization_id = :org AND application_id = :app AND id = :id
            """)
        case "assessment":
            statement = text("""
                SELECT 1 FROM quantumguard.risk_assessments
                WHERE organization_id = :org AND application_id = :app AND id = :id
            """)
        case "tls_scan":
            statement = text("""
                SELECT 1 FROM quantumguard.tls_jobs AS job
                JOIN quantumguard.tls_fixture_scopes AS scope
                  ON (scope.organization_id, scope.id) = (job.organization_id, job.scope_id)
                WHERE job.organization_id = :org AND scope.application_id = :app AND job.id = :id
            """)
    owned = session.scalar(
        statement,
        {
            "org": scope.organization_id,
            "app": scope.application_id,
            "id": resource_id,
        },
    )
    return (
        ResourceScope(application=scope, kind=kind, resource_id=resource_id)
        if owned
        else None
    )


def read_evidence(
    session: Session,
    principal: Principal,
    scope: ApplicationScope,
    call: ToolCall,
) -> tuple[ToolResult, VerifiedReadAccess]:
    try:
        result = _read_scoped_evidence(session, principal, scope, call)
    except AccessError as error:
        if error.code != "not_found":
            raise
        # The scoped query independently checks ownership when reading the result.
        return _unavailable(scope, "missing_evidence"), VerifiedReadAccess(
            principal, None
        )
    target = read_target(call)
    resource = (
        ResourceScope(application=scope, kind=target[0], resource_id=target[1])
        if target is not None
        else None
    )
    return result, VerifiedReadAccess(principal, scope, resource)


def _read_scoped_evidence(
    session: Session, principal: Principal, scope: ApplicationScope, call: ToolCall
) -> ToolResult:
    match call:
        case ApplicationCall():
            application = application_record(session, principal, scope.application_id)
            return AvailableRead(
                status="available",
                scope=scope,
                evidence=ApplicationEvidence(
                    name=call.name, criticality=application.criticality
                ),
            )
        case InventoryCall():
            return _inventory_evidence(session, scope, call)
        case FindingsCall():
            return _finding_evidence(session, scope, call)
        case TLSCall():
            return _tls_evidence(session, scope, call)
        case SearchCall():
            return _search_evidence(session, scope, call)
        case CompatibilityCall():
            evidence = read_compatibility(session, call)
            if evidence is None:
                return _unavailable(scope, "compatibility_unknown")
            return AvailableRead(status="available", scope=scope, evidence=evidence)


def _unavailable(scope: ApplicationScope, reason: MissingReason) -> UnavailableRead:
    return UnavailableRead(status="unavailable", scope=scope, reason=reason)


def _inventory_evidence(
    session: Session, scope: ApplicationScope, call: InventoryCall
) -> ToolResult:
    try:
        page = read_inventory(
            session,
            organization_id=scope.organization_id,
            application_id=scope.application_id,
            scan_id=call.scan_id,
            asset_type=call.asset_type,
            limit=call.limit,
        )
    except AccessError as error:
        if error.code == "evidence_expired":
            return _unavailable(scope, "evidence_expired")
        if error.code == "evidence_unavailable":
            return _unavailable(scope, "missing_evidence")
        raise
    if not page.items:
        return _unavailable(scope, "missing_evidence")
    return AvailableRead(
        status="available",
        scope=scope,
        evidence=InventoryEvidence(
            name=call.name,
            scan_id=call.scan_id,
            snapshot=page.snapshot,
            coverage=page.scan_status,
            asset_type=call.asset_type,
            asset_ids=tuple(item.asset_id for item in page.items),
            has_more=page.has_more,
        ),
    )


def _finding_evidence(
    session: Session, scope: ApplicationScope, call: FindingsCall
) -> ToolResult:
    lookahead = call.limit + 1
    row = (
        session.execute(
            text("""
            SELECT assessment.finding_count, ARRAY(
                SELECT finding.id FROM quantumguard.risk_findings AS finding
                WHERE (finding.organization_id, finding.assessment_id) = (assessment.organization_id, assessment.id)
                  AND finding.position <= :lookahead
                ORDER BY finding.position
            ) AS finding_ids
            FROM quantumguard.risk_assessments AS assessment
            WHERE assessment.organization_id = :org AND assessment.application_id = :app AND assessment.id = :id
        """),
            {
                "org": scope.organization_id,
                "app": scope.application_id,
                "id": call.assessment_id,
                "lookahead": lookahead,
            },
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise not_found()
    finding_ids = row["finding_ids"]
    if len(finding_ids) != min(row["finding_count"], lookahead):
        return _unavailable(scope, "missing_evidence")
    return AvailableRead(
        status="available",
        scope=scope,
        evidence=FindingsEvidence(
            name=call.name,
            assessment_id=call.assessment_id,
            finding_ids=tuple(finding_ids[: call.limit]),
            has_more=len(finding_ids) > call.limit,
        ),
    )


def _tls_evidence(
    session: Session, scope: ApplicationScope, call: TLSCall
) -> ToolResult:
    job = tls_job(
        session,
        scope.organization_id,
        call.tls_scan_id,
        application_id=scope.application_id,
    )
    if job.attempt is None or job.attempt.evidence is None:
        return _unavailable(scope, "missing_evidence")
    return AvailableRead(
        status="available",
        scope=scope,
        evidence=TLSEvidenceReference(
            name=call.name,
            tls_scan_id=job.id,
            attempt_id=job.attempt.id,
        ),
    )


def _search_evidence(
    session: Session, scope: ApplicationScope, call: SearchCall
) -> ToolResult:
    result = search_knowledge_in_session(session, call)
    if result.status == "unavailable":
        return _unavailable(scope, "upstream_unavailable")
    if result.status == "no_evidence":
        return _unavailable(scope, "missing_evidence")
    return AvailableRead(
        status="available",
        scope=scope,
        evidence=SearchEvidence(
            name=call.name,
            index_id=result.index.index_id,
            corpus_sha256=result.index.corpus_sha256,
            citations=result.citations,
        ),
    )
