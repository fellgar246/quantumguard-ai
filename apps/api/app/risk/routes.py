"""Protected activation, assessment creation and finding reads."""

import json
import logging
from datetime import date, datetime
from time import perf_counter
from typing import Annotated, Self, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Query, Request, Response
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import RowMapping, text
from sqlalchemy.orm import Session

from app.access import AccessError, audit, not_found
from app.assets import application_record
from app.auth import Command
from app.contracts import (
    API_PREFIX,
    CursorQuery,
    Snapshot,
    decode_text_cursor,
    encode_text_cursor,
    invalid_cursor,
)
from app.risk.catalog import (
    Disposition,
    RiskCategory,
    RuleID,
    Severity,
    Version,
    canonical_json,
)
from app.risk.evaluation import (
    FindingLimitExceeded,
    InventoryCoverage,
    InventoryInput,
    TLSInput,
    evaluate,
)
from app.risk.findings import Finding
from app.risk.policy_store import active_policy, checked_catalog
from app.risk.readiness_evidence import application_scope, measure_readiness
from app.risk.readiness_history import capture_measurement
from app.scanner_contract import Digest, ScannerReportV13
from app.scans import (
    CSRF_HEADER,
    ORIGIN_HEADER,
    SESSION_SECURITY,
    WORKSPACE_HEADER,
    ScanEvidenceSource,
    UtcTime,
    read_scan_evidence_source,
    scan_access,
)
from app.tls_scans import tls_job

router = APIRouter(prefix=API_PREFIX, tags=["Risk assessments"])
logger = logging.getLogger("uvicorn.error.quantumguard.risk")
READ = {"security": SESSION_SECURITY, "parameters": [WORKSPACE_HEADER]}
WRITE = {
    "security": SESSION_SECURITY,
    "parameters": [WORKSPACE_HEADER, ORIGIN_HEADER, CSRF_HEADER],
}


class CatalogSelection(Command):
    version: Version
    digest: Digest


class PolicyActivation(CatalogSelection):
    id: UUID
    activated_at: UtcTime
    activated_by: UUID


class AssessmentSubmission(Command):
    application_id: UUID
    scan_id: UUID | None = None
    tls_scan_ids: Annotated[
        list[UUID], Field(max_length=16, json_schema_extra={"uniqueItems": True})
    ] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_sources(self) -> Self:
        if self.scan_id is None and not self.tls_scan_ids:
            raise ValueError("An assessment requires at least one evidence source.")
        if len(set(self.tls_scan_ids)) != len(self.tls_scan_ids):
            raise ValueError("TLS scan IDs must be unique.")
        return self


class AssessmentTLSSource(Command):
    tls_scan_id: UUID
    attempt_id: UUID


class Assessment(BaseModel):
    id: UUID
    application_id: UUID
    requested_by: UUID
    correlation_id: UUID
    assessed_on: date
    created_at: UtcTime
    input_digest: Digest
    scan_id: UUID | None
    approved_snapshot: Snapshot | None
    inventory_coverage: InventoryCoverage | None
    tls_sources: list[AssessmentTLSSource]
    finding_count: int
    policy: PolicyActivation


class FindingPage(Command):
    items: list[Finding]
    next_cursor: str | None


class FindingQuery(CursorQuery):
    severity: Severity | None = None
    category: RiskCategory | None = None
    rule_id: RuleID | None = None
    disposition: Disposition | None = None


def activation_view(row: RowMapping) -> PolicyActivation:
    return PolicyActivation.model_validate(
        {key: row[key] for key in PolicyActivation.model_fields}
    )


@router.get("/risk-catalog/active", openapi_extra=READ)
def read_active_catalog(request: Request) -> PolicyActivation:
    with scan_access(request) as (session, principal):
        row = active_policy(session, principal.organization_id)
        checked_catalog(row)
        return activation_view(row)


@router.post("/risk-catalog/activations", status_code=201, openapi_extra=WRITE)
def activate_catalog(payload: CatalogSelection, request: Request) -> PolicyActivation:
    with scan_access(request) as (session, principal):
        if principal.role != "admin":
            raise AccessError(
                403, "role_denied", "Only administrators may activate a risk catalog."
            )
        registered = (
            session.execute(
                text("""
            SELECT version, digest, catalog FROM quantumguard.risk_rule_versions
            WHERE version = :version AND digest = :digest
        """),
                payload.model_dump(),
            )
            .mappings()
            .one_or_none()
        )
        if registered is None:
            raise not_found()
        catalog = checked_catalog(registered)
        session.execute(
            text(
                "SELECT pg_advisory_xact_lock(hashtextextended(CAST(:org AS text), 14))"
            ),
            {"org": principal.organization_id},
        )
        today: date = session.execute(
            text("SELECT (clock_timestamp() AT TIME ZONE 'UTC')::date")
        ).scalar_one()
        if not any(rule.effective_date <= today for rule in catalog.rules):
            raise AccessError(
                409,
                "risk_catalog_not_effective",
                "The selected catalog has no effective rules.",
            )
        row = (
            session.execute(
                text("""
            INSERT INTO quantumguard.risk_catalog_activations (organization_id, id, version, digest, activated_by)
            VALUES (:org, :id, :version, :digest, :actor) RETURNING id, version, digest, activated_by, activated_at
        """),
                {
                    **payload.model_dump(),
                    "org": principal.organization_id,
                    "id": uuid4(),
                    "actor": principal.user_id,
                },
            )
            .mappings()
            .one()
        )
        audit(session, request, "risk.catalog_activated", resource_id=row["id"])
        return activation_view(row)


def assessment_record(
    session: Session, organization: UUID, assessment_id: UUID
) -> Assessment:
    row = (
        session.execute(
            text("""
        SELECT assessment.id, assessment.application_id, assessment.requested_by, assessment.correlation_id,
            assessment.assessed_on, assessment.created_at, assessment.input_digest, assessment.scan_id,
            assessment.approved_snapshot, assessment.inventory_coverage, assessment.tls_sources,
            assessment.finding_count, assessment.activation_id,
            activation.version, activation.digest, activation.activated_by, activation.activated_at
        FROM quantumguard.risk_assessments AS assessment
        JOIN quantumguard.risk_catalog_activations AS activation
          ON (activation.organization_id, activation.id) = (assessment.organization_id, assessment.activation_id)
        WHERE assessment.organization_id = :org AND assessment.id = :id
    """),
            {"org": organization, "id": assessment_id},
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise not_found()
    coverage = row["inventory_coverage"]
    return Assessment.model_validate(
        {
            **row,
            "inventory_coverage": InventoryCoverage.model_validate_json(
                canonical_json(coverage)
            )
            if coverage is not None
            else None,
            "policy": PolicyActivation(
                id=row["activation_id"],
                version=row["version"],
                digest=row["digest"],
                activated_by=row["activated_by"],
                activated_at=row["activated_at"],
            ),
        }
    )


def assessment_inputs(
    session: Session,
    organization: UUID,
    payload: AssessmentSubmission,
) -> tuple[
    InventoryInput | None, ScanEvidenceSource | None, list[TLSInput], list[AssessmentTLSSource]
]:
    inventory = None
    source = None
    if payload.scan_id is not None:
        source = read_scan_evidence_source(
            session,
            organization,
            payload.scan_id,
            application_id=payload.application_id,
        )
        report = source.report.model_dump(
            mode="json",
            exclude={
                "evidence_count",
                "input_manifest_digest",
                "processed_manifest_digest",
            },
        )
        report.update(
            snapshot_id=source.report.processed_manifest_digest,
            status=source.status,
            evidence=[json.loads(evidence) for evidence in source.observations],
        )
        inventory = InventoryInput(
            payload.scan_id,
            ScannerReportV13.model_validate_json(canonical_json(report)),
        )
    tls: list[TLSInput] = []
    pointers: list[AssessmentTLSSource] = []
    for job_id in sorted(payload.tls_scan_ids):
        job = tls_job(
            session, organization, job_id, application_id=payload.application_id
        )
        if job.attempt is None or job.attempt.evidence is None:
            raise AccessError(
                409, "evidence_unavailable", "The TLS scan has no published evidence."
            )
        tls.append(TLSInput(job.attempt.id, job.attempt.evidence))
        pointers.append(
            AssessmentTLSSource(tls_scan_id=job_id, attempt_id=job.attempt.id)
        )
    return inventory, source, tls, pointers


@router.post(
    "/assessments",
    status_code=201,
    openapi_extra=WRITE,
    responses={201: {"headers": {"Location": {"schema": {"type": "string"}}}}},
)
def create_assessment(
    payload: AssessmentSubmission, request: Request, response: Response
) -> Assessment:
    started = perf_counter()
    with scan_access(request) as (session, principal):
        application = application_record(session, principal, payload.application_id)
        inventory, source, tls, pointers = assessment_inputs(
            session, principal.organization_id, payload
        )
        policy = active_policy(session, principal.organization_id)
        catalog = checked_catalog(policy)
        timestamp: datetime = session.execute(
            text("SELECT clock_timestamp()")
        ).scalar_one()
        try:
            result = evaluate(
                catalog, assessed_on=timestamp.date(), inventory=inventory, tls=tls
            )
        except FindingLimitExceeded:
            raise AccessError(
                422,
                "assessment_limit_exceeded",
                "This assessment exceeds the supported finding limit.",
            ) from None

        rows = cast(list[dict[str, object]], result["findings"])
        coverage = result["inventory_coverage"]
        jobs = {
            str(pointer.attempt_id): str(pointer.tls_scan_id) for pointer in pointers
        }
        for finding in rows:
            evidence = cast(dict[str, str], finding["evidence"])
            if evidence["source"] == "tls":
                evidence["tls_scan_id"] = jobs[evidence["attempt_id"]]

        documents = [(row["id"], canonical_json(row)) for row in rows]
        scope = application_scope(session, principal.organization_id, application.id)
        readiness = measure_readiness(
            application, scope, source,
            [Finding.model_validate_json(document) for _, document in documents],
        )
        measurement = capture_measurement(readiness, scope, source, catalog, timestamp.date())
        assessment_id = uuid4()
        keys = {"org": principal.organization_id, "id": assessment_id}
        session.execute(
            text("""
            INSERT INTO quantumguard.risk_assessments (
                organization_id, id, application_id, activation_id, requested_by, correlation_id,
                assessed_on, created_at, input_digest, scan_id, approved_snapshot, inventory_coverage, tls_sources, finding_count,
                readiness_measurement
            ) VALUES (:org, :id, :app, :activation, :actor, :correlation,
                :assessed_on, :created_at, :input_digest, :scan, :snapshot, CAST(:coverage AS jsonb), CAST(:tls AS jsonb), :count,
                CAST(:measurement AS jsonb))
        """),
            {
                **keys,
                "app": payload.application_id,
                "activation": policy["id"],
                "actor": principal.user_id,
                "correlation": UUID(request.state.correlation_id),
                "assessed_on": timestamp.date(),
                "created_at": timestamp,
                "input_digest": result["input_digest"],
                "scan": payload.scan_id,
                "snapshot": source.snapshot if source is not None else None,
                "coverage": canonical_json(coverage) if coverage is not None else None,
                "tls": canonical_json(
                    [pointer.model_dump(mode="json") for pointer in pointers]
                ),
                "count": len(rows),
                "measurement": measurement.model_dump_json(),
            },
        )
        if rows:
            session.execute(
                text("""
                INSERT INTO quantumguard.risk_findings (organization_id, assessment_id, position, id, finding)
                VALUES (:org, :id, :position, :digest, CAST(:finding AS jsonb))
            """),
                [
                    {
                        **keys,
                        "position": position,
                        "digest": digest,
                        "finding": document,
                    }
                    for position, (digest, document) in enumerate(documents, 1)
                ],
            )
        audit(session, request, "assessment.created", resource_id=assessment_id)
        record = assessment_record(session, principal.organization_id, assessment_id)
    logger.info(
        "assessment.created correlation_id=%s policy_version=%s rule_count=%d latency_ms=%d",
        record.correlation_id, record.policy.version, len(catalog.rules),
        int((perf_counter() - started) * 1000),
    )
    response.headers["Location"] = f"{API_PREFIX}/assessments/{assessment_id}"
    return record


@router.get("/assessments/{assessment_id}", openapi_extra=READ)
def read_assessment(assessment_id: UUID, request: Request) -> Assessment:
    with scan_access(request) as (session, principal):
        return assessment_record(session, principal.organization_id, assessment_id)


@router.get("/assessments/{assessment_id}/findings", openapi_extra=READ)
def read_findings(
    assessment_id: UUID, query: Annotated[FindingQuery, Query()], request: Request
) -> FindingPage:
    with scan_access(request) as (session, principal):
        assessment_record(session, principal.organization_id, assessment_id)
        key = f"risk-findings/{assessment_id}"
        filters = query.model_dump(exclude={"cursor", "limit"}, exclude_none=True)
        if "severity" in filters:
            filters["base_severity"] = filters.pop("severity")
        predicate = canonical_json(filters)
        if filters:
            key = f"{key}/{predicate}"
        position = 0
        if query.cursor is not None:
            decoded = decode_text_cursor(query.cursor, principal, key)
            if decoded is None or not decoded.isdecimal():
                raise invalid_cursor()
            position = int(decoded)
        page = (
            session.execute(
                text("""
            SELECT position, finding::text FROM quantumguard.risk_findings
            WHERE organization_id = :org AND assessment_id = :id AND position > :position
              AND finding @> CAST(:filters AS jsonb)
            ORDER BY position LIMIT :limit
        """),
                {
                    "org": principal.organization_id,
                    "id": assessment_id,
                    "position": position,
                    "filters": predicate,
                    "limit": query.limit + 1,
                },
            )
            .mappings()
            .all()
        )
        return FindingPage(
            items=[
                Finding.model_validate_json(row["finding"])
                for row in page[: query.limit]
            ],
            next_cursor=encode_text_cursor(
                str(page[query.limit - 1]["position"]), principal, key
            )
            if len(page) > query.limit
            else None,
        )


@router.get("/assessments/{assessment_id}/findings/{finding_id}", openapi_extra=READ)
def read_finding(assessment_id: UUID, finding_id: Digest, request: Request) -> Finding:
    with scan_access(request) as (session, principal):
        document = session.scalar(
            text("""
            SELECT finding::text FROM quantumguard.risk_findings
            WHERE organization_id = :org AND assessment_id = :assessment AND id = :finding
            """),
            {
                "org": principal.organization_id,
                "assessment": assessment_id,
                "finding": finding_id,
            },
        )
        if document is None:
            raise not_found()
        return Finding.model_validate_json(document)
