"""Pinned measurement summaries and readiness history comparisons."""

from datetime import date
from typing import Literal
from uuid import UUID

from pydantic import NonNegativeInt
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import Principal
from app.contracts import (
    CursorQuery,
    decode_uuid_cursor,
    encode_uuid_cursor,
    invalid_cursor,
)
from app.risk.catalog import Catalog, PolicyModel, Version, content_digest
from app.risk.readiness import Dimension, ExemptionReason, NotApplicable, Readiness
from app.risk.readiness_evidence import ReadinessScope
from app.scanner_contract import Digest
from app.scans import ScanEvidenceSource, UtcTime

ComparisonReason = Literal[
    "measurement_unavailable",
    "insufficient_evidence",
    "formula_changed",
    "scope_changed",
    "coverage_changed",
    "risk_policy_changed",
]


class ReadinessCoverage(PolicyModel):
    weight: NonNegativeInt
    covered_units: NonNegativeInt
    eligible_units: NonNegativeInt
    not_applicable_reason: ExemptionReason | None


class ReadinessMeasurement(PolicyModel):
    schema_version: Literal["1"] = "1"
    formula_version: Version
    score_basis_points: NonNegativeInt | None
    weighted_coverage_basis_points: NonNegativeInt
    coverage: dict[Dimension, ReadinessCoverage]
    scope_digest: Digest
    coverage_profile_digest: Digest
    risk_policy_digest: Digest
    critical_finding_count: NonNegativeInt


class ReadinessHistoryComparison(PolicyModel):
    previous_assessment_id: UUID
    status: Literal["comparable", "incompatible"]
    reasons: tuple[ComparisonReason, ...]
    delta_basis_points: int | None


class ReadinessHistoryEntry(PolicyModel):
    assessment_id: UUID
    assessed_at: UtcTime
    measurement: ReadinessMeasurement | None
    critical_finding_count: NonNegativeInt
    comparison: ReadinessHistoryComparison | None = None


class ReadinessHistoryPage(PolicyModel):
    items: tuple[ReadinessHistoryEntry, ...]
    next_cursor: str | None


def capture_measurement(
    result: Readiness,
    scope: ReadinessScope,
    source: ScanEvidenceSource | None,
    catalog: Catalog,
    assessed_on: date,
) -> ReadinessMeasurement:
    report = source.report if source is not None else None
    coverage_profile = (
        {
            "scanner_version": report.scanner_version,
            "report_version": report.schema_version,
            "config_hash": report.config_hash,
            "registry_digest": report.registry_digest,
        }
        if report is not None
        else None
    )
    return ReadinessMeasurement(
        formula_version=result.formula_version,
        score_basis_points=result.score_basis_points,
        weighted_coverage_basis_points=result.weighted_coverage_basis_points,
        coverage={
            name: ReadinessCoverage(
                weight=item.weight,
                covered_units=item.covered_units,
                eligible_units=item.eligible_units,
                not_applicable_reason=item.evidence.reason
                if isinstance(item.evidence, NotApplicable)
                else None,
            )
            for name, item in result.dimensions.items()
        },
        scope_digest=content_digest(
            {
                "repositories": [str(repo) for repo in scope.repositories],
                "endpoints": [str(endpoint) for endpoint in scope.endpoints],
            }
        ),
        coverage_profile_digest=content_digest(coverage_profile),
        risk_policy_digest=content_digest(
            {
                "catalog": catalog.digest(),
                "effective_rules": sorted(
                    (rule.id, rule.version)
                    for rule in catalog.rules
                    if rule.effective_date <= assessed_on
                ),
            }
        ),
        critical_finding_count=result.critical_finding_count,
    )


def compare_measurements(
    current: ReadinessHistoryEntry,
    previous: ReadinessHistoryEntry,
) -> ReadinessHistoryComparison:
    newer, older = current.measurement, previous.measurement
    reasons: list[ComparisonReason] = []
    delta = None
    if newer is None or older is None:
        reasons.append("measurement_unavailable")
    else:
        if newer.score_basis_points is None or older.score_basis_points is None:
            reasons.append("insufficient_evidence")
        if newer.formula_version != older.formula_version:
            reasons.append("formula_changed")
        if newer.scope_digest != older.scope_digest:
            reasons.append("scope_changed")
        if (
            newer.coverage != older.coverage
            or newer.coverage_profile_digest != older.coverage_profile_digest
            or newer.weighted_coverage_basis_points
            != older.weighted_coverage_basis_points
        ):
            reasons.append("coverage_changed")
        if newer.risk_policy_digest != older.risk_policy_digest:
            reasons.append("risk_policy_changed")
        if (
            newer.score_basis_points is not None
            and older.score_basis_points is not None
            and not reasons
        ):
            delta = newer.score_basis_points - older.score_basis_points
    return ReadinessHistoryComparison(
        previous_assessment_id=previous.assessment_id,
        status="comparable" if delta is not None else "incompatible",
        reasons=tuple(reasons),
        delta_basis_points=delta,
    )


def read_readiness_history(
    session: Session,
    principal: Principal,
    application_id: UUID,
    query: CursorQuery,
    *,
    through_assessment_id: UUID | None = None,
) -> ReadinessHistoryPage:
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
                AND (CAST(:through AS uuid) IS NULL OR (assessment.created_at, assessment.id) <= (
                    SELECT ceiling.created_at, ceiling.id FROM quantumguard.risk_assessments AS ceiling
                    WHERE ceiling.organization_id = :org AND ceiling.application_id = :app AND ceiling.id = :through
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
            "through": through_assessment_id,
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
                update={"comparison": compare_measurements(entry, entries[index + 1])}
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
