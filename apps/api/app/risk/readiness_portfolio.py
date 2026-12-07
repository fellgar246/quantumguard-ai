"""Summarize the latest recorded readiness across an authorized workspace."""

from typing import Literal
from uuid import UUID

from pydantic import NonNegativeInt
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.risk.catalog import PolicyModel, Version
from app.risk.readiness import FORMULA_VERSION
from app.risk.readiness_history import ReadinessMeasurement

PortfolioReason = Literal[
    "no_applications",
    "missing_scores",
    "incompatible_formula",
    "incompatible_risk_policy",
]


class ReadinessPortfolio(PolicyModel):
    aggregation_version: Literal["1.0.0"] = "1.0.0"
    formula_version: Version
    eligible_applications: NonNegativeInt
    measured_applications: NonNegativeInt
    scored_applications: NonNegativeInt
    critical_finding_count: NonNegativeInt
    applications_with_critical_findings: NonNegativeInt
    score_basis_points: NonNegativeInt | None
    insufficient_reason: PortfolioReason | None


def read_readiness_portfolio(
    session: Session, organization_id: UUID
) -> ReadinessPortfolio:
    rows = session.execute(
        text("""
            SELECT latest.readiness_measurement::text AS measurement,
                   CASE WHEN latest.readiness_measurement IS NULL THEN (
                       SELECT count(*) FROM quantumguard.risk_findings AS finding
                       WHERE finding.organization_id = app.organization_id AND finding.assessment_id = latest.id
                           AND finding.finding ->> 'disposition' = 'risk'
                           AND finding.finding ->> 'base_severity' = 'critical'
                   ) END AS legacy_critical_count
            FROM quantumguard.applications AS app
            LEFT JOIN LATERAL (
                SELECT assessment.id, assessment.readiness_measurement
                FROM quantumguard.risk_assessments AS assessment
                WHERE assessment.organization_id = app.organization_id AND assessment.application_id = app.id
                ORDER BY assessment.created_at DESC, assessment.id DESC LIMIT 1
            ) AS latest ON true
            WHERE app.organization_id = :org
        """),
        {"org": organization_id},
    )
    eligible = measured = critical = applications_with_critical = 0
    scores: list[int] = []
    formulas: set[str] = set()
    risk_policies: set[str] = set()
    for row in rows:
        eligible += 1
        if row.measurement is None:
            critical_count = row.legacy_critical_count
        else:
            measurement = ReadinessMeasurement.model_validate_json(row.measurement)
            measured += 1
            critical_count = measurement.critical_finding_count
            if measurement.score_basis_points is not None:
                scores.append(measurement.score_basis_points)
                formulas.add(measurement.formula_version)
                risk_policies.add(measurement.risk_policy_digest)
        critical += critical_count
        applications_with_critical += int(critical_count > 0)

    reason: PortfolioReason | None = None
    if not eligible:
        reason = "no_applications"
    elif len(scores) != eligible:
        reason = "missing_scores"
    elif formulas != {FORMULA_VERSION}:
        reason = "incompatible_formula"
    elif len(risk_policies) != 1:
        reason = "incompatible_risk_policy"

    return ReadinessPortfolio(
        formula_version=FORMULA_VERSION,
        eligible_applications=eligible,
        measured_applications=measured,
        scored_applications=len(scores),
        critical_finding_count=critical,
        applications_with_critical_findings=applications_with_critical,
        score_basis_points=sum(scores) // eligible if reason is None else None,
        insufficient_reason=reason,
    )
