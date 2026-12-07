"""Versioned business priority for evidence-backed risk findings."""

from collections.abc import Iterable
from datetime import date
from typing import Final, Literal

from app.assets import Application, Criticality, Sensitivity
from app.risk.catalog import PolicyModel, RuleID, Version
from app.risk.findings import Finding, active_risks
from app.risk.readiness import RiskSeverity
from app.scanner_contract import Digest

PRIORITY_VERSION: Final = "1.0.0"
LONG_HORIZON_DAYS: Final = 1825
BASE_POINTS = {"low": 100, "medium": 200, "high": 300, "critical": 400}

PriorityFactor = Literal[
    "high_application_criticality",
    "critical_application",
    "production_environment",
    "confidential_data",
    "restricted_data",
    "long_confidentiality_horizon",
]


class PriorityContext(PolicyModel):
    assessed_on: date | None
    application_criticality: Criticality
    production: bool
    sensitivity: Sensitivity
    confidentiality_until: date
    exposure: Literal["unknown"] = "unknown"


class PriorityAdjustment(PolicyModel):
    factor: PriorityFactor
    points: int


class PrioritizedFinding(PolicyModel):
    finding_id: Digest
    rule_id: RuleID
    rule_version: Version
    base_severity: RiskSeverity
    priority_points: int
    adjustments: tuple[PriorityAdjustment, ...]


def priority_context(app: Application, assessed_on: date | None) -> PriorityContext:
    return PriorityContext(
        assessed_on=assessed_on,
        application_criticality=app.criticality,
        production=app.environment.strip().casefold() in {"production", "prod"},
        sensitivity=app.sensitivity,
        confidentiality_until=app.confidentiality_until,
    )


def protects_confidentiality(finding: Finding) -> bool:
    if finding.evidence.source == "inventory":
        return finding.observed_facts.get("purpose") in {
            "key_establishment",
            "encryption",
        }
    return (
        finding.evidence.origin == "authorized_endpoint"
        and finding.observed_facts.get("key_establishment") == "classical_observed"
    )


def prioritize_findings(
    context: PriorityContext, findings: Iterable[Finding]
) -> tuple[PrioritizedFinding, ...]:
    shared = []
    if context.application_criticality == "critical":
        shared.append(PriorityAdjustment(factor="critical_application", points=30))
    elif context.application_criticality == "high":
        shared.append(
            PriorityAdjustment(factor="high_application_criticality", points=20)
        )
    if context.production:
        shared.append(PriorityAdjustment(factor="production_environment", points=10))

    confidentiality = []
    if context.sensitivity == "restricted":
        confidentiality.append(PriorityAdjustment(factor="restricted_data", points=20))
    elif context.sensitivity == "confidential":
        confidentiality.append(
            PriorityAdjustment(factor="confidential_data", points=10)
        )
    if (
        context.assessed_on is not None
        and (context.confidentiality_until - context.assessed_on).days
        >= LONG_HORIZON_DAYS
    ):
        confidentiality.append(
            PriorityAdjustment(factor="long_confidentiality_horizon", points=30)
        )

    prioritized = []
    for finding, severity in active_risks(findings):
        adjustments = (
            shared + confidentiality if protects_confidentiality(finding) else shared
        )
        prioritized.append(
            PrioritizedFinding(
                finding_id=finding.id,
                rule_id=finding.rule_id,
                rule_version=finding.rule_version,
                base_severity=severity,
                priority_points=BASE_POINTS[severity]
                + sum(item.points for item in adjustments),
                adjustments=tuple(adjustments),
            )
        )
    return tuple(
        sorted(prioritized, key=lambda item: (-item.priority_points, item.finding_id))
    )
