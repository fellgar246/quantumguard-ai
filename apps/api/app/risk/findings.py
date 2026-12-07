"""Public finding records shared by assessments and readiness."""

from collections.abc import Iterable, Iterator
from typing import Annotated
from uuid import UUID

from pydantic import Field

from app.auth import Command
from app.risk.catalog import (
    Disposition,
    Reference,
    RiskCategory,
    RuleID,
    Severity,
    Version,
)
from app.risk.evaluation import InventoryLink, TLSLink
from app.risk.readiness import RiskSeverity
from app.scanner_contract import Digest


class AssessmentTLSLink(TLSLink):
    tls_scan_id: UUID


class Finding(Command):
    id: Digest
    rule_id: RuleID
    rule_version: Version
    category: RiskCategory
    disposition: Disposition
    base_severity: Severity
    rationale: str
    recommendation_category: str
    references: list[Reference]
    evidence: Annotated[
        InventoryLink | AssessmentTLSLink, Field(discriminator="source")
    ]
    matched_facts: dict[str, str | int]
    observed_facts: dict[str, str | int]


def active_risks(findings: Iterable[Finding]) -> Iterator[tuple[Finding, RiskSeverity]]:
    for finding in findings:
        severity = finding.base_severity
        if finding.disposition == "risk" and severity in {
            "low",
            "medium",
            "high",
            "critical",
        }:
            yield finding, severity
