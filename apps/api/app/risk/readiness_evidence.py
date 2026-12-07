"""Derive readiness inputs from scoped application and inventory evidence."""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.assets import Application
from app.risk.findings import Finding, active_risks
from app.risk.readiness import (
    Dimension,
    EvidenceCounts,
    Readiness,
    RiskFinding,
    score_readiness,
)
from app.scanner_contract import DiscoveryEvidence
from app.scans import ScanEvidenceSource

UNKNOWN_BASELINE = EvidenceCounts(passed=0, failed=0, unknown=0)


@dataclass(frozen=True)
class ReadinessScope:
    repositories: tuple[UUID, ...]
    endpoints: tuple[UUID, ...]


def application_scope(
    session: Session, organization_id: UUID, application_id: UUID
) -> ReadinessScope:
    row = session.execute(
        text("""
            SELECT ARRAY(SELECT id FROM quantumguard.repositories
                         WHERE organization_id = :org AND application_id = :app ORDER BY id) AS repositories,
                   ARRAY(SELECT id FROM quantumguard.endpoints
                         WHERE organization_id = :org AND application_id = :app ORDER BY id) AS endpoints
        """),
        {"org": organization_id, "app": application_id},
    ).one()
    return ReadinessScope(tuple(row.repositories), tuple(row.endpoints))


def inventory_dimensions(
    source: ScanEvidenceSource | None, findings: list[Finding]
) -> tuple[EvidenceCounts, EvidenceCounts]:
    if source is None:
        return UNKNOWN_BASELINE, UNKNOWN_BASELINE

    report = source.report
    coverage = report.coverage
    passed_files = coverage.files_analyzed - sum(
        row.limited_files for row in report.language_coverage
    )
    inventory = EvidenceCounts(
        passed=passed_files, failed=0, unknown=coverage.files_eligible - passed_files
    )
    if passed_files == 0 or inventory.unknown:
        # Unanalyzed files can contain additional uses with no known denominator.
        return inventory, UNKNOWN_BASELINE

    failed_observations = {
        finding.evidence.evidence_hash
        for finding in findings
        if finding.disposition == "risk" and finding.evidence.source == "inventory"
    }
    unassessed_observations = {
        finding.evidence.evidence_hash
        for finding in findings
        if finding.disposition == "needs_review"
        and finding.evidence.source == "inventory"
    }
    passed = failed = unknown = 0
    for document in source.observations:
        observation = DiscoveryEvidence.model_validate_json(document)
        if observation.asset_type == "tls_protocol":
            continue
        if observation.evidence_hash in failed_observations:
            failed += 1
        elif (
            observation.evidence_hash not in unassessed_observations
            and observation.asset_type == "algorithm"
            and observation.algorithm_id == "sha-256"
            and observation.purpose == "hashing"
            and observation.operation in {"digest", "hash_initialization"}
            and observation.key_size_bits is None
            and observation.parameter_set is None
            and observation.usage_level == "observed_call"
            and observation.confidence in {"medium", "high"}
        ):
            # This criterion verifies the observed digest use only.
            passed += 1
        else:
            unknown += 1
    return inventory, EvidenceCounts(passed=passed, failed=failed, unknown=unknown)


def measure_readiness(
    app: Application,
    scope: ReadinessScope,
    source: ScanEvidenceSource | None,
    findings: list[Finding],
) -> Readiness:
    if source is not None and (
        not source.authorization_active
        or not source.report.coverage.traversal_complete
        or scope.repositories != (source.repository_id,)
    ):
        source = None
    inventory, algorithms = inventory_dimensions(source, findings)
    governance_passed = int(bool(app.owner.strip())) + 2 * int(source is not None)
    counts: dict[Dimension, EvidenceCounts] = {
        "inventory": inventory,
        "algorithm_readiness": algorithms,
        "tls": EvidenceCounts(passed=0, failed=0, unknown=len(scope.endpoints)),
        "crypto_agility": EvidenceCounts(passed=0, failed=0, unknown=2),
        "governance": EvidenceCounts(
            passed=governance_passed, failed=0, unknown=3 - governance_passed
        ),
    }
    return score_readiness(
        counts,
        (
            RiskFinding(
                id=finding.id,
                dimension="algorithm_readiness"
                if finding.evidence.source == "inventory"
                else "tls",
                severity=severity,
            )
            for finding, severity in active_risks(findings)
        ),
    )
