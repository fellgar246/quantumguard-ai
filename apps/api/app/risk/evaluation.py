"""Evaluate a validated policy against local normalized evidence."""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date
from typing import Literal, cast
from uuid import UUID

from app.risk.catalog import (
    Catalog,
    PolicyModel,
    Reference,
    Rule,
    canonical_json,
    content_digest,
)
from app.scanner_contract import Digest, ScannerReportV13
from app.tls_evidence import TLSEvidence, is_valid_tls_evidence

MAX_FINDINGS = 4096


class FindingLimitExceeded(ValueError):
    pass


@dataclass(frozen=True)
class InventoryInput:
    scan_id: UUID
    report: ScannerReportV13


@dataclass(frozen=True)
class TLSInput:
    attempt_id: UUID
    evidence: TLSEvidence


class InventoryLink(PolicyModel):
    source: Literal["inventory"] = "inventory"
    scan_id: UUID
    snapshot_id: Digest
    asset_id: Digest
    evidence_hash: Digest
    evidence_digest: Digest


class TLSLink(PolicyModel):
    source: Literal["tls"] = "tls"
    attempt_id: UUID
    evidence_digest: Digest
    origin: str
    profile_id: str
    observed_at: str


class InventoryCoverage(PolicyModel):
    scan_id: UUID
    snapshot_id: Digest
    report_version: Literal["1.3"]
    scanner_version: str
    config_hash: Digest
    registry_version: str
    registry_digest: Digest
    status: Literal["completed", "partial"]
    files_eligible: int
    files_analyzed: int
    files_skipped: int
    traversal_complete: bool
    limited_files: int
    warnings: dict[str, int]


@dataclass(frozen=True)
class Observation:
    link: InventoryLink | TLSLink
    facts: dict[str, str | int]


def inventory_observations(inventory: InventoryInput) -> Iterable[Observation]:
    for item in inventory.report.evidence:
        facts = {
            "asset_type": item.asset_type,
            "purpose": item.purpose,
            "operation": item.operation,
            "usage_level": item.usage_level,
            "confidence": item.confidence,
        }
        if item.algorithm_id is not None:
            facts["algorithm_id"] = item.algorithm_id
        yield Observation(
            InventoryLink(
                scan_id=inventory.scan_id,
                snapshot_id=inventory.report.snapshot_id,
                asset_id=item.asset_id,
                evidence_hash=item.evidence_hash,
                evidence_digest=content_digest(item.model_dump(mode="json")),
            ),
            dict(facts),
        )


def tls_observation(tls: TLSInput) -> Observation:
    evidence = tls.evidence
    if not is_valid_tls_evidence(evidence):
        raise ValueError("TLS evidence does not match its versioned schema.")
    facts: dict[str, str | int] = {}
    for field in (
        "outcome",
        "key_establishment",
        "certificate_trust",
        "server_identity",
        "profile_capability",
        "handshake_authentication",
        "reason",
    ):
        value = evidence.get(field)
        if isinstance(value, str):
            facts[field] = value
    negotiation = evidence["negotiation"]
    if isinstance(negotiation, dict) and isinstance(
        group := negotiation["group"], dict
    ):
        group_id = group["id"]
        if isinstance(group_id, int):
            facts["group_id"] = group_id
    return Observation(
        TLSLink(
            attempt_id=tls.attempt_id,
            evidence_digest=content_digest(evidence),
            origin=cast(str, evidence["source"]),
            profile_id=cast(str, evidence["profile_id"]),
            observed_at=cast(str, evidence["observed_at"]),
        ),
        facts,
    )


def unique_observations(observations: Iterable[Observation]) -> list[Observation]:
    unique: dict[tuple[str, ...], Observation] = {}
    for observation in observations:
        link = observation.link
        key = (
            ("inventory", str(link.scan_id), link.evidence_hash)
            if isinstance(link, InventoryLink)
            else ("tls", str(link.attempt_id))
        )
        previous = unique.setdefault(key, observation)
        if previous != observation:
            raise ValueError(
                "An evidence reference resolves to conflicting observations."
            )
    return [unique[key] for key in sorted(unique)]


def matched_facts(rule: Rule, observation: Observation) -> dict[str, str | int]:
    matched: dict[str, str | int] = {}
    for clause in rule.match:
        if clause.source != observation.link.source:
            continue
        criteria = clause.criteria()
        if all(
            observation.facts.get(name)
            in (values if isinstance(values, list) else [values])
            for name, values in criteria.items()
        ):
            matched.update((name, observation.facts[name]) for name in criteria)
    return matched


def explain(
    rule: Rule,
    observation: Observation,
    facts: dict[str, str | int],
    references: dict[str, Reference],
    policy_digest: str,
) -> dict[str, object]:
    evidence = observation.link.model_dump(mode="json")
    return {
        "id": content_digest(
            {
                "policy_digest": policy_digest,
                "rule_id": rule.id,
                "rule_version": rule.version,
                "evidence": evidence,
            }
        ),
        "rule_id": rule.id,
        "rule_version": rule.version,
        "category": rule.category,
        "disposition": rule.disposition,
        "base_severity": rule.base_severity,
        "rationale": rule.rationale,
        "recommendation_category": rule.recommendation_category,
        "references": [
            references[key].model_dump(mode="json")
            for key in sorted(rule.reference_ids)
        ],
        "evidence": evidence,
        "matched_facts": facts,
        "observed_facts": observation.facts,
    }


def evaluate(
    catalog: Catalog,
    *,
    assessed_on: date,
    inventory: InventoryInput | None = None,
    tls: Iterable[TLSInput] = (),
) -> dict[str, object]:
    observations = [tls_observation(row) for row in tls]
    coverage = None
    if inventory is not None:
        report = inventory.report
        observations.extend(inventory_observations(inventory))
        warnings: dict[str, int] = {}
        for warning in report.warnings:
            warnings[warning.code] = warnings.get(warning.code, 0) + warning.count
        coverage = InventoryCoverage(
            scan_id=inventory.scan_id,
            snapshot_id=report.snapshot_id,
            report_version=report.schema_version,
            scanner_version=report.scanner_version,
            config_hash=report.config_hash,
            registry_version=report.registry_version,
            registry_digest=report.registry_digest,
            status=report.status,
            files_eligible=report.coverage.files_eligible,
            files_analyzed=report.coverage.files_analyzed,
            files_skipped=report.coverage.files_skipped,
            traversal_complete=report.coverage.traversal_complete,
            limited_files=sum(row.limited_files for row in report.language_coverage),
            warnings=warnings,
        ).model_dump(mode="json")

    policy_digest = catalog.digest()
    references = {reference.id: reference for reference in catalog.references}
    rules = sorted(
        (rule for rule in catalog.rules if rule.effective_date <= assessed_on),
        key=lambda rule: rule.id,
    )
    if not rules:
        raise ValueError("No catalog rules are effective on the assessment date.")
    candidates = unique_observations(observations)
    findings: list[dict[str, object]] = []
    for rule in rules:
        for observation in candidates:
            facts = matched_facts(rule, observation)
            if facts:
                if len(findings) == MAX_FINDINGS:
                    raise FindingLimitExceeded("Assessment exceeds the finding limit.")
                findings.append(
                    explain(rule, observation, facts, references, policy_digest)
                )
    return {
        "schema_version": "1.0",
        "assessed_on": assessed_on.isoformat(),
        "policy": {"version": catalog.version, "digest": policy_digest},
        "input_digest": content_digest(
            {
                "coverage": coverage,
                "evidence": [row.link.model_dump(mode="json") for row in candidates],
            }
        ),
        "inventory_coverage": coverage,
        "findings": findings,
    }


def serialize_assessment(assessment: dict[str, object]) -> bytes:
    return (canonical_json(assessment) + "\n").encode()
