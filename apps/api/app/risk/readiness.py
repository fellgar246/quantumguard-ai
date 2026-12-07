"""Versioned readiness scoring over normalized, scoped application evidence."""

from collections.abc import Iterable, Mapping
from fractions import Fraction
from types import MappingProxyType
from typing import Final, Literal

from pydantic import NonNegativeInt

from app.risk.catalog import PolicyModel
from app.scanner_contract import Digest

Dimension = Literal[
    "inventory", "algorithm_readiness", "tls", "crypto_agility", "governance"
]
RiskSeverity = Literal["low", "medium", "high", "critical"]
ExemptionReason = Literal["no_cryptographic_usage", "no_tls_endpoints"]
ScoreBand = Literal["low", "developing", "high"]
InsufficientReason = Literal[
    "missing_inventory_baseline",
    "insufficient_inventory_coverage",
    "insufficient_weighted_coverage",
]

FORMULA_VERSION: Final = "1.0.0"
DIMENSION_WEIGHTS: Final[Mapping[Dimension, int]] = MappingProxyType(
    {
        "inventory": 25,
        "algorithm_readiness": 35,
        "tls": 20,
        "crypto_agility": 10,
        "governance": 10,
    }
)
RISK_CEILINGS: Final[Mapping[RiskSeverity, int]] = MappingProxyType(
    {
        "low": 75,
        "medium": 50,
        "high": 25,
        "critical": 0,
    }
)
MIN_INVENTORY_COVERAGE: Final = Fraction(80, 100)
MIN_WEIGHTED_COVERAGE: Final = Fraction(70, 100)
EXEMPTIONS: Final[Mapping[Dimension, ExemptionReason]] = MappingProxyType(
    {
        "algorithm_readiness": "no_cryptographic_usage",
        "tls": "no_tls_endpoints",
        "crypto_agility": "no_cryptographic_usage",
    }
)


class EvidenceCounts(PolicyModel):
    passed: NonNegativeInt
    failed: NonNegativeInt
    unknown: NonNegativeInt


class NotApplicable(PolicyModel):
    reason: ExemptionReason
    evidence_digest: Digest


class RiskFinding(PolicyModel):
    id: Digest
    dimension: Dimension
    severity: RiskSeverity


class DimensionReadiness(PolicyModel):
    weight: int
    evidence: EvidenceCounts | NotApplicable
    covered_units: int
    eligible_units: int
    credit_ceiling: int | None
    credit_numerator: int
    credit_denominator: int


class Readiness(PolicyModel):
    formula_version: str
    dimensions: Mapping[Dimension, DimensionReadiness]
    applicable_weight: int
    weighted_coverage_basis_points: int
    status: Literal["scored", "insufficient_evidence"]
    score_basis_points: int | None
    band: ScoreBand | None
    insufficient_reason: InsufficientReason | None
    critical_finding_count: int
    critical_finding_ids: tuple[Digest, ...]


def _score_band(score: int) -> ScoreBand:
    if score >= 8_000:
        return "high"
    if score >= 6_000:
        return "developing"
    return "low"


def score_readiness(
    evidence: Mapping[Dimension, EvidenceCounts | NotApplicable],
    findings: Iterable[RiskFinding] = (),
) -> Readiness:
    """Score one application. A zero denominator represents a missing baseline."""
    if evidence.keys() != DIMENSION_WEIGHTS.keys():
        raise ValueError(
            "Readiness requires evidence or an exemption for each dimension."
        )

    unique_findings: dict[str, RiskFinding] = {}
    ceilings: dict[Dimension, int] = {}
    for finding in findings:
        previous = unique_findings.setdefault(finding.id, finding)
        if previous != finding:
            raise ValueError("A finding ID cannot carry conflicting scoring inputs.")
        ceilings[finding.dimension] = min(
            ceilings.get(finding.dimension, 100), RISK_CEILINGS[finding.severity]
        )

    dimensions: dict[Dimension, DimensionReadiness] = {}
    applicable_weight = 0
    covered_weight = Fraction(0)
    earned_weight = Fraction(0)
    for name, weight in DIMENSION_WEIGHTS.items():
        item = evidence[name]
        if isinstance(item, NotApplicable):
            if EXEMPTIONS.get(name) != item.reason:
                raise ValueError("This dimension does not permit the exemption reason.")
            if name in ceilings:
                raise ValueError("A dimension with an active risk cannot be exempted.")
            dimensions[name] = DimensionReadiness(
                weight=weight,
                evidence=item,
                covered_units=0,
                eligible_units=0,
                credit_ceiling=None,
                credit_numerator=0,
                credit_denominator=0,
            )
            continue

        covered = item.passed + item.failed
        eligible = covered + item.unknown
        ceiling = ceilings.get(name, 100)
        numerator = item.passed * ceiling
        denominator = eligible * 100
        dimensions[name] = DimensionReadiness(
            weight=weight,
            evidence=item,
            covered_units=covered,
            eligible_units=eligible,
            credit_ceiling=ceiling,
            credit_numerator=numerator,
            credit_denominator=denominator,
        )
        applicable_weight += weight
        if eligible:
            covered_weight += weight * Fraction(covered, eligible)
            earned_weight += weight * Fraction(numerator, denominator)

    inventory = dimensions["inventory"]
    weighted_coverage = covered_weight / applicable_weight
    reason: InsufficientReason | None = None
    if not inventory.eligible_units:
        reason = "missing_inventory_baseline"
    elif (
        Fraction(inventory.covered_units, inventory.eligible_units)
        < MIN_INVENTORY_COVERAGE
    ):
        reason = "insufficient_inventory_coverage"
    elif weighted_coverage < MIN_WEIGHTED_COVERAGE:
        reason = "insufficient_weighted_coverage"

    score = int(10_000 * earned_weight / applicable_weight) if reason is None else None
    critical_ids = tuple(
        sorted(
            finding.id
            for finding in unique_findings.values()
            if finding.severity == "critical"
        )
    )
    return Readiness(
        formula_version=FORMULA_VERSION,
        dimensions=dimensions,
        applicable_weight=applicable_weight,
        weighted_coverage_basis_points=int(10_000 * weighted_coverage),
        status="scored" if reason is None else "insufficient_evidence",
        score_basis_points=score,
        band=_score_band(score) if score is not None else None,
        insufficient_reason=reason,
        critical_finding_count=len(critical_ids),
        critical_finding_ids=critical_ids,
    )
