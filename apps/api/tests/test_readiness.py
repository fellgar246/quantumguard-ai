import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from unittest import TestCase

from pydantic import ValidationError
from test_risk_rules import ASSESSED_ON, CATALOG_PATH, findings, inventory_fixture

from app.risk.catalog import Catalog, canonical_json, content_digest, load_catalog
from app.risk.evaluation import evaluate
from app.risk.readiness import (
    DIMENSION_WEIGHTS,
    Dimension,
    EvidenceCounts,
    ExemptionReason,
    NotApplicable,
    RiskFinding,
    RiskSeverity,
    score_readiness,
)

FIXTURES = json.loads(
    (Path(__file__).parent / "fixtures/risk/readiness.v1.json").read_text(
        encoding="utf-8"
    )
)


def dimension_evidence(
    overrides: Mapping[Dimension, list[int] | ExemptionReason] | None = None,
) -> dict[Dimension, EvidenceCounts | NotApplicable]:
    rows: dict[Dimension, EvidenceCounts | NotApplicable] = {
        name: EvidenceCounts(passed=10, failed=0, unknown=0)
        for name in DIMENSION_WEIGHTS
    }
    for name, value in (overrides or {}).items():
        if isinstance(value, str):
            rows[name] = NotApplicable(
                reason=value, evidence_digest=content_digest(value)
            )
        else:
            passed, failed, unknown = value
            rows[name] = EvidenceCounts(passed=passed, failed=failed, unknown=unknown)
    return rows


def risk_findings(
    rows: Sequence[tuple[str, Dimension, RiskSeverity]],
) -> list[RiskFinding]:
    return [
        RiskFinding(id=content_digest(label), dimension=name, severity=severity)
        for label, name, severity in rows
    ]


class ReadinessTests(TestCase):
    def test_golden_scores_coverage_and_critical_ids(self) -> None:
        for case in FIXTURES["cases"]:
            with self.subTest(case=case["name"]):
                result = score_readiness(
                    dimension_evidence(case.get("evidence")),
                    risk_findings(case.get("findings", [])),
                )
                self.assertEqual(result.formula_version, FIXTURES["formula_version"])
                self.assertEqual(result.score_basis_points, case["score"])
                self.assertEqual(
                    result.weighted_coverage_basis_points, case["coverage"]
                )
                self.assertEqual(
                    result.applicable_weight, case.get("applicable_weight", 100)
                )
                self.assertEqual(result.band, case.get("band"))
                self.assertEqual(result.insufficient_reason, case.get("reason"))
                status = "insufficient_evidence" if case["score"] is None else "scored"
                self.assertEqual(result.status, status)
                critical = tuple(
                    sorted(content_digest(label) for label in case.get("critical", []))
                )
                self.assertEqual(result.critical_finding_ids, critical)
                self.assertEqual(result.critical_finding_count, len(critical))

    def test_more_risk_at_fixed_coverage_never_increases_score(self) -> None:
        evidence = dimension_evidence()
        previous = 10_000
        for step in FIXTURES["risk_progression"]:
            with self.subTest(step=step):
                result = score_readiness(evidence, risk_findings(step["findings"]))
                self.assertEqual(result.weighted_coverage_basis_points, 10_000)
                score = result.score_basis_points
                assert score is not None
                self.assertEqual(score, step["score"])
                self.assertLessEqual(score, previous)
                self.assertEqual(
                    result.critical_finding_ids,
                    tuple(content_digest(label) for label in step.get("critical", [])),
                )
                previous = score

    def test_dimension_denominators_distinguish_failure_unknown_and_exemption(
        self,
    ) -> None:
        result = score_readiness(
            dimension_evidence(
                {
                    "algorithm_readiness": [5, 2, 3],
                    "tls": "no_tls_endpoints",
                }
            )
        )
        inventory = result.dimensions["algorithm_readiness"]
        self.assertEqual((inventory.covered_units, inventory.eligible_units), (7, 10))
        self.assertEqual(
            (inventory.credit_numerator, inventory.credit_denominator), (500, 1000)
        )
        tls = result.dimensions["tls"]
        self.assertIsInstance(tls.evidence, NotApplicable)
        self.assertEqual(tls.weight, 20)
        self.assertEqual(tls.credit_denominator, 0)

    def test_duplicate_findings_count_once_and_order_is_stable(self) -> None:
        evidence = dimension_evidence()
        rows = risk_findings(
            [
                ("one", "tls", "critical"),
                ("two", "crypto_agility", "critical"),
            ]
        )
        result = score_readiness(evidence, [*rows, rows[0]])
        self.assertEqual(result, score_readiness(evidence, reversed(rows)))
        self.assertEqual(result.critical_finding_count, 2)
        with self.assertRaisesRegex(ValueError, "conflicting scoring inputs"):
            score_readiness(evidence, [*rows, *risk_findings([("one", "tls", "high")])])

    def test_invalid_coverage_and_exemptions_fail_closed(self) -> None:
        with self.assertRaises(ValidationError):
            EvidenceCounts(passed=-1, failed=0, unknown=0)
        with self.assertRaisesRegex(ValueError, "each dimension"):
            score_readiness({})
        with self.assertRaisesRegex(ValueError, "does not permit"):
            score_readiness(dimension_evidence({"inventory": "no_cryptographic_usage"}))
        with self.assertRaisesRegex(ValueError, "active risk cannot be exempted"):
            score_readiness(
                dimension_evidence({"tls": "no_tls_endpoints"}),
                risk_findings([("tls", "tls", "critical")]),
            )

    def test_preserves_original_b14_finding_id_at_fixed_evidence(self) -> None:
        catalog = load_catalog(CATALOG_PATH)
        revised = catalog.model_dump(mode="json")
        revised["version"] = "1.0.1"
        for rule in revised["rules"]:
            if rule["id"] == "CRYPTO-001":
                rule["version"] = "1.0.1"
                rule["base_severity"] = "critical"
        fixture_catalog = Catalog.model_validate_json(canonical_json(revised))
        inventory = inventory_fixture(["md5-signature"])
        evidence = dimension_evidence({"algorithm_readiness": [8, 0, 2]})

        results = []
        for policy in (catalog, fixture_catalog):
            assessment = evaluate(policy, assessed_on=ASSESSED_ON, inventory=inventory)
            finding = next(
                row for row in findings(assessment) if row["rule_id"] == "CRYPTO-001"
            )
            result = score_readiness(
                evidence,
                [
                    RiskFinding(
                        id=finding["id"],
                        dimension="algorithm_readiness",
                        severity=finding["base_severity"],
                    )
                ],
            )
            results.append(result)
            if policy == fixture_catalog:
                self.assertEqual(result.critical_finding_ids, (finding["id"],))

        high, critical = results
        self.assertEqual(high.weighted_coverage_basis_points, 9300)
        self.assertEqual(critical.weighted_coverage_basis_points, 9300)
        self.assertEqual(high.score_basis_points, 7200)
        self.assertEqual(critical.score_basis_points, 6500)
