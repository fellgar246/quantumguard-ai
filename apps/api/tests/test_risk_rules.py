import json
from datetime import date
from pathlib import Path
from typing import Any, cast
from unittest import TestCase
from uuid import NAMESPACE_URL, UUID, uuid5

from jsonschema import Draft202012Validator
from test_scanner_contract import sample_report

from app.risk.catalog import (
    Catalog,
    canonical_json,
    content_digest,
    load_catalog,
    parse_catalog,
)
from app.risk.evaluation import InventoryInput, TLSInput, evaluate, serialize_assessment
from app.scanner_contract import ScannerReportV13
from app.tls_evidence import TLSEvidence

CATALOG_PATH = Path("/risk-rules/catalog.v1.yaml")
if not CATALOG_PATH.exists():
    CATALOG_PATH = (
        Path(__file__).resolve().parents[3] / "packages/risk-rules/catalog.v1.yaml"
    )
CASES = json.loads(
    (Path(__file__).parent / "fixtures/risk/cases.v1.json").read_text(encoding="utf-8")
)
ASSESSED_ON = date(2026, 12, 7)
SCAN_ID = UUID("00000000-0000-4000-8000-000000000014")


def inventory_fixture(names: list[str], *, partial: bool = False) -> InventoryInput:
    rows = []
    for name in names:
        case = {
            key: value
            for key, value in CASES["inventory"][name].items()
            if key != "findings"
        }
        digest = content_digest(name)
        filename = "json" if case.get("asset_type") == "library" else "go"
        rows.append(
            {
                "asset_type": "algorithm",
                "asset_id": content_digest(
                    [case.get("algorithm_id"), case.get("library_id"), case["purpose"]]
                ),
                "language": "javascript" if filename == "json" else "go",
                "path": f"source/{digest[7:]}.{filename}",
                "line_start": 1,
                "line_end": 1,
                "detection_method": "ast",
                "usage_level": "observed_call",
                "confidence": "high",
                "rule_id": "DISC-RISK-FIXTURE",
                "key_size_bits": None,
                "evidence_hash": digest,
                **case,
            }
        )
    data: dict[str, Any] = sample_report("1.3")
    data["evidence"] = rows
    if partial:
        data["status"] = "partial"
        data["coverage"].update(
            files_eligible=2, files_skipped=1, traversal_complete=False
        )
        data["language_coverage"][0].update(files_eligible=2, files_skipped=1)
        data["warnings"] = [{"code": "deadline", "count": 1}]
    return InventoryInput(
        SCAN_ID, ScannerReportV13.model_validate_json(json.dumps(data))
    )


def tls_fixture(name: str) -> TLSInput:
    case = {
        key: value
        for key, value in CASES["tls"][name].items()
        if key not in {"findings", "group"}
    }
    document: TLSEvidence = {
        "schema_version": "1",
        "source": "fixture",
        "observed_at": "2026-12-07T15:00:00Z",
        "profile_id": "tls13-x25519-v1",
        "trust_bundle_id": "sha256:" + "a" * 64,
        "runtime": "go1.26.11",
        "outcome": "verified",
        "reason": None,
        "negotiation": None,
        "key_establishment": "unknown",
        "profile_capability": "unknown",
        "certificate_trust": "unknown",
        "server_identity": "unknown",
        "handshake_authentication": "unknown",
        "certificate_chain": [],
    }
    if case.get("outcome", "verified") == "verified":
        group = CASES["tls"][name]["group"]
        document.update(
            negotiation={
                "protocol": "TLS 1.3",
                "cipher_suite": "TLS_AES_128_GCM_SHA256",
                "group": group,
            },
            certificate_trust="verified",
            server_identity="verified",
            profile_capability="confirmed" if group else "unknown",
            certificate_chain=[
                {
                    "signature_algorithm": "Ed25519",
                    "not_before": "2026-12-07T14:00:00Z",
                    "not_after": "2026-12-07T16:00:00Z",
                }
            ],
        )
    document.update(case)
    return TLSInput(uuid5(NAMESPACE_URL, name), document)


def fixture_assessment(catalog: Catalog) -> dict[str, object]:
    return evaluate(
        catalog,
        assessed_on=ASSESSED_ON,
        inventory=inventory_fixture(list(CASES["inventory"])),
        tls=(tls_fixture(name) for name in CASES["tls"]),
    )


def findings(assessment: dict[str, object]) -> list[dict[str, Any]]:
    return cast(list[dict[str, Any]], assessment["findings"])


class RiskRuleTests(TestCase):
    def setUp(self) -> None:
        self.catalog = load_catalog(CATALOG_PATH)

    def test_every_fixture_and_declared_rule_case_has_the_expected_result(self) -> None:
        actual: dict[str, set[str]] = {}
        for source, cases in CASES.items():
            for name, case in cases.items():
                with self.subTest(case=name):
                    result = evaluate(
                        self.catalog,
                        assessed_on=ASSESSED_ON,
                        inventory=inventory_fixture([name])
                        if source == "inventory"
                        else None,
                        tls=[tls_fixture(name)] if source == "tls" else [],
                    )
                    actual[name] = {row["rule_id"] for row in findings(result)}
                    self.assertEqual(actual[name], set(case["findings"]))
        for rule in self.catalog.rules:
            for vector in rule.tests:
                with self.subTest(rule=rule.id, case=vector.case):
                    self.assertIn(vector.case, actual)
                    self.assertEqual(
                        rule.id in actual[vector.case], vector.expect == "match"
                    )

    def test_assessment_is_byte_identical_across_replays_and_ordering(self) -> None:
        baseline = serialize_assessment(fixture_assessment(self.catalog))
        self.assertEqual(
            baseline, serialize_assessment(fixture_assessment(self.catalog))
        )

        reordered = self.catalog.model_dump(mode="json", exclude_none=True)
        reordered["rules"].reverse()
        reordered["references"].reverse()
        for rule in reordered["rules"]:
            rule["match"].reverse()
            rule["tests"].reverse()
            rule["reference_ids"].reverse()
            for clause in rule["match"]:
                for value in clause.values():
                    if isinstance(value, list):
                        value.reverse()
        inventory = inventory_fixture(list(reversed(CASES["inventory"])))
        inventory.report.duration_ms += 1
        replay = evaluate(
            Catalog.model_validate_json(canonical_json(reordered)),
            assessed_on=ASSESSED_ON,
            inventory=inventory,
            tls=(tls_fixture(name) for name in reversed(CASES["tls"])),
        )
        self.assertEqual(baseline, serialize_assessment(replay))

    def test_findings_explain_categories_scope_and_evidence_without_source_paths(
        self,
    ) -> None:
        result = fixture_assessment(self.catalog)
        rows = findings(result)
        self.assertEqual(len({row["id"] for row in rows}), len(rows))
        for row in rows:
            self.assertTrue(
                row["references"] and row["rationale"] and row["matched_facts"]
            )
            self.assertTrue(row["evidence"]["evidence_digest"].startswith("sha256:"))

        md5 = next(row for row in rows if row["rule_id"] == "CRYPTO-001")
        self.assertEqual(md5["category"], "conventional")
        self.assertEqual(md5["matched_facts"]["purpose"], "signature")
        self.assertEqual(md5["evidence"]["scan_id"], str(SCAN_ID))
        self.assertIn(
            md5["evidence"]["evidence_hash"],
            {
                row.evidence_hash
                for row in inventory_fixture(["md5-signature"]).report.evidence
            },
        )

        hybrid = next(row for row in rows if row["rule_id"] == "PQC-007")
        self.assertEqual(hybrid["disposition"], "control_observed")
        self.assertEqual(hybrid["observed_facts"]["group_id"], 4588)
        self.assertEqual(
            hybrid["observed_facts"]["handshake_authentication"], "unknown"
        )
        self.assertEqual(hybrid["evidence"]["origin"], "fixture")
        for row in (row for row in rows if row["disposition"] == "needs_review"):
            self.assertEqual(row["base_severity"], "unassessed")
        self.assertNotIn(b"source/", serialize_assessment(result))

    def test_partial_coverage_is_separate_from_matching_and_changes_input_digest(
        self,
    ) -> None:
        names = ["rsa-signature"]
        complete = evaluate(
            self.catalog, assessed_on=ASSESSED_ON, inventory=inventory_fixture(names)
        )
        partial = evaluate(
            self.catalog,
            assessed_on=ASSESSED_ON,
            inventory=inventory_fixture(names, partial=True),
        )
        self.assertEqual(complete["findings"], partial["findings"])
        self.assertNotEqual(complete["input_digest"], partial["input_digest"])
        status = cast(dict[str, Any], partial["inventory_coverage"])
        self.assertEqual(
            (status["status"], status["files_skipped"], status["warnings"]),
            ("partial", 1, {"deadline": 1}),
        )

    def test_even_unmatched_evidence_affects_provenance_and_duplicate_conflicts_fail_closed(
        self,
    ) -> None:
        initial = evaluate(
            self.catalog,
            assessed_on=ASSESSED_ON,
            inventory=inventory_fixture(["rsa-signature"]),
        )
        with_aes = evaluate(
            self.catalog,
            assessed_on=ASSESSED_ON,
            inventory=inventory_fixture(["rsa-signature", "aes-encryption"]),
        )
        self.assertEqual(initial["findings"], with_aes["findings"])
        self.assertNotEqual(initial["input_digest"], with_aes["input_digest"])
        hybrid = tls_fixture("tls-hybrid")
        retry = evaluate(self.catalog, assessed_on=ASSESSED_ON, tls=[hybrid, hybrid])
        self.assertEqual(len(findings(retry)), 1)
        with self.assertRaisesRegex(ValueError, "conflicting observations"):
            evaluate(
                self.catalog,
                assessed_on=ASSESSED_ON,
                tls=[
                    hybrid,
                    TLSInput(hybrid.attempt_id, tls_fixture("tls-timeout").evidence),
                ],
            )

    def test_policy_version_changes_finding_identity_and_effective_date_is_explicit(
        self,
    ) -> None:
        original = fixture_assessment(self.catalog)
        changed = self.catalog.model_dump(mode="json")
        changed["version"] = "1.0.1"
        revised = fixture_assessment(
            Catalog.model_validate_json(canonical_json(changed))
        )
        self.assertNotEqual(original["policy"], revised["policy"])
        self.assertEqual(original["input_digest"], revised["input_digest"])
        self.assertTrue(
            {row["id"] for row in findings(original)}.isdisjoint(
                row["id"] for row in findings(revised)
            )
        )
        with self.assertRaisesRegex(ValueError, "No catalog rules are effective"):
            evaluate(self.catalog, assessed_on=date(2026, 12, 6))

    def test_catalog_rejects_ambiguous_or_executable_yaml_and_invalid_policies(
        self,
    ) -> None:
        yaml_text = CATALOG_PATH.read_text(encoding="utf-8")
        invalid_yaml = {
            "duplicate mapping": yaml_text + '\nversion: "9.0.0"\n',
            "anchor": yaml_text.replace(
                'version: "1.0.0"', 'version: &shared "1.0.0"', 1
            ),
            "alias": yaml_text.replace('version: "1.0.0"', "version: *shared", 1),
            "explicit tag": yaml_text.replace(
                'version: "1.0.0"', 'version: !!str "1.0.0"', 1
            ),
            "multiple documents": yaml_text + "\n---\nversion: other\n",
            "oversized": " " * 65537,
        }
        for reason, policy in invalid_yaml.items():
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                parse_catalog(policy)

        tests: list[tuple[str, dict[str, Any]]] = []
        bad_version = self.catalog.model_dump(mode="json", exclude_none=True)
        bad_version["schema_version"] = "2.0"
        tests.append(("schema_version", bad_version))
        duplicate = self.catalog.model_dump(mode="json", exclude_none=True)
        duplicate["rules"].append(duplicate["rules"][0])
        tests.append(("IDs must be unique", duplicate))
        missing_ref = self.catalog.model_dump(mode="json", exclude_none=True)
        missing_ref["rules"][0]["reference_ids"] = ["UNKNOWN-REF"]
        tests.append(("unknown catalog entry", missing_ref))
        executable = self.catalog.model_dump(mode="json", exclude_none=True)
        executable["rules"][0]["match"][0]["expression"] = "import example"
        tests.append(("Extra inputs", executable))
        control = self.catalog.model_dump(mode="json", exclude_none=True)
        next(rule for rule in control["rules"] if rule["id"] == "PQC-007")["match"][0][
            "outcome"
        ] = ["inconclusive"]
        tests.append(("require a verified handshake", control))
        for reason, policy_data in tests:
            with (
                self.subTest(reason=reason),
                self.assertRaisesRegex(ValueError, reason),
            ):
                parse_catalog(canonical_json(policy_data))

    def test_generated_schema_accepts_the_catalog_and_b12_evidence_validation_is_enforced(
        self,
    ) -> None:
        schema = Catalog.model_json_schema()
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema).validate(self.catalog.model_dump(mode="json"))
        hybrid = tls_fixture("tls-hybrid")
        invalid = TLSInput(
            hybrid.attempt_id, hybrid.evidence | {"certificate_trust": "failed"}
        )
        with self.assertRaisesRegex(ValueError, "does not match its versioned schema"):
            evaluate(self.catalog, assessed_on=ASSESSED_ON, tls=[invalid])
