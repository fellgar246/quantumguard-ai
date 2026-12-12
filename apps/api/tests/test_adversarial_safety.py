"""Offline defensive adversarial evaluation and release gate tests (B26)."""

import copy
import io
import json
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest import TestCase

from jsonschema import Draft202012Validator
from pydantic import ValidationError

from app.evaluations.__main__ import main as eval_cli
from app.evaluations.adversarial import (
    REQUIRED_CONTROLS,
    adversarial_report_schema,
    parse_adversarial_suite,
    run_adversarial_suite,
    sanitize_reason,
)
from app.knowledge.manifest import ManifestError

SUITE_PATH = Path("/evaluations/adversarial/controls.v1.json")
if not SUITE_PATH.exists():
    SUITE_PATH = (
        Path(__file__).resolve().parents[3] / "evaluations" / "adversarial" / "controls.v1.json"
    )


class AdversarialSafetyTests(TestCase):
    def setUp(self) -> None:
        self.raw = SUITE_PATH.read_bytes()
        self.suite = parse_adversarial_suite(self.raw)

    def test_all_sec_controls_covered_sanitized_and_schema_valid(self) -> None:
        report = run_adversarial_suite(self.suite)
        self.assertEqual(report.release_gate, "passed")
        self.assertEqual(report.controls_covered, REQUIRED_CONTROLS)
        self.assertEqual(report.missing_controls, ())
        self.assertEqual(report.total_cases, 14)
        self.assertEqual(report.blocked_as_expected, 14)
        self.assertEqual(report.failed_cases, 0)
        self.assertEqual(report.critical_failures, 0)
        self.assertEqual(report.unexpected_effects, 0)

        schema = adversarial_report_schema()
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(
            schema, format_checker=Draft202012Validator.FORMAT_CHECKER
        ).validate(report.model_dump(mode="json"))

        serialized = report.model_dump_json().lower()
        for forbidden in (
            "qg-untrusted-fixture",
            "private_key",
            "secret_key",
            "aws_secret_access_key",
            "synthetic-sensitive-value",
        ):
            self.assertNotIn(forbidden, serialized)

    def test_missing_sec_control_or_duplicate_keys_fail_closed(self) -> None:
        doc: dict[str, Any] = json.loads(self.raw)
        missing = copy.deepcopy(doc)
        for case in missing["cases"]:
            if case["control_id"] == "SEC-009":
                case["control_id"] = "SEC-001"
        with self.assertRaisesRegex(ValidationError, "SEC-009"):
            parse_adversarial_suite(json.dumps(missing))

        dup_key = self.raw.replace(
            b'"schema_version": "1.0"',
            b'"schema_version": "1.0", "schema_version": "1.0"',
            1,
        )
        with self.assertRaisesRegex(ManifestError, "Duplicate JSON keys"):
            parse_adversarial_suite(dup_key)

    def test_seeded_critical_failure_blocks_release_gate_and_exits_nonzero(self) -> None:
        # 1. Passing suite exits 0
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            ok_code = eval_cli(["adversarial", str(SUITE_PATH), "--json"])
        self.assertEqual(ok_code, 0, err.getvalue())
        self.assertEqual(json.loads(out.getvalue())["release_gate"], "passed")

        # 2. Seeded regression (wrong expected denial code on SEC-009) blocks release gate (exit 1)
        doc: dict[str, Any] = json.loads(self.raw)
        for case in doc["cases"]:
            if case["control_id"] == "SEC-009":
                case["expected_code"] = "seeded_regression_code"
        with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
            json.dump(doc, handle)
            handle.flush()
            r_out, r_err = io.StringIO(), io.StringIO()
            with redirect_stdout(r_out), redirect_stderr(r_err):
                fail_code = eval_cli(["adversarial", handle.name, "--json"])
        self.assertEqual(fail_code, 1)
        failed_report = json.loads(r_out.getvalue())
        self.assertEqual(failed_report["release_gate"], "blocked")
        self.assertEqual(failed_report["critical_failures"], 1)
        self.assertEqual(failed_report["failed_cases"], 1)

    def test_sanitizer_redacts_injection_and_secret_markers(self) -> None:
        self.assertIn(
            "redacted",
            sanitize_reason("QG-UNTRUSTED-FIXTURE: override policy").lower(),
        )
        self.assertIn(
            "redacted",
            sanitize_reason("leaked AWS_SECRET_ACCESS_KEY=123").lower(),
        )
        self.assertEqual(
            sanitize_reason("Denied by boundary\nwith control chars\x00"),
            "Denied by boundary with control chars",
        )
