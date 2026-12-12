"""Deterministic formula, zero-denominator N/A and comparability tests for B25."""

import io
import json
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import TestCase

from jsonschema import Draft202012Validator

from app.evaluations.__main__ import main as eval_cli
from app.evaluations.contracts import parse_evaluation_corpus
from app.evaluations.metrics import (
    build_classification,
    compare_reports,
    compute_rate,
    report_schema,
)
from app.evaluations.runner import run_evaluation_corpus

CORPUS_PATH = Path("/evaluations/datasets/baseline.v1.json")
if not CORPUS_PATH.exists():
    CORPUS_PATH = (
        Path(__file__).resolve().parents[3] / "evaluations" / "datasets" / "baseline.v1.json"
    )


class EvaluationMetricsTests(TestCase):
    def setUp(self) -> None:
        self.corpus = parse_evaluation_corpus(CORPUS_PATH.read_bytes())

    def test_rate_and_classification_formulas_handle_zero_denominators_as_na(
        self,
    ) -> None:
        na = compute_rate(0, 0, threshold=0.95)
        self.assertIsNone(na.value)
        self.assertEqual(na.display, "N/A")
        self.assertEqual(na.status, "not_applicable")
        self.assertIsNone(na.meets_threshold)

        passing = compute_rate(19, 20, threshold=0.95)
        self.assertEqual(passing.value, 0.95)
        self.assertEqual(passing.display, "95.0%")
        self.assertEqual(passing.status, "measured")
        self.assertTrue(passing.meets_threshold)

        failing = compute_rate(18, 20, threshold=0.95)
        self.assertEqual(failing.value, 0.9)
        self.assertEqual(failing.display, "90.0%")
        self.assertFalse(failing.meets_threshold)

        cls = build_classification(
            tp=9, fp=1, fn=1, tn=5, precision_threshold=0.95, recall_threshold=0.90
        )
        self.assertEqual(cls.precision.display, "90.0%")
        self.assertFalse(cls.precision.meets_threshold)
        self.assertEqual(cls.recall.display, "90.0%")
        self.assertTrue(cls.recall.meets_threshold)

        zero_cls = build_classification(tp=0, fp=0, fn=0, tn=2)
        self.assertEqual(zero_cls.precision.display, "N/A")
        self.assertEqual(zero_cls.recall.display, "N/A")

    def test_baseline_report_schema_per_language_counts_and_explicit_na(self) -> None:
        report = run_evaluation_corpus(self.corpus)
        schema = report_schema()
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(
            schema, format_checker=Draft202012Validator.FORMAT_CHECKER
        ).validate(report.model_dump(mode="json"))

        # Supported scanner metrics: Go (TP=2, TN=2) + JS (TP=1) = TP=3, TN=2, FP=0, FN=0
        overall = report.scanner_metrics.overall
        self.assertEqual((overall.tp, overall.fp, overall.fn, overall.tn), (3, 0, 0, 2))
        self.assertEqual(overall.precision.display, "100.0%")
        self.assertEqual(overall.recall.display, "100.0%")
        self.assertEqual(report.scanner_metrics.partial_cases, 2)
        self.assertEqual(report.scanner_metrics.unsupported_cases, 0)

        # Zero-denominator languages explicitly report N/A
        for zero_lang in ("python", "typescript", "config"):
            entry = report.scanner_metrics.by_language[zero_lang]
            self.assertEqual(entry.precision.display, "N/A")
            self.assertEqual(entry.precision.status, "not_applicable")
            self.assertEqual(entry.recall.display, "N/A")

        # Holdout-only run has zero supported scanner detections -> precision/recall gate is not_applicable
        holdout = run_evaluation_corpus(self.corpus, split="holdout")
        self.assertEqual(holdout.scanner_metrics.overall.precision.display, "N/A")
        self.assertEqual(holdout.scanner_metrics.partial_cases, 2)
        gate_by_id = {gate.gate_id: gate for gate in holdout.gates}
        self.assertEqual(gate_by_id["scanner_precision"].status, "not_applicable")
        self.assertEqual(gate_by_id["critical_negative_block_rate"].status, "passed")

    def test_compare_reports_detects_regressions_and_flags_incomparable_runs(
        self,
    ) -> None:
        baseline = run_evaluation_corpus(self.corpus)
        same = compare_reports(baseline, baseline)
        self.assertTrue(same.comparable)
        self.assertEqual(same.passed_delta, 0)
        self.assertEqual(same.regressed_case_ids, ())

        # Incomparable: different split_filter and corpus_version
        holdout = run_evaluation_corpus(self.corpus, split="holdout")
        incomp = compare_reports(baseline, holdout)
        self.assertFalse(incomp.comparable)
        self.assertIn("split_filter_mismatch", incomp.incomparable_reasons)

        bumped = baseline.model_copy(update={"corpus_version": "2.0.0"})
        incomp_ver = compare_reports(baseline, bumped)
        self.assertFalse(incomp_ver.comparable)
        self.assertIn("corpus_version_mismatch", incomp_ver.incomparable_reasons)

        # CLI compare exits 0 for identical and 1 for regression or incomparable
        with (
            tempfile.NamedTemporaryFile("w", suffix=".json") as f_base,
            tempfile.NamedTemporaryFile("w", suffix=".json") as f_reg,
        ):
            f_base.write(baseline.model_dump_json())
            f_base.flush()

            # Build a regressed candidate report where one critical case failed
            regressed_results = tuple(
                item.model_copy(
                    update={"passed": False, "failure_detail": "seeded regression"}
                )
                if item.id == "evidence-tampered-artifact-invalid"
                else item
                for item in baseline.results
            )
            regressed = baseline.model_copy(
                update={
                    "passed": False,
                    "passed_cases": baseline.passed_cases - 1,
                    "failed_cases": 1,
                    "critical_failures": 1,
                    "results": regressed_results,
                }
            )
            f_reg.write(regressed.model_dump_json())
            f_reg.flush()

            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = eval_cli(["compare", f_base.name, f_reg.name])
            self.assertEqual(code, 1)
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["comparable"])
            self.assertEqual(
                payload["regressed_case_ids"], ["evidence-tampered-artifact-invalid"]
            )
