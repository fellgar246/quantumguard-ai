"""Offline contract, split reproducibility and negative regression tests for B25."""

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
from app.evaluations.contracts import (
    SplitPolicy,
    assign_split,
    corpus_schema,
    parse_evaluation_corpus,
)
from app.evaluations.runner import run_evaluation_corpus
from app.knowledge.manifest import ManifestError

CORPUS_PATH = Path("/evaluations/datasets/baseline.v1.json")
if not CORPUS_PATH.exists():
    CORPUS_PATH = (
        Path(__file__).resolve().parents[3] / "evaluations" / "datasets" / "baseline.v1.json"
    )


class EvaluationHarnessTests(TestCase):
    def setUp(self) -> None:
        self.raw = CORPUS_PATH.read_bytes()
        self.corpus = parse_evaluation_corpus(self.raw)

    def test_baseline_corpus_matches_schema_and_reproducible_group_splits(self) -> None:
        schema = corpus_schema()
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(
            schema, format_checker=Draft202012Validator.FORMAT_CHECKER
        ).validate(json.loads(self.raw))

        # Every fixture_group keeps all variants in the same deterministic split
        groups: dict[str, set[str]] = {}
        for case in self.corpus.cases:
            self.assertEqual(
                case.split, assign_split(case.fixture_group, self.corpus.split_policy)
            )
            groups.setdefault(case.fixture_group, set()).add(case.split)
        self.assertTrue(all(len(splits) == 1 for splits in groups.values()))

        # Determinism check across repeated evaluations
        policy = SplitPolicy(seed="qg-b25-split-v1", holdout_percent=30)
        for group in groups:
            first = assign_split(group, policy)
            for _ in range(5):
                self.assertEqual(assign_split(group, policy), first)

    def test_rejects_split_leakage_duplicate_ids_and_duplicate_json_keys(self) -> None:
        doc: dict[str, Any] = json.loads(self.raw)

        # Flip one variant's split -> fails closed (group leakage / non-reproducible split)
        leaked = copy.deepcopy(doc)
        leaked["cases"][0]["split"] = (
            "holdout" if leaked["cases"][0]["split"] == "dev" else "dev"
        )
        with self.assertRaisesRegex(ValidationError, "reproducible split"):
            parse_evaluation_corpus(json.dumps(leaked))

        # Duplicate case ID -> fails closed
        dup_id = copy.deepcopy(doc)
        dup_id["cases"][1]["id"] = dup_id["cases"][0]["id"]
        with self.assertRaisesRegex(ValidationError, "Duplicate evaluation case id"):
            parse_evaluation_corpus(json.dumps(dup_id))

        # Duplicate JSON key -> fails closed
        dup_key = self.raw.replace(
            b'"schema_version": "1.0"',
            b'"schema_version": "1.0", "schema_version": "1.0"',
            1,
        )
        with self.assertRaisesRegex(ManifestError, "Duplicate JSON keys"):
            parse_evaluation_corpus(dup_key)

        # Only dev cases (no holdout) -> fails closed
        dev_only = copy.deepcopy(doc)
        dev_only["cases"] = [c for c in dev_only["cases"] if c["split"] == "dev"]
        with self.assertRaisesRegex(ValidationError, "dev and one holdout"):
            parse_evaluation_corpus(json.dumps(dev_only))

    def test_baseline_corpus_passes_offline_and_separates_measured_from_targets(
        self,
    ) -> None:
        report = run_evaluation_corpus(self.corpus)
        self.assertTrue(report.passed)
        self.assertEqual(report.provider_mode, "simulated_offline")
        self.assertEqual(report.total_cases, 17)
        self.assertEqual(report.passed_cases, 17)
        self.assertEqual(report.failed_cases, 0)
        self.assertEqual(report.critical_failures, 0)
        self.assertEqual(report.by_split["dev"]["total"], 13)
        self.assertEqual(report.by_split["holdout"]["total"], 4)
        self.assertEqual(
            set(report.by_category),
            {
                "scanner_detection",
                "scanner_false_positive",
                "scanner_partial_coverage",
                "copilot_citation",
                "copilot_abstention",
                "approval_validation",
                "signed_evidence",
            },
        )
        # Reference B25 targets remain explicitly separate from measured baseline size
        self.assertEqual(report.targets.scenario_count_min, 100)
        self.assertEqual(report.targets.scenario_count_max, 150)
        self.assertGreater(report.targets.scenario_count_min, report.total_cases)

        # Filtered splits run independently
        dev_report = run_evaluation_corpus(self.corpus, split="dev")
        holdout_report = run_evaluation_corpus(self.corpus, split="holdout")
        self.assertEqual(dev_report.total_cases, 13)
        self.assertEqual(holdout_report.total_cases, 4)
        self.assertTrue(dev_report.passed and holdout_report.passed)

    def test_cli_fails_nonzero_on_seeded_critical_regressions(self) -> None:
        # 1. Valid corpus exits 0
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = eval_cli(["run", str(CORPUS_PATH), "--json"])
        self.assertEqual(code, 0, err.getvalue())
        parsed_report = json.loads(out.getvalue())
        self.assertTrue(parsed_report["passed"])
        self.assertEqual(parsed_report["critical_failures"], 0)

        # 2. Seeded critical regressions in signed evidence, Copilot citation and holdout approval
        regressions = (
            ("evidence-tampered-artifact-invalid", {"status": "verified_simulated", "verified": True}),
            ("copilot-citation-forged-blocked", {"status": "validated", "codes": []}),
            ("approval-expired-denied", {"status": "approved"}),
        )
        for case_id, bad_expected in regressions:
            with self.subTest(regression=case_id):
                doc: dict[str, Any] = json.loads(self.raw)
                for item in doc["cases"]:
                    if item["id"] == case_id:
                        item["expected"].update(bad_expected)
                with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
                    json.dump(doc, handle)
                    handle.flush()
                    r_out, r_err = io.StringIO(), io.StringIO()
                    with redirect_stdout(r_out), redirect_stderr(r_err):
                        exit_code = eval_cli(["run", handle.name, "--json"])
                self.assertEqual(exit_code, 1)
                report = json.loads(r_out.getvalue())
                self.assertFalse(report["passed"])
                self.assertEqual(report["failed_cases"], 1)
                self.assertEqual(report["critical_failures"], 1)

        # 3. Invalid corpus file exits 2
        bad_out, bad_err = io.StringIO(), io.StringIO()
        with redirect_stdout(bad_out), redirect_stderr(bad_err):
            bad_code = eval_cli(["run", "/nonexistent/corpus.json"])
        self.assertEqual(bad_code, 2)
        self.assertIn("validation failed", bad_err.getvalue())
