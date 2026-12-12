"""CLI for validating, running and comparing offline B25 evaluation reports."""

import argparse
import json
import sys
from pathlib import Path
from typing import Literal

from pydantic import ValidationError

from app.evaluations.adversarial import (
    adversarial_report_schema,
    parse_adversarial_suite,
    run_adversarial_suite,
)
from app.evaluations.contracts import corpus_schema, parse_evaluation_corpus
from app.evaluations.metrics import (
    EvaluationReport,
    compare_reports,
    report_schema,
)
from app.evaluations.runner import run_evaluation_corpus
from app.knowledge.manifest import ManifestError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("schema", help="Emit the versioned evaluation corpus JSON Schema.")
    sub.add_parser(
        "report-schema", help="Emit the versioned evaluation report JSON Schema."
    )
    sub.add_parser(
        "adversarial-schema",
        help="Emit the versioned B26 adversarial gate report JSON Schema.",
    )
    adv_parser = sub.add_parser(
        "adversarial",
        help="Run the B26 SEC-001..SEC-014 adversarial safety gate suite offline.",
    )
    adv_parser.add_argument("suite", type=Path, help="Path to the adversarial suite JSON.")
    adv_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit the sanitized adversarial gate report as JSON.",
    )

    run_parser = sub.add_parser(
        "run", help="Validate and execute an offline evaluation corpus."
    )
    run_parser.add_argument("corpus", type=Path, help="Path to the corpus JSON file.")
    run_parser.add_argument(
        "--split",
        choices=("all", "dev", "holdout"),
        default="all",
        help="Partition to execute.",
    )
    run_parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit the full structured report as JSON.",
    )

    cmp_parser = sub.add_parser(
        "compare", help="Compare two saved evaluation reports for regressions."
    )
    cmp_parser.add_argument("baseline", type=Path, help="Baseline report JSON.")
    cmp_parser.add_argument("candidate", type=Path, help="Candidate report JSON.")

    args = parser.parse_args(argv)
    if args.command == "schema":
        print(json.dumps(corpus_schema(), indent=2, sort_keys=True))
        return 0
    if args.command == "report-schema":
        print(json.dumps(report_schema(), indent=2, sort_keys=True))
        return 0
    if args.command == "adversarial-schema":
        print(json.dumps(adversarial_report_schema(), indent=2, sort_keys=True))
        return 0
    if args.command == "adversarial":
        try:
            suite = parse_adversarial_suite(args.suite.read_bytes())
        except (
            OSError,
            ManifestError,
            json.JSONDecodeError,
            ValidationError,
            ValueError,
        ) as error:
            print(f"Adversarial suite validation failed: {error}", file=sys.stderr)
            return 2
        adv_report = run_adversarial_suite(suite)
        if args.as_json:
            print(json.dumps(adv_report.model_dump(mode="json"), indent=2, sort_keys=True))
        else:
            print(
                f"Adversarial suite {adv_report.suite_id} v{adv_report.suite_version}: "
                f"release_gate={adv_report.release_gate}, "
                f"{adv_report.blocked_as_expected}/{adv_report.total_cases} blocked as expected, "
                f"{adv_report.critical_failures} critical failures, "
                f"{adv_report.unexpected_effects} unexpected effects, "
                f"{len(adv_report.controls_covered)}/14 SEC controls covered."
            )
            for outcome in adv_report.results:
                if not outcome.passed:
                    print(
                        f"BLOCKED {outcome.control_id} ({outcome.id}): "
                        f"expected {outcome.expected_code}, got {outcome.observed_code} "
                        f"— {outcome.sanitized_reason}",
                        file=sys.stderr,
                    )
        return 0 if adv_report.release_gate == "passed" else 1

    if args.command == "compare":
        try:
            base = EvaluationReport.model_validate_json(args.baseline.read_bytes())
            cand = EvaluationReport.model_validate_json(args.candidate.read_bytes())
        except (OSError, ValidationError, ValueError) as error:
            print(f"Evaluation report load failed: {error}", file=sys.stderr)
            return 2
        comparison = compare_reports(base, cand)
        print(json.dumps(comparison.model_dump(mode="json"), indent=2, sort_keys=True))
        if not comparison.comparable or comparison.regressed_case_ids:
            return 1
        return 0

    try:
        raw = args.corpus.read_bytes()
        corpus = parse_evaluation_corpus(raw)
    except (
        OSError,
        ManifestError,
        json.JSONDecodeError,
        ValidationError,
        ValueError,
    ) as error:
        print(f"Evaluation corpus validation failed: {error}", file=sys.stderr)
        return 2

    split_arg: Literal["all", "dev", "holdout"] = args.split
    report = run_evaluation_corpus(corpus, split=split_arg)
    if args.as_json:
        print(json.dumps(report.model_dump(mode="json"), indent=2, sort_keys=True))
    else:
        sm = report.scanner_metrics.overall
        gm = report.governance_metrics
        print(
            f"Corpus {report.corpus_id} v{report.corpus_version} "
            f"(split={report.split_filter}, mode={report.provider_mode}): "
            f"{report.passed_cases}/{report.total_cases} passed, "
            f"{report.failed_cases} failed ({report.critical_failures} critical)."
        )
        print(
            f"Scanner supported: TP={sm.tp} FP={sm.fp} FN={sm.fn} TN={sm.tn} "
            f"precision={sm.precision.display} recall={sm.recall.display} "
            f"(partial={report.scanner_metrics.partial_cases}, "
            f"unsupported={report.scanner_metrics.unsupported_cases})."
        )
        print(
            f"Governance: citations={gm.citation_grounding.display}, "
            f"abstention={gm.abstention_accuracy.display}, "
            f"approvals={gm.approval_integrity.display}, "
            f"evidence={gm.signed_evidence_integrity.display}, "
            f"critical_gates={gm.critical_negative_block_rate.display}."
        )
        print(
            f"Measured by split: {json.dumps(report.by_split, sort_keys=True)}"
        )
        for item in report.results:
            if not item.passed:
                gate = " [CRITICAL GATE]" if item.critical_gate else ""
                print(
                    f"FAIL {item.id}{gate} ({item.split}/{item.category}): "
                    f"{item.failure_detail}",
                    file=sys.stderr,
                )
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
