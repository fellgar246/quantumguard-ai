"""CLI for validating, running and comparing offline B25 evaluation reports."""

import argparse
import json
import sys
from pathlib import Path
from typing import Literal

from pydantic import ValidationError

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
