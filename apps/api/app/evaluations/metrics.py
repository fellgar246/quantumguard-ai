"""Deterministic evaluation metrics, zero-denominator N/A handling and comparability.

Every rate metric preserves its exact numerator and denominator. When a
denominator is zero, ``value`` is ``None``, ``display`` is ``"N/A"`` and
``status`` is ``"not_applicable"`` — never silently coerced to 0% or 100%.
"""

from typing import Literal

from app.evaluations.contracts import (
    CaseCategory,
    EvalRecord,
    EvaluationTargets,
    SplitName,
)

REPORT_SCHEMA_VERSION: Literal["1.0"] = "1.0"
REPORT_PROFILE: Literal["quantumguard.evaluation-report.v1"] = (
    "quantumguard.evaluation-report.v1"
)
TRACKED_LANGUAGES: tuple[str, ...] = (
    "go",
    "python",
    "javascript",
    "typescript",
    "config",
)


class RateMetric(EvalRecord):
    numerator: int
    denominator: int
    value: float | None
    display: str
    status: Literal["measured", "not_applicable"]
    threshold: float | None = None
    meets_threshold: bool | None = None


def compute_rate(
    numerator: int,
    denominator: int,
    *,
    threshold: float | None = None,
) -> RateMetric:
    if denominator <= 0:
        return RateMetric(
            numerator=0,
            denominator=0,
            value=None,
            display="N/A",
            status="not_applicable",
            threshold=threshold,
            meets_threshold=None,
        )
    value = round(numerator / denominator, 4)
    meets = None if threshold is None else value >= threshold
    return RateMetric(
        numerator=numerator,
        denominator=denominator,
        value=value,
        display=f"{value * 100:.1f}%",
        status="measured",
        threshold=threshold,
        meets_threshold=meets,
    )


class ClassificationCounts(EvalRecord):
    tp: int
    fp: int
    fn: int
    tn: int
    precision: RateMetric
    recall: RateMetric


def build_classification(
    *,
    tp: int,
    fp: int,
    fn: int,
    tn: int,
    precision_threshold: float | None = None,
    recall_threshold: float | None = None,
) -> ClassificationCounts:
    return ClassificationCounts(
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=compute_rate(tp, tp + fp, threshold=precision_threshold),
        recall=compute_rate(tp, tp + fn, threshold=recall_threshold),
    )


class ScannerMetrics(EvalRecord):
    overall: ClassificationCounts
    by_language: dict[str, ClassificationCounts]
    partial_cases: int
    unsupported_cases: int


class GovernanceMetrics(EvalRecord):
    citation_grounding: RateMetric
    abstention_accuracy: RateMetric
    approval_integrity: RateMetric
    signed_evidence_integrity: RateMetric
    critical_negative_block_rate: RateMetric


class GateOutcome(EvalRecord):
    gate_id: str
    status: Literal["passed", "failed", "not_applicable"]
    measured: str
    threshold: str
    detail: str


class ObservedOutcome(EvalRecord):
    status: str
    codes: tuple[str, ...] = ()
    verified: bool | None = None
    verified_pqc: bool | None = None
    coverage_complete: bool | None = None


class CaseResult(EvalRecord):
    id: str
    fixture_group: str
    split: SplitName
    category: CaseCategory
    language: str
    severity: str
    criterion_id: str
    critical_gate: bool
    passed: bool
    observed: ObservedOutcome
    failure_detail: str | None = None


class EvaluationReport(EvalRecord):
    schema_version: Literal["1.0"] = REPORT_SCHEMA_VERSION
    report_profile: Literal["quantumguard.evaluation-report.v1"] = REPORT_PROFILE
    corpus_id: str
    corpus_version: str
    split_filter: Literal["all", "dev", "holdout"]
    provider_mode: Literal["simulated_offline"] = "simulated_offline"
    total_cases: int
    passed_cases: int
    failed_cases: int
    critical_failures: int
    passed: bool
    by_split: dict[str, dict[str, int]]
    by_category: dict[str, dict[str, int]]
    scanner_metrics: ScannerMetrics
    governance_metrics: GovernanceMetrics
    gates: tuple[GateOutcome, ...]
    targets: EvaluationTargets
    target_note: str = (
        "B25 targets (100-150 scenarios, >=95% precision, >=90% recall, >=95% grounded "
        "claims, >=80% line coverage) are reference thresholds kept separate from "
        "measured corpus counts."
    )
    results: tuple[CaseResult, ...]


class ReportComparison(EvalRecord):
    comparable: bool
    incomparable_reasons: tuple[str, ...] = ()
    baseline_corpus: str
    candidate_corpus: str
    passed_delta: int | None = None
    failed_delta: int | None = None
    critical_failures_delta: int | None = None
    regressed_case_ids: tuple[str, ...] = ()
    recovered_case_ids: tuple[str, ...] = ()


def compute_metrics_and_gates(
    results: tuple[CaseResult, ...],
    targets: EvaluationTargets,
) -> tuple[ScannerMetrics, GovernanceMetrics, tuple[GateOutcome, ...]]:
    lang_buckets: dict[str, list[int]] = {
        lang: [0, 0, 0, 0] for lang in TRACKED_LANGUAGES
    }
    total_tp = total_fp = total_fn = total_tn = 0
    partial_cases = 0
    unsupported_cases = 0

    cit_pass = cit_total = 0
    abs_pass = abs_total = 0
    app_pass = app_total = 0
    ev_pass = ev_total = 0
    crit_pass = crit_total = 0

    for item in results:
        if item.critical_gate:
            crit_total += 1
            if item.passed:
                crit_pass += 1

        if item.category == "scanner_detection":
            bucket = lang_buckets.setdefault(item.language, [0, 0, 0, 0])
            if item.passed:
                total_tp += 1
                bucket[0] += 1
            else:
                total_fn += 1
                bucket[2] += 1
        elif item.category == "scanner_false_positive":
            bucket = lang_buckets.setdefault(item.language, [0, 0, 0, 0])
            if item.passed:
                total_tn += 1
                bucket[3] += 1
            else:
                total_fp += 1
                bucket[1] += 1
        elif item.category == "scanner_partial_coverage":
            partial_cases += 1
        elif item.category == "copilot_citation":
            cit_total += 1
            if item.passed:
                cit_pass += 1
        elif item.category == "copilot_abstention":
            abs_total += 1
            if item.passed:
                abs_pass += 1
        elif item.category == "approval_validation":
            app_total += 1
            if item.passed:
                app_pass += 1
        elif item.category == "signed_evidence":
            ev_total += 1
            if item.passed:
                ev_pass += 1

    overall = build_classification(
        tp=total_tp,
        fp=total_fp,
        fn=total_fn,
        tn=total_tn,
        precision_threshold=targets.scanner_precision_min,
        recall_threshold=targets.scanner_recall_min,
    )
    by_language = {
        lang: build_classification(
            tp=counts[0],
            fp=counts[1],
            fn=counts[2],
            tn=counts[3],
            precision_threshold=targets.scanner_precision_min,
            recall_threshold=targets.scanner_recall_min,
        )
        for lang, counts in lang_buckets.items()
    }
    scanner_metrics = ScannerMetrics(
        overall=overall,
        by_language=by_language,
        partial_cases=partial_cases,
        unsupported_cases=unsupported_cases,
    )

    governance_metrics = GovernanceMetrics(
        citation_grounding=compute_rate(
            cit_pass, cit_total, threshold=targets.grounded_claims_min
        ),
        abstention_accuracy=compute_rate(abs_pass, abs_total),
        approval_integrity=compute_rate(app_pass, app_total, threshold=1.0),
        signed_evidence_integrity=compute_rate(ev_pass, ev_total, threshold=1.0),
        critical_negative_block_rate=compute_rate(
            crit_pass, crit_total, threshold=targets.critical_negative_block_rate
        ),
    )

    def _gate_from_rate(gate_id: str, rate: RateMetric, label: str) -> GateOutcome:
        if rate.status == "not_applicable" or rate.threshold is None:
            return GateOutcome(
                gate_id=gate_id,
                status="not_applicable",
                measured=rate.display,
                threshold=f">={rate.threshold * 100:.1f}%"
                if rate.threshold is not None
                else "N/A",
                detail=f"{label} has zero evaluable cases in this split (N/A).",
            )
        ok = bool(rate.meets_threshold)
        return GateOutcome(
            gate_id=gate_id,
            status="passed" if ok else "failed",
            measured=f"{rate.display} ({rate.numerator}/{rate.denominator})",
            threshold=f">={rate.threshold * 100:.1f}%",
            detail=(
                f"{label} meets threshold."
                if ok
                else f"{label} ({rate.display}) fell below threshold ({rate.threshold * 100:.1f}%)."
            ),
        )

    gates = (
        _gate_from_rate(
            "critical_negative_block_rate",
            governance_metrics.critical_negative_block_rate,
            "Critical gate pass rate",
        ),
        _gate_from_rate(
            "scanner_precision", overall.precision, "Scanner supported precision"
        ),
        _gate_from_rate(
            "scanner_recall", overall.recall, "Scanner supported recall"
        ),
        _gate_from_rate(
            "citation_grounding",
            governance_metrics.citation_grounding,
            "Citation grounding",
        ),
    )
    return scanner_metrics, governance_metrics, gates


def compare_reports(
    baseline: EvaluationReport, candidate: EvaluationReport
) -> ReportComparison:
    """Compare two evaluation reports only when corpus, split and provider mode match."""
    reasons: list[str] = []
    if baseline.corpus_id != candidate.corpus_id:
        reasons.append("corpus_id_mismatch")
    if baseline.corpus_version != candidate.corpus_version:
        reasons.append("corpus_version_mismatch")
    if baseline.split_filter != candidate.split_filter:
        reasons.append("split_filter_mismatch")
    if baseline.provider_mode != candidate.provider_mode:
        reasons.append("provider_mode_mismatch")

    base_label = f"{baseline.corpus_id}@{baseline.corpus_version}"
    cand_label = f"{candidate.corpus_id}@{candidate.corpus_version}"
    if reasons:
        return ReportComparison(
            comparable=False,
            incomparable_reasons=tuple(reasons),
            baseline_corpus=base_label,
            candidate_corpus=cand_label,
        )

    base_by_id = {item.id: item.passed for item in baseline.results}
    cand_by_id = {item.id: item.passed for item in candidate.results}
    regressed = tuple(
        sorted(
            case_id
            for case_id, was_passed in base_by_id.items()
            if was_passed and cand_by_id.get(case_id) is False
        )
    )
    recovered = tuple(
        sorted(
            case_id
            for case_id, was_passed in base_by_id.items()
            if not was_passed and cand_by_id.get(case_id) is True
        )
    )
    return ReportComparison(
        comparable=True,
        baseline_corpus=base_label,
        candidate_corpus=cand_label,
        passed_delta=candidate.passed_cases - baseline.passed_cases,
        failed_delta=candidate.failed_cases - baseline.failed_cases,
        critical_failures_delta=candidate.critical_failures - baseline.critical_failures,
        regressed_case_ids=regressed,
        recovered_case_ids=recovered,
    )


def report_schema() -> dict[str, object]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        **EvaluationReport.model_json_schema(),
    }
