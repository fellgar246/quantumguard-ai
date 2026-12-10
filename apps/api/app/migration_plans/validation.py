"""Validate a sealed plan against authorized evidence and reviewed changes."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Literal
from uuid import UUID

from pydantic import computed_field

from app.agents.contracts import (
    CompatibilityEvidence,
    FindingsEvidence,
    RunState,
    SearchEvidence,
)
from app.contracts import Snapshot
from app.knowledge.manifest import ManifestVersion
from app.knowledge.retrieval_contract import Citation
from app.migration_plans.contracts import (
    CompatibilityCheck,
    MigrationPlanContent,
    PlanAction,
    PlanRecord,
    parse_plan_revision,
)
from app.migration_plans.safety import SafetyCode, ValidationPolicy, unsafe_text
from app.scanner_contract import Digest

type Disposition = Literal["needs_review", "blocked"]
type CheckStatus = Literal["passed", "needs_review", "blocked", "not_evaluated"]
type Section = Literal[
    "steps", "test_plan", "rollback", "citations", "compatibility_checks"
]
type IssueCode = (
    SafetyCode
    | Literal[
        "invalid_revision",
        "scope_mismatch",
        "policy_mismatch",
        "run_unavailable",
        "findings_unavailable",
        "corpus_unavailable",
        "citation_missing",
        "citation_unavailable",
        "citation_provenance_mismatch",
        "compatibility_unavailable",
        "compatibility_unsupported",
        "compatibility_evidence_missing",
        "compatibility_target_mismatch",
        "unreferenced_compatibility_check",
        "algorithm_purpose_mismatch",
        "change_not_reviewed",
        "unreferenced_action",
        "unresolved_unknowns",
    ]
)


@dataclass(frozen=True)
class Issue:
    code: IssueCode
    disposition: Disposition
    section: Section | None = None
    index: int | None = None


class Check(PlanRecord):
    evaluated: bool = True
    issues: tuple[Issue, ...] = ()

    @computed_field  # type: ignore[prop-decorator]
    @property
    def status(self) -> CheckStatus:
        if not self.evaluated:
            return "not_evaluated"
        if any(issue.disposition == "blocked" for issue in self.issues):
            return "blocked"
        return "needs_review" if self.issues else "passed"


_NOT_EVALUATED = Check(evaluated=False)
_KEY_ESTABLISHMENT_ONLY = frozenset(
    {"ml-kem", "ml-kem-512", "ml-kem-768", "ml-kem-1024"}
)
_SIGNATURE_ONLY = frozenset(
    {"ml-dsa", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa"}
)


class ValidationReport(PlanRecord):
    plan_hash: Digest | None = None
    format: Check
    context: Check = _NOT_EVALUATED
    citations: Check = _NOT_EVALUATED
    compatibility: Check = _NOT_EVALUATED
    safety: Check = _NOT_EVALUATED

    @computed_field  # type: ignore[prop-decorator]
    @property
    def status(self) -> Literal["validated", "needs_review", "blocked"]:
        statuses = {
            check.status
            for check in (
                self.format,
                self.context,
                self.citations,
                self.compatibility,
                self.safety,
            )
        }
        if "blocked" in statuses:
            return "blocked"
        if statuses == {"passed"}:
            return "validated"
        return "needs_review"


@dataclass(frozen=True)
class ValidationContext:
    """Server-resolved inputs from the authorized scope and current active versions."""

    run: RunState
    snapshot_id: Snapshot
    repository_id: UUID | None
    active_corpus_sha256: Digest | None
    active_matrix_version: ManifestVersion | None
    policy: ValidationPolicy


def _context_issues(
    plan: MigrationPlanContent, context: ValidationContext
) -> tuple[Issue, ...]:
    run = context.run
    if (
        run.run_id != plan.source_run_id
        or run.scope.organization_id != plan.tenant_id
        or run.scope.application_id != plan.application_id
        or run.provider != plan.provider
        or context.snapshot_id != plan.snapshot_id
        or context.repository_id != plan.repository_id
    ):
        return (Issue("scope_mismatch", "blocked"),)
    if (
        context.policy.version != plan.policy_version
        or context.policy.digest() != plan.policy_sha256
    ):
        return (Issue("policy_mismatch", "blocked"),)
    issues: list[Issue] = []
    if run.state != "draft_ready":
        issues.append(Issue("run_unavailable", "needs_review"))
    if plan.assessment_id is not None:
        pages = tuple(
            item
            for item in run.evidence
            if isinstance(item, FindingsEvidence)
            and item.assessment_id == plan.assessment_id
        )
        if not pages or not set(plan.finding_ids).issubset(
            key for page in pages for key in page.finding_ids
        ):
            issues.append(Issue("findings_unavailable", "needs_review"))
    return tuple(issues)


def retrieved_citations(
    run: RunState, corpus_version: str
) -> dict[str, list[Citation]]:
    retrieved: dict[str, list[Citation]] = {}
    for record in run.evidence:
        if (
            isinstance(record, SearchEvidence)
            and record.corpus_sha256 == corpus_version
        ):
            for citation in record.citations:
                retrieved.setdefault(citation.chunk_id, []).append(citation)
    return retrieved


def _citation_issues(
    plan: MigrationPlanContent, context: ValidationContext
) -> tuple[Issue, ...]:
    issues = [
        Issue("citation_missing", "needs_review", "steps", index)
        for index, step in enumerate(plan.steps)
        if not step.citation_ids
    ]
    if context.active_corpus_sha256 != plan.corpus_version:
        return (*issues, Issue("corpus_unavailable", "needs_review"))
    retrievable = retrieved_citations(context.run, plan.corpus_version)
    for index, citation in enumerate(plan.citations):
        matching = retrievable.get(citation.chunk_id, [])
        if not matching:
            issues.append(
                Issue("citation_unavailable", "needs_review", "citations", index)
            )
        elif any(item != citation for item in matching):
            issues.append(
                Issue("citation_provenance_mismatch", "blocked", "citations", index)
            )
    return tuple(issues)


def _compatibility_key(
    value: CompatibilityCheck | CompatibilityEvidence,
) -> tuple[str, str, str, str]:
    return value.library_id, value.library_version, value.algorithm_id, value.purpose


def _compatibility_issues(
    plan: MigrationPlanContent, context: ValidationContext
) -> tuple[Issue, ...]:
    issues: list[Issue] = []
    decisions = [
        item for item in context.run.evidence if isinstance(item, CompatibilityEvidence)
    ]
    checks = {item.id: item for item in plan.compatibility_checks}
    referenced_ids = {
        key for step in plan.steps for key in step.compatibility_check_ids
    }
    for index, check in enumerate(plan.compatibility_checks):
        location: Section = "compatibility_checks"
        if (
            check.algorithm_id in _KEY_ESTABLISHMENT_ONLY
            and check.purpose != "key_establishment"
        ) or (check.algorithm_id in _SIGNATURE_ONLY and check.purpose != "signature"):
            issues.append(
                Issue("algorithm_purpose_mismatch", "blocked", location, index)
            )
            continue
        matching = [
            item
            for item in decisions
            if _compatibility_key(item) == _compatibility_key(check)
            and item.matrix_version
            == plan.compatibility_matrix_version
            == context.active_matrix_version
        ]
        if any(item.disposition == "unsupported" for item in matching):
            issues.append(
                Issue("compatibility_unsupported", "blocked", location, index)
            )
        elif not matching or check.purpose == "unknown":
            issues.append(
                Issue("compatibility_unavailable", "needs_review", location, index)
            )
        elif any(item.citation_id not in check.citation_ids for item in matching):
            issues.append(
                Issue("compatibility_evidence_missing", "needs_review", location, index)
            )
        if check.id not in referenced_ids:
            issues.append(
                Issue(
                    "unreferenced_compatibility_check", "needs_review", location, index
                )
            )
    for index, step in enumerate(plan.steps):
        referenced = tuple(checks[key] for key in step.compatibility_check_ids)
        if step.target.kind == "library" and not any(
            (check.library_id, check.library_version)
            == (step.target.id, step.target.version)
            for check in referenced
        ):
            issues.append(
                Issue("compatibility_target_mismatch", "needs_review", "steps", index)
            )
        if any(
            not set(check.citation_ids).issubset(step.citation_ids)
            for check in referenced
        ):
            issues.append(
                Issue("compatibility_evidence_missing", "needs_review", "steps", index)
            )
    return tuple(issues)


def _safety_issues(
    plan: MigrationPlanContent, policy: ValidationPolicy
) -> tuple[Issue, ...]:
    issues: list[Issue] = []
    for code in _unsafe_fields(
        (plan.summary, *plan.assumptions, *plan.unknowns, *plan.prerequisites)
    ):
        issues.append(Issue(code, "blocked"))
    if plan.unknowns:
        issues.append(Issue("unresolved_unknowns", "needs_review"))
    reviewed = {item.step.id: item for item in policy.reviewed_steps}
    checks = {item.id: item for item in plan.compatibility_checks}
    for index, step in enumerate(plan.steps):
        for code in _unsafe_fields((step.objective, step.proposed_change, step.impact)):
            issues.append(Issue(code, "blocked", "steps", index))
        allowed = reviewed.get(step.id)
        tests = tuple(action for action in plan.test_plan if action.id in step.test_ids)
        rollback = tuple(
            action for action in plan.rollback if action.id in step.rollback_ids
        )
        compatibility = tuple(checks[key] for key in step.compatibility_check_ids)
        if allowed is None or (step, tests, rollback, compatibility) != (
            allowed.step,
            allowed.test_plan,
            allowed.rollback,
            allowed.compatibility_checks,
        ):
            issues.append(Issue("change_not_reviewed", "needs_review", "steps", index))
    issues.extend(
        _action_issues(
            "test_plan",
            plan.test_plan,
            {key for step in plan.steps for key in step.test_ids},
        )
    )
    issues.extend(
        _action_issues(
            "rollback",
            plan.rollback,
            {key for step in plan.steps for key in step.rollback_ids},
        )
    )
    return tuple(issues)


def _action_issues(
    section: Literal["test_plan", "rollback"],
    actions: tuple[PlanAction, ...],
    referenced: set[str],
) -> Iterator[Issue]:
    for index, action in enumerate(actions):
        for code in _unsafe_fields((action.instruction, action.expected_result)):
            yield Issue(code, "blocked", section, index)
        if action.id not in referenced:
            yield Issue("unreferenced_action", "needs_review", section, index)


def _unsafe_fields(values: tuple[str, ...]) -> tuple[SafetyCode, ...]:
    return tuple(sorted({code for value in values for code in unsafe_text(value)}))


def validate_plan(raw: bytes | str, context: ValidationContext) -> ValidationReport:
    """Return stable check outcomes without fetching URLs or returning untrusted text."""
    try:
        revision = parse_plan_revision(raw)
    except (ValueError, RecursionError):
        return ValidationReport(
            format=Check(issues=(Issue("invalid_revision", "blocked"),))
        )
    plan = revision.content
    scope = Check(issues=_context_issues(plan, context))
    if scope.status == "blocked":
        return ValidationReport(
            plan_hash=revision.plan_hash, format=Check(), context=scope
        )
    return ValidationReport(
        plan_hash=revision.plan_hash,
        format=Check(),
        context=scope,
        citations=Check(issues=_citation_issues(plan, context)),
        compatibility=Check(issues=_compatibility_issues(plan, context)),
        safety=Check(issues=_safety_issues(plan, context.policy)),
    )
