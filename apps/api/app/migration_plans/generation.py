"""Materialize and repair defensively reviewed plans from durable B20 evidence."""

from dataclasses import dataclass
from uuid import UUID, uuid5

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import AccessError, Principal, authorized, not_found
from app.agents.contracts import (
    CompatibilityEvidence,
    FindingsEvidence,
    InventoryEvidence,
    RunState,
)
from app.integrations.mock_provider import MOCK_IDENTITY
from app.integrations.provider_contract import ProviderDraft
from app.knowledge.retrieval_contract import Citation
from app.migration_plans import store
from app.migration_plans.contracts import (
    MAX_PLAN_ITEMS,
    CompatibilityCheck,
    MigrationPlanContent,
    MigrationPlanRevision,
    MigrationStep,
    PlanAction,
)
from app.migration_plans.safety import ReviewedStep, ValidationPolicy
from app.migration_plans.validation import (
    ValidationContext,
    retrieved_citations,
    validate_plan,
)
from app.scans import ScanEvidenceSource, read_scan_evidence_source

_REPAIRABLE = frozenset(
    {
        "change_not_reviewed",
        "citation_missing",
        "citation_provenance_mismatch",
        "citation_unavailable",
        "compatibility_evidence_missing",
        "unreferenced_action",
    }
)


@dataclass(frozen=True)
class ReviewEvidence:
    run: RunState
    draft: ProviderDraft
    scan: ScanEvidenceSource
    findings: FindingsEvidence | None
    inputs: store.ValidationInputs
    corpus: str


@dataclass(frozen=True)
class PlanProcedures:
    steps: tuple[MigrationStep, ...]
    citations: tuple[Citation, ...]
    compatibility_checks: tuple[CompatibilityCheck, ...]
    test_plan: tuple[PlanAction, ...]
    rollback: tuple[PlanAction, ...]


def generate_plan(
    request: Request, run_id: UUID, policy: ValidationPolicy | None
) -> MigrationPlanRevision:
    """Materialize revision one once per authorized source run."""
    with authorized(request) as (session, principal):
        store.require_plan_writer(principal)
        checkpoint, run = store.source_checkpoint(
            session, principal.organization_id, run_id
        )
        plan_id = uuid5(run_id, "quantumguard:migration-plan:v1")
        _lock_plan(session, principal, plan_id)
        existing = store.revision_row(session, principal, plan_id, 1)
        if existing is not None:
            sealed = store.decode_revision(existing)
            store.require_repository_grant(session, sealed.content)
            return sealed
        active_policy = _require_policy(policy)
        evidence = _review_evidence(session, checkpoint, run, active_policy)
        procedures = _reviewed_procedures(evidence, active_policy)
        content = MigrationPlanContent(
            plan_id=plan_id,
            revision=1,
            tenant_id=principal.organization_id,
            application_id=run.scope.application_id,
            repository_id=evidence.scan.repository_id,
            snapshot_id=evidence.scan.snapshot,
            source_run_id=run_id,
            provider=run.provider,
            corpus_version=evidence.corpus,
            policy_version=active_policy.version,
            policy_sha256=evidence.inputs.policy_sha256,
            compatibility_matrix_version=evidence.inputs.active_matrix_version,
            assessment_id=evidence.findings.assessment_id
            if evidence.findings
            else None,
            finding_ids=evidence.findings.finding_ids if evidence.findings else (),
            summary=evidence.draft.summary,
            steps=procedures.steps,
            citations=procedures.citations,
            compatibility_checks=procedures.compatibility_checks,
            test_plan=procedures.test_plan,
            rollback=procedures.rollback,
        )
        return store.insert_revision(session, principal, content)


def repair_plan(
    request: Request,
    *,
    plan_id: UUID,
    revision: int,
    plan_hash: str,
    policy: ValidationPolicy | None,
) -> MigrationPlanRevision:
    """Correct repairable evidence or wording using current reviewed policy and append."""
    with authorized(request) as (session, principal):
        store.require_plan_writer(principal)
        _lock_plan(session, principal, plan_id)
        row = store.revision_row(session, principal, plan_id, revision)
        if row is None:
            raise not_found()
        sealed = store.decode_revision(row)
        base = sealed.content
        store.require_repository_grant(session, base)
        if sealed.plan_hash != plan_hash:
            raise AccessError(
                409, "revision_conflict", "The plan hash does not match this revision."
            )
        checkpoint, run = store.source_checkpoint(
            session, principal.organization_id, base.source_run_id, base.application_id
        )
        if revision >= 1 + run.limits.schema_repairs - run.counters.schema_repairs:
            raise AccessError(
                409,
                "repair_limit_reached",
                "This plan has reached the source review's repair limit.",
            )

        active_policy = _require_policy(policy)
        evidence = _review_evidence(session, checkpoint, run, active_policy)
        ctx = evidence.inputs
        if (
            base.corpus_version != ctx.active_corpus_sha256
            or base.compatibility_matrix_version != ctx.active_matrix_version
            or base.policy_sha256 != ctx.policy_sha256
            or base.repository_id != evidence.scan.repository_id
            or base.snapshot_id != evidence.scan.snapshot
        ):
            raise AccessError(
                409,
                "repair_context_changed",
                "Start a new review for the current evidence and policy.",
            )
        recorded = store.validation_row(
            session, principal, plan_id, revision, ctx.digest()
        )
        if recorded is None:
            raise AccessError(
                409,
                "repair_validation_required",
                "Validate this revision with the current inputs before repairing it.",
            )
        report = store.decode_validation(recorded).report
        issues = {
            issue.code
            for check in (
                report.format,
                report.context,
                report.citations,
                report.compatibility,
                report.safety,
            )
            for issue in check.issues
        }
        if report.status == "validated":
            raise AccessError(
                409, "repair_not_needed", "This revision passed validation."
            )
        if not issues or not issues.issubset(_REPAIRABLE):
            raise AccessError(
                409,
                "repair_unavailable",
                "This revision requires review before its evidence or safety issues can be resolved.",
            )
        procedures = _reviewed_procedures(
            evidence, active_policy, tuple(step.id for step in base.steps)
        )
        content = base.model_copy(
            update={
                "revision": revision + 1,
                "steps": procedures.steps,
                "citations": procedures.citations,
                "compatibility_checks": procedures.compatibility_checks,
                "test_plan": procedures.test_plan,
                "rollback": procedures.rollback,
            }
        )
        candidate = MigrationPlanRevision.seal(content, sealed.metadata)
        checked = validate_plan(
            candidate.model_dump_json(),
            ValidationContext(
                run,
                evidence.scan.snapshot,
                evidence.scan.repository_id,
                ctx.active_corpus_sha256,
                ctx.active_matrix_version,
                active_policy,
            ),
        )
        if checked.status != "validated":
            raise AccessError(
                409,
                "repair_unavailable",
                "The reviewed changes could not resolve all validation issues.",
            )
        return store.insert_revision(session, principal, candidate.content)


def _require_policy(policy: ValidationPolicy | None) -> ValidationPolicy:
    if policy is None:
        raise AccessError(
            503,
            "validation_policy_unavailable",
            "The validation policy is unavailable.",
        )
    return policy


def _lock_plan(session: Session, principal: Principal, plan_id: UUID) -> None:
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 21))"),
        {"key": f"migration-plan:{principal.organization_id}:{plan_id}"},
    )


def _review_evidence(
    session: Session, checkpoint: int, run: RunState, policy: ValidationPolicy
) -> ReviewEvidence:
    if run.state == "abstained":
        message = (
            "The source review could not use the provider quota."
            if run.abstention_reason in {"quota_unavailable", "quota_exhausted"}
            else "The source review abstained and produced no plan draft."
        )
        raise AccessError(409, "review_abstained", message)
    if run.state != "draft_ready" or run.draft is None or run.provider != MOCK_IDENTITY:
        raise AccessError(
            409,
            "review_not_ready",
            "A completed mock review is required to generate a plan.",
        )
    inventories = [item for item in run.evidence if isinstance(item, InventoryEvidence)]
    if len(inventories) != 1:
        raise AccessError(
            409,
            "plan_evidence_insufficient",
            "The review must include an authorized inventory snapshot.",
        )
    inventory = inventories[0]
    scan = read_scan_evidence_source(
        session,
        run.scope.organization_id,
        inventory.scan_id,
        application_id=run.scope.application_id,
        require_current_authorization=True,
    )
    if inventory.snapshot != scan.snapshot:
        raise AccessError(
            409,
            "plan_evidence_insufficient",
            "The inventory snapshot does not match its review.",
        )
    findings = next(
        (item for item in run.evidence if isinstance(item, FindingsEvidence)), None
    )
    if findings is not None and not session.scalar(
        text("""
            SELECT 1 FROM quantumguard.risk_assessments
            WHERE organization_id = :org AND application_id = :app
                AND id = :assessment AND approved_snapshot = :snapshot
        """),
        {
            "org": run.scope.organization_id,
            "app": run.scope.application_id,
            "assessment": findings.assessment_id,
            "snapshot": scan.snapshot,
        },
    ):
        raise AccessError(
            409,
            "plan_evidence_insufficient",
            "The findings do not belong to the reviewed snapshot.",
        )
    inputs = store.validation_inputs(session, checkpoint, policy)
    if inputs.active_corpus_sha256 is None:
        raise AccessError(
            409,
            "plan_evidence_insufficient",
            "The review requires an active evidence corpus.",
        )
    return ReviewEvidence(
        run, run.draft, scan, findings, inputs, inputs.active_corpus_sha256
    )


def _supported(check: CompatibilityCheck, evidence: ReviewEvidence) -> bool:
    matching = [
        item
        for item in evidence.run.evidence
        if isinstance(item, CompatibilityEvidence)
        and item.matrix_version == evidence.inputs.active_matrix_version
        and (item.library_id, item.library_version, item.algorithm_id, item.purpose)
        == (check.library_id, check.library_version, check.algorithm_id, check.purpose)
    ]
    return bool(matching) and all(
        item.disposition == "supported" and item.citation_id in check.citation_ids
        for item in matching
    )


def _merge_ordered[T: (PlanAction, CompatibilityCheck)](
    existing: dict[str, T],
    records: tuple[T, ...],
) -> None:
    for item in records:
        if existing.setdefault(item.id, item) != item:
            raise AccessError(
                409, "plan_evidence_insufficient", "The reviewed procedures conflict."
            )
    if len(existing) > MAX_PLAN_ITEMS:
        raise AccessError(
            409,
            "plan_evidence_insufficient",
            "The reviewed procedures exceed the plan size limit.",
        )


def _reviewed_procedures(
    evidence: ReviewEvidence,
    policy: ValidationPolicy,
    selected: tuple[str, ...] | None = None,
) -> PlanProcedures:
    retrieved = retrieved_citations(evidence.run, evidence.corpus)
    citations = {
        key: matches[0]
        for key, matches in retrieved.items()
        if all(item == matches[0] for item in matches)
    }
    candidates: dict[str, tuple[ReviewedStep, str]] = {}
    for item in sorted(policy.reviewed_steps, key=lambda item: item.step.id):
        cited = set(item.step.citation_ids)
        recommendation = next(
            (
                entry
                for entry in evidence.draft.recommendations
                if cited.issubset(entry.citation_ids)
            ),
            None,
        )
        target = item.step.target
        if target.kind == "library" and not any(
            (check.library_id, check.library_version) == (target.id, target.version)
            for check in item.compatibility_checks
        ):
            continue
        if (
            recommendation is not None
            and cited.issubset(citations)
            and all(_supported(check, evidence) for check in item.compatibility_checks)
        ):
            candidates[item.step.id] = item, recommendation.summary
    if selected is None:
        order: list[str] = []
        admitted: set[str] = set()
        for _ in range(MAX_PLAN_ITEMS):
            ready = next(
                (
                    key
                    for key, (item, _) in candidates.items()
                    if key not in admitted and admitted.issuperset(item.step.depends_on)
                ),
                None,
            )
            if ready is None:
                break
            order.append(ready)
            admitted.add(ready)
        chosen = tuple(order)
    else:
        chosen = selected
    if not chosen or not set(chosen).issubset(candidates):
        raise AccessError(
            409,
            "plan_evidence_insufficient",
            "The source review did not support the reviewed plan steps.",
        )

    tests: dict[str, PlanAction] = {}
    rollback: dict[str, PlanAction] = {}
    checks: dict[str, CompatibilityCheck] = {}
    steps: list[MigrationStep] = []
    for key in chosen:
        item, objective = candidates[key]
        steps.append(
            item.step.model_copy(update={"objective": objective})
            if selected is None
            else item.step
        )
        _merge_ordered(tests, item.test_plan)
        _merge_ordered(rollback, item.rollback)
        _merge_ordered(checks, item.compatibility_checks)
    return PlanProcedures(
        tuple(steps),
        tuple(
            citations[key]
            for key in sorted({key for step in steps for key in step.citation_ids})
        ),
        tuple(checks.values()),
        tuple(tests.values()),
        tuple(rollback.values()),
    )
