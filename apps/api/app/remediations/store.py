"""Claim an approval, then patch, check, rescan and reassess one lab fixture.

The approval is claimed once, in the transaction that records the remediation.
Execution runs in a second transaction that takes the approval lock again and
revalidates the binding immediately before the only effect: a patch over a copy
of the fixture, a derived grant for its snapshot and a queued rescan. A failure
between the two transactions leaves a claimed remediation that a replay resumes.
"""

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from fastapi import Request
from sqlalchemy import RowMapping, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.access import AccessError, Principal, audit, authorized, not_found
from app.approvals.store import (
    ApprovalState,
    check_binding,
    claim_in_session,
    database_now,
    load_review,
    load_state,
    lock,
)
from app.cbom_versions import compare_versions, publish_version, read_versions
from app.migration_plans.safety import ValidationPolicy
from app.migration_plans.store import require_plan_writer
from app.remediations.contracts import (
    CheckView,
    DenialCode,
    PatchView,
    ReassessmentView,
    RemediationPermissions,
    RemediationStatus,
    RemediationTemplateView,
    RemediationView,
    RescanView,
)
from app.remediations.lab import LabError, render_patch, select_template, template
from app.scan_jobs import enqueue_scan
from app.scans import scan_record

logger = logging.getLogger("uvicorn.error.quantumguard.remediation")

GRANT_HOURS = 24
REMEDIATION_SQL = """
    SELECT * FROM quantumguard.remediations
    WHERE organization_id = :org AND id = :id
"""
EVENTS_SQL = """
    SELECT * FROM quantumguard.remediation_events
    WHERE organization_id = :org AND remediation_id = :id
"""


@dataclass(frozen=True)
class Started:
    remediation_id: UUID
    created: bool


def remediation_denied(
    status: int, code: str, detail: str, resource_id: UUID | None = None
) -> AccessError:
    logger.info("remediation.denied code=%s", code)
    return AccessError(status, code, detail, resource_id=resource_id)


def start_remediation(
    request: Request,
    *,
    approval_id: UUID,
    expected_binding: str,
    policy: ValidationPolicy | None,
) -> Started:
    """Claim the approval and record the remediation, or return the existing one."""
    with authorized(request) as (session, principal):
        require_plan_writer(principal)
        lock(session, f"approval:{principal.organization_id}:{approval_id}")
        existing = (
            session.execute(
                text("""
                SELECT id, requested_by, binding_sha256 FROM quantumguard.remediations
                WHERE organization_id = :org AND approval_id = :approval
            """),
                {"org": principal.organization_id, "approval": approval_id},
            )
            .mappings()
            .one_or_none()
        )
        if existing is not None:
            if existing["binding_sha256"] != expected_binding:
                raise remediation_denied(
                    409,
                    "approval_conflict",
                    "The approval changed after it was displayed. Review it again.",
                    approval_id,
                )
            if existing["requested_by"] != principal.user_id:
                raise remediation_denied(
                    409,
                    "approval_claimed",
                    "Another operator already claimed this approval.",
                    approval_id,
                )
            return Started(existing["id"], created=False)
        review = load_review(session, principal, approval_id, policy)
        check_binding(review.state, expected_binding)
        plan = review.revision.content
        try:
            item, _ = select_template(plan)
        except LabError:
            raise remediation_denied(
                422,
                "template_unavailable",
                "No reviewed lab template covers this plan.",
                approval_id,
            ) from None
        if plan.repository_id is None:
            raise remediation_denied(
                422,
                "template_unavailable",
                "Lab remediation requires a repository snapshot.",
                approval_id,
            )
        claim_in_session(
            session, request, principal, approval_id, expected_binding, policy
        )
        remediation_id = uuid4()
        binding = review.state.facts.binding
        insert(
            session,
            """
            INSERT INTO quantumguard.remediations
                (organization_id, id, approval_id, binding_sha256, plan_id, revision,
                 plan_hash, application_id, repository_id, base_snapshot, template_id,
                 template_version, requested_by)
            VALUES (:org, :id, :approval, :binding, :plan, :revision, :hash, :app, :repo,
                :snapshot, :template, :version, :actor)
            """,
            {
                "org": principal.organization_id,
                "id": remediation_id,
                "approval": approval_id,
                "binding": review.state.facts.binding_sha256,
                "plan": binding.plan_id,
                "revision": binding.revision,
                "hash": binding.plan_hash,
                "app": binding.application_id,
                "repo": binding.repository_id,
                "snapshot": binding.snapshot_id,
                "template": item.id,
                "version": item.version,
                "actor": principal.user_id,
            },
            conflict=("approval_claimed", "This approval was already claimed."),
            resource_id=approval_id,
        )
        audit(session, request, "remediation.requested", resource_id=remediation_id)
    logger.info("remediation.requested remediation_id=%s", remediation_id)
    return Started(remediation_id, created=True)


def execute_remediation(
    request: Request,
    *,
    remediation_id: UUID,
    policy: ValidationPolicy | None,
    lab_root: Path | None,
) -> None:
    """Revalidate the approval, then patch, check and queue the rescan once."""
    with authorized(request) as (session, principal):
        require_plan_writer(principal)
        row = remediation_row(session, principal, remediation_id)
        lock(session, f"approval:{principal.organization_id}:{row['approval_id']}")
        lock(session, f"remediation:{principal.organization_id}:{remediation_id}")
        events = event_rows(session, principal, remediation_id)
        if "patched" in events or "denied" in events:
            return
        if row["requested_by"] != principal.user_id:
            raise remediation_denied(
                403,
                "role_denied",
                "Only the operator who claimed the approval can execute it.",
                remediation_id,
            )
        state = load_state(session, principal, row["approval_id"], policy, share=True)
        denial = effect_denial(state, row)
        item = template(row["template_id"], row["template_version"])
        patch = None
        if denial is None:
            try:
                patch = render_patch(lab_root, item, row["base_snapshot"])
            except LabError as error:
                denial = error.code
        if denial is not None or patch is None:
            append(session, principal, remediation_id, "denied", {"code": denial})
            audit(
                session,
                request,
                "remediation.denied",
                outcome="denied",
                resource_id=remediation_id,
            )
            logger.info(
                "remediation.denied remediation_id=%s code=%s", remediation_id, denial
            )
            return
        grant = uuid4()
        session.execute(
            text("""
            INSERT INTO quantumguard.authorizations
                (organization_id, application_id, id, repository_id, snapshot, granted_by,
                 granted_at, expires_at)
            VALUES (:org, :app, :id, :repo, :snapshot, :actor, now(),
                now() + make_interval(hours => :hours))
        """),
            {
                "org": principal.organization_id,
                "app": row["application_id"],
                "id": grant,
                "repo": row["repository_id"],
                "snapshot": patch.result_snapshot,
                "actor": principal.user_id,
                "hours": GRANT_HOURS,
            },
        )
        audit(session, request, "authorization.granted", resource_id=grant)
        append(
            session,
            principal,
            remediation_id,
            "patched",
            {
                "patch": patch.content,
                "patch_sha256": patch.patch_sha256,
                "identity_sha256": patch.identity_sha256,
                "result_snapshot": patch.result_snapshot,
                "changed_paths": json.dumps(list(patch.changed_paths)),
                "authorization_id": grant,
            },
        )
        audit(session, request, "remediation.patched", resource_id=remediation_id)
        outcome = item.run_check(patch)
        append(
            session,
            principal,
            remediation_id,
            "checked",
            {
                "test_id": outcome.test_id,
                "test_status": outcome.status,
                "code": None if outcome.status == "passed" else outcome.code,
            },
        )
        if outcome.status != "passed":
            logger.info("remediation.test_failed remediation_id=%s", remediation_id)
            return
        submission = enqueue_scan(
            session,
            principal,
            authorization_id=grant,
            idempotency_key=f"remediation-{remediation_id}",
            correlation_id=UUID(request.state.correlation_id),
        )
        audit(session, request, "scan.requested", resource_id=submission.scan_id)
        append(
            session,
            principal,
            remediation_id,
            "rescan_requested",
            {"scan_id": submission.scan_id},
        )
    logger.info("remediation.patched remediation_id=%s", remediation_id)


def effect_denial(state: ApprovalState, row: RowMapping) -> DenialCode | None:
    """Decide whether the claimed approval still permits the effect right now."""
    facts = state.facts
    if facts.binding_sha256 != row["binding_sha256"]:
        return "approval_conflict"
    if state.status in {"revoked", "rejected"}:
        return "approval_revoked"
    if state.status == "expired":
        return "approval_expired"
    if facts.claim is None or facts.claim.claimed_by != row["requested_by"]:
        return "approval_conflict"
    if state.stale_reasons:
        return "approval_stale"
    return None


def reassess_remediation(request: Request, *, remediation_id: UUID) -> None:
    """Publish the base and rescan CBOMs and record their comparison once."""
    with authorized(request) as (session, principal):
        require_plan_writer(principal)
        row = remediation_row(session, principal, remediation_id)
        lock(session, f"approval:{principal.organization_id}:{row['approval_id']}")
        lock(session, f"remediation:{principal.organization_id}:{remediation_id}")
        events = event_rows(session, principal, remediation_id)
        if "reassessed" in events:
            return
        requested = events.get("rescan_requested")
        if requested is None:
            raise remediation_denied(
                409,
                "rescan_unavailable",
                "This remediation has no rescan.",
                remediation_id,
            )
        rescan = scan_record(session, principal.organization_id, requested["scan_id"])
        if rescan.status not in {"completed", "partial"}:
            raise remediation_denied(
                409,
                "rescan_incomplete",
                "Reassess after the rescan completes.",
                remediation_id,
            )
        base_scan = session.scalar(
            text("""
            SELECT id FROM quantumguard.scan_jobs
            WHERE organization_id = :org AND application_id = :app
              AND repository_id = :repo AND snapshot = :snapshot
              AND status IN ('completed', 'partial')
            ORDER BY finished_at DESC, id DESC
            LIMIT 1
        """),
            {
                "org": principal.organization_id,
                "app": row["application_id"],
                "repo": row["repository_id"],
                "snapshot": row["base_snapshot"],
            },
        )
        if base_scan is None:
            raise remediation_denied(
                409,
                "baseline_unavailable",
                "Scan the approved base snapshot before reassessing.",
                remediation_id,
            )
        before, _ = publish_version(session, principal.organization_id, base_scan)
        after, _ = publish_version(session, principal.organization_id, rescan.id)
        rows = read_versions(
            session,
            principal.organization_id,
            [before.id, after.id],
            with_artifact=True,
        )
        comparison = compare_versions(rows[before.id], rows[after.id])
        counts = {"added": 0, "modified": 0, "not_observed": 0}
        for change in comparison.changes:
            counts[change.change] = counts.get(change.change, 0) + 1
        append(
            session,
            principal,
            remediation_id,
            "reassessed",
            {
                "from_version_id": before.id,
                "to_version_id": after.id,
                "summary": json.dumps(
                    {
                        "coverage_assessment": comparison.coverage.assessment,
                        "coverage_reasons": comparison.coverage.reasons,
                        **counts,
                    }
                ),
            },
        )
        audit(session, request, "remediation.completed", resource_id=remediation_id)
    logger.info("remediation.completed remediation_id=%s", remediation_id)


def read_remediation(request: Request, *, remediation_id: UUID) -> RemediationView:
    with authorized(request) as (session, principal):
        require_plan_writer(principal)
        return remediation_view(session, principal, remediation_id)


def find_remediation(request: Request, *, approval_id: UUID) -> RemediationView | None:
    with authorized(request) as (session, principal):
        require_plan_writer(principal)
        found = session.scalar(
            text("""
            SELECT id FROM quantumguard.remediations
            WHERE organization_id = :org AND approval_id = :approval
        """),
            {"org": principal.organization_id, "approval": approval_id},
        )
        return None if found is None else remediation_view(session, principal, found)


def remediation_row(
    session: Session, principal: Principal, remediation_id: UUID
) -> RowMapping:
    row = (
        session.execute(
            text(REMEDIATION_SQL),
            {"org": principal.organization_id, "id": remediation_id},
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise not_found()
    return row


def event_rows(
    session: Session, principal: Principal, remediation_id: UUID
) -> dict[str, RowMapping]:
    rows = session.execute(
        text(EVENTS_SQL), {"org": principal.organization_id, "id": remediation_id}
    ).mappings()
    return {row["kind"]: row for row in rows}


def remediation_view(
    session: Session, principal: Principal, remediation_id: UUID
) -> RemediationView:
    row = remediation_row(session, principal, remediation_id)
    events = event_rows(session, principal, remediation_id)
    checked_at = database_now(session)
    item = template(row["template_id"], row["template_version"])
    patched, checked = events.get("patched"), events.get("checked")
    requested, reassessed = events.get("rescan_requested"), events.get("reassessed")
    denied = events.get("denied")
    rescan = None
    if requested is not None:
        scan = scan_record(session, principal.organization_id, requested["scan_id"])
        rescan = RescanView(
            scan_id=scan.id,
            status=scan.status,
            failure_code=scan.failure_code,
            requested_at=requested["occurred_at"],
        )
    patch = None
    if patched is not None:
        patch = PatchView(
            patch_sha256=patched["patch_sha256"],
            identity_sha256=patched["identity_sha256"],
            base_snapshot=row["base_snapshot"],
            result_snapshot=patched["result_snapshot"],
            changed_paths=tuple(patched["changed_paths"]),
            content=bytes(patched["patch"]).decode(),
            authorization_id=patched["authorization_id"],
            created_at=patched["occurred_at"],
        )
    reassessment = None
    if reassessed is not None:
        summary: dict[str, Any] = reassessed["summary"]
        reassessment = ReassessmentView(
            from_version_id=reassessed["from_version_id"],
            to_version_id=reassessed["to_version_id"],
            coverage_assessment=summary["coverage_assessment"],
            coverage_reasons=tuple(summary["coverage_reasons"]),
            added=summary["added"],
            modified=summary["modified"],
            not_observed=summary["not_observed"],
            reassessed_at=reassessed["occurred_at"],
        )
    status = derive_status(denied, patched, checked, rescan, reassessed)
    return RemediationView(
        id=row["id"],
        approval_id=row["approval_id"],
        binding_sha256=row["binding_sha256"],
        plan_id=row["plan_id"],
        revision=row["revision"],
        plan_hash=row["plan_hash"],
        application_id=row["application_id"],
        repository_id=row["repository_id"],
        base_snapshot=row["base_snapshot"],
        requested_by=row["requested_by"],
        requested_at=row["requested_at"],
        status=status,
        denial=denied["code"] if denied is not None else None,
        denied_at=denied["occurred_at"] if denied is not None else None,
        template=RemediationTemplateView(
            id=item.id, version=item.version, fixture=item.fixture, test_id=item.test_id
        ),
        patch=patch,
        check=(
            CheckView(
                test_id=checked["test_id"],
                status=checked["test_status"],
                code=checked["code"] or "passed",
                checked_at=checked["occurred_at"],
            )
            if checked is not None
            else None
        ),
        rescan=rescan,
        reassessment=reassessment,
        permissions=RemediationPermissions(
            execute=status == "claimed" and row["requested_by"] == principal.user_id,
            reassess=status == "reassessment_ready",
        ),
        external_effect="none",
        pull_request="disabled",
        checked_at=checked_at,
    )


def derive_status(
    denied: RowMapping | None,
    patched: RowMapping | None,
    checked: RowMapping | None,
    rescan: RescanView | None,
    reassessed: RowMapping | None,
) -> RemediationStatus:
    if denied is not None:
        return "denied"
    if patched is None:
        return "claimed"
    if checked is None or checked["test_status"] != "passed":
        return "test_failed"
    if reassessed is not None:
        return "reassessed"
    if rescan is None:
        return "rescan_queued"
    if rescan.status == "queued":
        return "rescan_queued"
    if rescan.status == "running":
        return "rescan_running"
    if rescan.status in {"failed", "cancelled"}:
        return "rescan_failed"
    return "reassessment_ready"


def append(
    session: Session,
    principal: Principal,
    remediation_id: UUID,
    kind: str,
    values: dict[str, Any],
) -> None:
    columns = {
        "code": None,
        "patch": None,
        "patch_sha256": None,
        "identity_sha256": None,
        "result_snapshot": None,
        "changed_paths": None,
        "authorization_id": None,
        "test_id": None,
        "test_status": None,
        "scan_id": None,
        "from_version_id": None,
        "to_version_id": None,
        "summary": None,
    } | values
    insert(
        session,
        """
        INSERT INTO quantumguard.remediation_events
            (organization_id, remediation_id, kind, actor_id, code, patch, patch_sha256,
             identity_sha256, result_snapshot, changed_paths, authorization_id, test_id,
             test_status, scan_id, from_version_id, to_version_id, summary)
        VALUES (:org, :id, :kind, :actor, :code, :patch, :patch_sha256, :identity_sha256,
            :result_snapshot, CAST(:changed_paths AS jsonb), :authorization_id, :test_id,
            :test_status, :scan_id, :from_version_id, :to_version_id, CAST(:summary AS jsonb))
        """,
        {
            "org": principal.organization_id,
            "id": remediation_id,
            "kind": kind,
            "actor": principal.user_id,
            **columns,
        },
        conflict=("remediation_conflict", "The remediation changed. Reload it."),
        resource_id=remediation_id,
    )


def insert(
    session: Session,
    statement: str,
    values: dict[str, Any],
    *,
    conflict: tuple[str, str],
    resource_id: UUID | None = None,
) -> None:
    """Report trigger and uniqueness failures as conflicts and keep other errors fatal."""
    try:
        with session.begin_nested():
            session.execute(text(statement), values)
    except DBAPIError as error:
        if getattr(error.orig, "sqlstate", None) not in {"55000", "23505", "42501"}:
            raise
        raise remediation_denied(409, *conflict, resource_id) from None
