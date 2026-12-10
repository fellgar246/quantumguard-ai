"""Durable transitions for the authorized, read-only migration review graph."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import Request
from pydantic import Field, ValidationError
from sqlalchemy import RowMapping, text
from sqlalchemy.orm import Session

from app.access import AccessError, Principal, authorized, not_found
from app.agents.boundary import (
    VerifiedReadAccess,
    admit_tool,
    complete_tool,
    recover_collection,
)
from app.agents.contracts import (
    MAX_RUN_DURATION,
    AgentRecord,
    ApplicationScope,
    RunLimits,
    RunState,
    ToolName,
)
from app.agents.read_tools import CONNECTED_TOOLS, read_evidence, resolve_read_scope
from app.integrations.provider_contract import ProviderIdentity
from app.scanner_contract import Digest


class RunPlan(AgentRecord):
    """Server-selected configuration for a new run."""

    application_id: UUID
    provider: ProviderIdentity
    required_tools: Annotated[tuple[ToolName, ...], Field(min_length=1, max_length=6)]
    read_plan_sha256: Digest | None = None
    limits: RunLimits = RunLimits()


@dataclass(frozen=True)
class Checkpoint:
    revision: int
    state: RunState


@dataclass(frozen=True)
class SavedCheckpoint:
    checkpoint: Checkpoint
    applied: bool


def start_run(request: Request, *, submission_id: UUID, plan: RunPlan) -> Checkpoint:
    """Create revision zero once per organization, actor and submission ID."""
    with _access(request) as (session, principal):
        _require_application(session, principal.organization_id, plan.application_id)
        actor = {"org": principal.organization_id, "actor": principal.user_id}
        now = _session_time(session, principal)
        state = RunState(
            run_id=uuid4(),
            scope=ApplicationScope(
                organization_id=principal.organization_id,
                application_id=plan.application_id,
            ),
            actor_id=principal.user_id,
            provider=plan.provider,
            started_at=now,
            deadline=now + MAX_RUN_DURATION,
            required_tools=plan.required_tools,
            read_plan_sha256=plan.read_plan_sha256,
            limits=plan.limits,
        )
        created = session.scalar(
            text("""
                INSERT INTO quantumguard.agent_runs
                    (organization_id, id, application_id, actor_id, submission_id)
                VALUES (:org, :run, :app, :actor, :submission)
                ON CONFLICT (organization_id, actor_id, submission_id) DO NOTHING
                RETURNING id
            """),
            actor
            | {
                "run": state.run_id,
                "app": plan.application_id,
                "submission": submission_id,
            },
        )
        if created is not None:
            _insert(session, 0, state)
            return Checkpoint(0, state)

        run = (
            session.execute(
                text("""
                SELECT organization_id, id, application_id, actor_id, revision
                FROM quantumguard.agent_runs
                WHERE organization_id = :org AND actor_id = :actor AND submission_id = :submission
                FOR UPDATE
            """),
                actor | {"submission": submission_id},
            )
            .mappings()
            .one()
        )
        checkpoint = _head(session, run)
        if _plan(checkpoint.state) != plan:
            raise AccessError(
                409,
                "idempotency_conflict",
                "This submission already has a different run plan.",
            )
        return checkpoint


def resume_run(
    request: Request, *, run_id: UUID, read_plan_sha256: str | None = None
) -> Checkpoint:
    """Resume at the latest safe boundary after checking the current session and scope."""
    with _access(request) as (session, principal):
        run = _lock_run(session, principal, run_id)
        current = _head(session, run)
        _require_read_plan(current, read_plan_sha256)
        recovered = recover_collection(
            current.state, now=_session_time(session, principal)
        )
        if recovered == current.state:
            return current
        return _append(session, current, recovered)


def read_run(request: Request, *, run_id: UUID) -> Checkpoint:
    """Read the current committed revision without recovering or advancing it."""
    with _access(request) as (session, principal):
        return _head(session, _select_run(session, principal, run_id))


def execute_evidence_read(
    request: Request,
    *,
    run_id: UUID,
    expected_revision: int,
    raw_call: bytes,
    read_plan_sha256: str | None = None,
) -> Checkpoint:
    """Execute a bounded local read and commit its decision in one transaction."""
    with _access(request) as (session, principal):
        run = _lock_run(session, principal, run_id)
        current = _head(session, run)
        _require_read_plan(current, read_plan_sha256)
        if current.revision != expected_revision:
            raise _checkpoint_conflict()
        scope = current.state.scope
        admitted = admit_tool(
            current.state,
            raw_call,
            VerifiedReadAccess(principal, scope),
            now=_session_time(session, principal),
            allowed_tools=CONNECTED_TOOLS,
            resolve_resource=lambda kind, resource_id: resolve_read_scope(
                session, scope, kind, resource_id
            ),
        )
        if isinstance(admitted, RunState):
            if admitted == current.state:
                return current
            return _append(session, current, admitted)
        result, access = read_evidence(session, principal, scope, admitted.call)
        completed = complete_tool(
            admitted.state,
            admitted,
            result.model_dump_json().encode(),
            access,
            now=_session_time(session, principal),
        )
        return _append(session, current, completed)


def save_checkpoint(
    request: Request, *, expected_revision: int, candidate: RunState
) -> SavedCheckpoint:
    """Commit a trusted graph transition against its parent revision."""
    with _access(request) as (session, principal):
        run = _lock_run(session, principal, candidate.run_id)
        current = _head(session, run)
        _require_read_plan(current, None)
        now = _session_time(session, principal)
        # Validate copies from graph transitions as strictly as checkpoints read from disk.
        candidate = RunState.model_validate_json(candidate.model_dump_json())
        replay = expected_revision != current.revision
        if replay:
            matches = (
                0 <= expected_revision < current.revision
                and _read_revision(session, run, expected_revision + 1) == candidate
            )
            if not matches:
                raise _checkpoint_conflict()
        if current.state.state == "collecting" and now >= current.state.deadline:
            expired = recover_collection(current.state, now=now)
            return SavedCheckpoint(_append(session, current, expired), applied=False)
        if replay or candidate == current.state:
            return SavedCheckpoint(current, applied=False)
        _require_forward_transition(current.state, candidate)
        return SavedCheckpoint(_append(session, current, candidate), applied=True)


def transition_review(
    request: Request,
    current: Checkpoint,
    transition: Callable[[RunState, datetime], RunState],
) -> Checkpoint:
    """Apply a backend transition using the current authorization and database clock."""
    with _access(request) as (session, principal):
        run = _lock_run(session, principal, current.state.run_id)
        latest = _head(session, run)
        _require_read_plan(latest, current.state.read_plan_sha256)
        if latest != current:
            raise _checkpoint_conflict()
        next_state = transition(latest.state, _session_time(session, principal))
        if next_state == latest.state:
            return latest
        candidate = RunState.model_validate_json(next_state.model_dump_json())
        _require_forward_transition(latest.state, candidate)
        return _append(session, latest, candidate)


def _require_read_plan(checkpoint: Checkpoint, fingerprint: str | None) -> None:
    if checkpoint.state.read_plan_sha256 != fingerprint:
        raise AccessError(
            409,
            "read_plan_conflict",
            "The workflow requires the original evidence plan.",
        )


@contextmanager
def _access(request: Request) -> Iterator[tuple[Session, Principal]]:
    # B04 locks and revalidates the session. Hold the current membership through commit.
    with authorized(request) as (session, principal):
        allowed = session.scalar(
            text("""
                SELECT 1 FROM quantumguard.memberships
                WHERE organization_id = :org AND user_id = :actor AND active
                  AND role IN ('admin', 'analyst')
                FOR SHARE
            """),
            {"org": principal.organization_id, "actor": principal.user_id},
        )
        if allowed is None:
            raise AccessError(
                403, "role_denied", "This action requires an administrator or analyst."
            )
        yield session, principal


def _require_application(
    session: Session, organization_id: UUID, application_id: UUID
) -> None:
    if (
        session.scalar(
            text("""
            SELECT 1 FROM quantumguard.applications
            WHERE organization_id = :org AND id = :application
            FOR KEY SHARE
        """),
            {"org": organization_id, "application": application_id},
        )
        is None
    ):
        raise not_found()


def _lock_run(session: Session, principal: Principal, run_id: UUID) -> RowMapping:
    return _select_run(session, principal, run_id, lock=True)


def _select_run(
    session: Session, principal: Principal, run_id: UUID, *, lock: bool = False
) -> RowMapping:
    statement = """
        SELECT organization_id, id, application_id, actor_id, revision
        FROM quantumguard.agent_runs
        WHERE organization_id = :org AND id = :run AND actor_id = :actor
    """
    run = (
        session.execute(
            text(statement + (" FOR UPDATE" if lock else "")),
            {
                "org": principal.organization_id,
                "run": run_id,
                "actor": principal.user_id,
            },
        )
        .mappings()
        .one_or_none()
    )
    if run is None:
        raise not_found()
    _require_application(session, run["organization_id"], run["application_id"])
    return run


def _session_time(session: Session, principal: Principal) -> datetime:
    now = session.execute(text("SELECT clock_timestamp()")).scalar_one()
    if not isinstance(now, datetime):
        raise TypeError("The database clock did not return a timestamp.")
    if now >= principal.expires_at:
        raise AccessError(401, "session_required", "Sign in to continue.")
    return now


def _plan(state: RunState) -> RunPlan:
    return RunPlan(
        application_id=state.scope.application_id,
        provider=state.provider,
        required_tools=state.required_tools,
        read_plan_sha256=state.read_plan_sha256,
        limits=state.limits,
    )


def _head(session: Session, run: RowMapping) -> Checkpoint:
    return Checkpoint(run["revision"], _read_revision(session, run, run["revision"]))


def _read_revision(session: Session, run: RowMapping, revision: int) -> RunState:
    raw = session.execute(
        text("""
            SELECT CAST(state AS text) FROM quantumguard.agent_checkpoints
            WHERE organization_id = :org AND run_id = :run AND revision = :revision
        """),
        {"org": run["organization_id"], "run": run["id"], "revision": revision},
    ).scalar_one()
    try:
        state = RunState.model_validate_json(raw)
    except ValidationError:
        raise AccessError(
            409, "checkpoint_incompatible", "This checkpoint cannot be resumed."
        ) from None
    if (
        state.run_id != run["id"]
        or state.actor_id != run["actor_id"]
        or state.scope.organization_id != run["organization_id"]
        or state.scope.application_id != run["application_id"]
    ):
        raise AccessError(
            409, "checkpoint_incompatible", "This checkpoint cannot be resumed."
        )
    return state


def _insert(session: Session, revision: int, state: RunState) -> None:
    session.execute(
        text("""
            INSERT INTO quantumguard.agent_checkpoints (organization_id, run_id, revision, state)
            VALUES (:org, :run, :revision, CAST(:state AS jsonb))
        """),
        {
            "org": state.scope.organization_id,
            "run": state.run_id,
            "revision": revision,
            "state": state.model_dump_json(),
        },
    )


def _append(session: Session, current: Checkpoint, state: RunState) -> Checkpoint:
    revision = current.revision + 1
    _insert(session, revision, state)
    updated = session.execute(
        text("""
            UPDATE quantumguard.agent_runs SET revision = :next_revision
            WHERE organization_id = :org AND id = :run AND revision = :current_revision
            RETURNING revision
        """),
        {
            "org": state.scope.organization_id,
            "run": state.run_id,
            "next_revision": revision,
            "current_revision": current.revision,
        },
    ).scalar_one_or_none()
    if updated is None:
        raise _checkpoint_conflict()
    return Checkpoint(revision, state)


def _checkpoint_conflict() -> AccessError:
    return AccessError(409, "checkpoint_conflict", "Reload the current checkpoint.")


def _require_forward_transition(current: RunState, candidate: RunState) -> None:
    if (
        current.state not in ("collecting", "ready_for_draft")
        or (current.state == "collecting" and candidate.state == "draft_ready")
        or (current.state == "ready_for_draft" and candidate.state == "collecting")
        or candidate.scope != current.scope
        or candidate.actor_id != current.actor_id
        or candidate.started_at != current.started_at
        or candidate.deadline != current.deadline
        or _plan(candidate) != _plan(current)
        or candidate.evidence[: len(current.evidence)] != current.evidence
        or candidate.usage[: len(current.usage)] != current.usage
        or candidate.counters.iterations < current.counters.iterations
        or candidate.counters.schema_repairs < current.counters.schema_repairs
        or candidate.counters.tool_calls < current.counters.tool_calls
    ):
        raise AccessError(
            409,
            "invalid_checkpoint_transition",
            "The checkpoint cannot advance to that state.",
        )
