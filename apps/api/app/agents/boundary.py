"""Admission and completion rules for scoped, read-only graph transitions."""

import json
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from pydantic import TypeAdapter

from app.access import Principal
from app.agents.contracts import (
    TOOL_CALL,
    TOOL_RESULT,
    AbstentionReason,
    ApplicationScope,
    CompatibilityCall,
    CompatibilityEvidence,
    Evidence,
    FindingsCall,
    FindingsEvidence,
    InventoryCall,
    InventoryEvidence,
    InvocationAccounting,
    PendingRead,
    ResourceKind,
    ResourceScope,
    RunState,
    SearchCall,
    SearchEvidence,
    TLSCall,
    ToolCall,
    ToolName,
    UnavailableRead,
)
from app.integrations.provider_contract import UnmeteredUsage
from app.knowledge.manifest import reject_duplicate_keys

MAX_CALL_BYTES = 16 * 1024
MAX_RESULT_BYTES = 256 * 1024


@dataclass(frozen=True)
class VerifiedReadAccess:
    """Server-verified session and current ownership from authorized lookups."""

    principal: Principal | None = field(repr=False)
    application: ApplicationScope | None
    resource: ResourceScope | None = None

    def resource_for(
        self, application: ApplicationScope
    ) -> tuple[ResourceKind, UUID] | None:
        if self.resource is not None and self.resource.application == application:
            return self.resource.kind, self.resource.resource_id
        return None


@dataclass(frozen=True)
class AdmittedRead:
    """Ephemeral call arguments and the checkpoint that reserved their ordinal."""

    state: RunState
    call: ToolCall = field(repr=False)


def admit_tool(
    state: RunState,
    raw_call: bytes,
    access: VerifiedReadAccess,
    *,
    now: datetime,
    allowed_tools: Collection[ToolName] | None = None,
    resolve_resource: Callable[[ResourceKind, UUID], ResourceScope | None]
    | None = None,
) -> RunState | AdmittedRead:
    if stopped := _stop(state, now):
        return stopped
    if not _has_application_access(state, access, now):
        return abstain(state, "access_denied")
    if state.pending is not None:
        return abstain(state, "read_in_progress")
    if state.counters.tool_calls >= state.limits.tool_calls:
        return abstain(state, "tool_limit_exceeded")

    try:
        call = _parse(TOOL_CALL, raw_call, max_bytes=MAX_CALL_BYTES)
    except (ValueError, RecursionError):
        return abstain(state, "tool_denied")
    if allowed_tools is not None and call.name not in allowed_tools:
        return abstain(state, "tool_denied")
    target = read_target(call)
    if target is not None:
        if resolve_resource is not None:
            access = VerifiedReadAccess(
                access.principal, access.application, resolve_resource(*target)
            )
        if target != access.resource_for(state.scope):
            return abstain(state, "access_denied")

    ordinal = state.counters.tool_calls + 1
    pending = PendingRead(
        name=call.name, ordinal=ordinal, resource_id=target[1] if target else None
    )
    counters = state.counters.model_copy(update={"tool_calls": ordinal})
    return AdmittedRead(
        state.model_copy(update={"pending": pending, "counters": counters}), call
    )


def complete_tool(
    state: RunState,
    admitted: AdmittedRead,
    raw_result: bytes,
    access: VerifiedReadAccess,
    *,
    now: datetime,
) -> RunState:
    if stopped := _stop(state, now):
        return stopped
    if not _has_application_access(state, access, now):
        return abstain(state, "access_denied")
    if state.pending is None or state != admitted.state:
        return abstain(state, "invalid_evidence")
    target = read_target(admitted.call)
    if target is not None and target != access.resource_for(state.scope):
        return abstain(state, "access_denied")

    try:
        result = _parse(TOOL_RESULT, raw_result, max_bytes=MAX_RESULT_BYTES)
    except (ValueError, RecursionError):
        return abstain(state, "invalid_evidence")
    if result.scope != state.scope:
        return abstain(state, "access_denied")
    if isinstance(result, UnavailableRead):
        if result.reason == "compatibility_unknown" and not isinstance(
            admitted.call, CompatibilityCall
        ):
            return abstain(state, "invalid_evidence")
        return abstain(state, result.reason)
    if not _matches(admitted.call, result.evidence):
        return abstain(state, "invalid_evidence")
    return state.model_copy(
        update={"pending": None, "evidence": (*state.evidence, result.evidence)}
    )


def begin_iteration(
    state: RunState, *, now: datetime, schema_repair: bool = False
) -> RunState:
    if stopped := _stop(state, now):
        return stopped
    if state.pending is not None:
        return abstain(state, "read_in_progress")
    if state.counters.iterations >= state.limits.iterations:
        return abstain(state, "iteration_limit_exceeded")
    if schema_repair and state.counters.schema_repairs >= state.limits.schema_repairs:
        return abstain(state, "repair_limit_exceeded")
    return state.model_copy(
        update={
            "counters": state.counters.model_copy(
                update={
                    "iterations": state.counters.iterations + 1,
                    "schema_repairs": state.counters.schema_repairs
                    + int(schema_repair),
                }
            )
        }
    )


def finish_collection(state: RunState, *, now: datetime) -> RunState:
    if stopped := _stop(state, now):
        return stopped
    if state.pending is not None:
        return abstain(state, "read_in_progress")
    if not state.has_required_evidence():
        return abstain(state, "missing_evidence")
    return state.model_copy(update={"state": "ready_for_draft"})


def recover_collection(state: RunState, *, now: datetime) -> RunState:
    """Recover from a durable checkpoint without replaying an interrupted read."""
    if state.pending_invocation is not None:
        usage = InvocationAccounting(
            request_id=state.pending_invocation, usage=UnmeteredUsage(kind="unknown")
        )
        return abstain(
            state.model_copy(update={"usage": (*state.usage, usage)}),
            "provider_interrupted",
        )
    if (
        state.read_plan_sha256 is not None
        and state.state == "ready_for_draft"
        and now >= state.deadline
    ):
        return abstain(state, "deadline_exceeded")
    if stopped := _stop(state, now):
        return stopped
    if state.pending is not None:
        return abstain(state, "interrupted_read")
    return state


def _parse[T](adapter: TypeAdapter[T], raw: bytes, *, max_bytes: int) -> T:
    if len(raw) > max_bytes:
        raise ValueError("Agent JSON exceeds its size limit.")
    json.loads(raw, object_pairs_hook=reject_duplicate_keys)
    return adapter.validate_json(raw, strict=True)


def _stop(state: RunState, now: datetime) -> RunState | None:
    if state.state != "collecting":
        return state
    if now >= state.deadline:
        return abstain(state, "deadline_exceeded")
    return None


def abstain(state: RunState, reason: AbstentionReason) -> RunState:
    return state.model_copy(
        update={
            "state": "abstained",
            "abstention_reason": reason,
            "pending": None,
            "pending_invocation": None,
        }
    )


def _has_application_access(
    state: RunState, access: VerifiedReadAccess, now: datetime
) -> bool:
    principal = access.principal
    return (
        principal is not None
        and principal.role in ("admin", "analyst")
        and principal.expires_at > now
        and principal.organization_id == state.scope.organization_id
        and principal.user_id == state.actor_id
        and access.application == state.scope
    )


def read_target(item: ToolCall | Evidence) -> tuple[ResourceKind, UUID] | None:
    match item:
        case (
            InventoryCall(scan_id=resource_id) | InventoryEvidence(scan_id=resource_id)
        ):
            return "scan", resource_id
        case (
            FindingsCall(assessment_id=resource_id)
            | FindingsEvidence(assessment_id=resource_id)
        ):
            return "assessment", resource_id
        case TLSCall(tls_scan_id=resource_id):
            return "tls_scan", resource_id
        case _:
            return None


def _matches(call: ToolCall, evidence: Evidence) -> bool:
    if call.name != evidence.name or read_target(call) != read_target(evidence):
        return False
    match call, evidence:
        case InventoryCall(), InventoryEvidence():
            return (
                call.asset_type == evidence.asset_type
                and len(evidence.asset_ids) <= call.limit
            )
        case FindingsCall(), FindingsEvidence():
            return len(evidence.finding_ids) <= call.limit
        case SearchCall(), SearchEvidence():
            versions = {source.source_id: source.version for source in call.sources}
            return len(evidence.citations) <= call.top_k and (
                not versions
                or all(
                    citation.source_id in versions
                    and versions[citation.source_id] in (None, citation.source_version)
                    for citation in evidence.citations
                )
            )
        case CompatibilityCall(), CompatibilityEvidence():
            return (
                call.library_id == evidence.library_id
                and call.library_version == evidence.library_version
                and call.algorithm_id == evidence.algorithm_id
                and call.purpose == evidence.purpose
            )
        case _:
            return True
