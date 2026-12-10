"""Run the bounded migration review graph against authorized PostgreSQL checkpoints."""

import logging
from collections.abc import Generator
from dataclasses import dataclass
from datetime import datetime
from time import perf_counter
from typing import Annotated, Self, TypedDict
from uuid import UUID, uuid5

from fastapi import Request
from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime
from langsmith import tracing_context
from pydantic import Field, model_validator

from app.access import AccessError
from app.agents.boundary import abstain, finish_collection
from app.agents.checkpoints import (
    Checkpoint,
    RunPlan,
    execute_evidence_read,
    resume_run,
    start_run,
    transition_review,
)
from app.agents.contracts import (
    MAX_TOOL_CALLS,
    AgentRecord,
    FindingsEvidence,
    InvocationAccounting,
    RunLimits,
    RunState,
    SearchEvidence,
    ToolCall,
)
from app.integrations.mock_provider import MOCK_IDENTITY, MockProvider, estimate_mock
from app.integrations.provider_contract import ProviderOutcome, ProviderRequest
from app.integrations.quota import invoke_provider
from app.knowledge.ingest import canonical_json, text_digest
from app.knowledge.retrieval_contract import MAX_TOP_K

logger = logging.getLogger("uvicorn.error.quantumguard.agent")


class EvidencePlan(AgentRecord):
    """Server-selected sequence of application evidence reads."""

    calls: Annotated[
        tuple[ToolCall, ...], Field(min_length=1, max_length=6, repr=False)
    ]

    @model_validator(mode="after")
    def unique_tools(self) -> Self:
        if len({call.name for call in self.calls}) != len(self.calls):
            raise ValueError("An evidence plan must select each tool at most once.")
        return self

    def fingerprint(self) -> str:
        return text_digest(canonical_json(self.model_dump(mode="json")))


def start_review(
    request: Request,
    *,
    application_id: UUID,
    submission_id: UUID,
    plan: EvidencePlan,
    limits: RunLimits | None = None,
) -> Checkpoint:
    return start_run(
        request,
        submission_id=submission_id,
        plan=RunPlan(
            application_id=application_id,
            provider=MOCK_IDENTITY,
            required_tools=tuple(call.name for call in plan.calls),
            read_plan_sha256=plan.fingerprint(),
            limits=limits or RunLimits(),
        ),
    )


class ReviewFrame(TypedDict):
    checkpoint: Checkpoint


@dataclass(frozen=True)
class ReviewContext:
    request: Request
    plan: EvidencePlan
    provider: MockProvider


def _route(frame: ReviewFrame) -> str:
    state = frame["checkpoint"].state
    if state.state == "collecting":
        if state.counters.tool_calls < len(state.required_tools):
            return "read"
        return "finish"
    if state.state == "ready_for_draft":
        return "draft"
    return END


def _read(state: ReviewFrame, *, runtime: Runtime[ReviewContext]) -> ReviewFrame:
    current = state["checkpoint"]
    context = runtime.context
    call = context.plan.calls[current.state.counters.tool_calls]
    started = perf_counter()
    completed = execute_evidence_read(
        context.request,
        run_id=current.state.run_id,
        expected_revision=current.revision,
        raw_call=call.model_dump_json().encode(),
        read_plan_sha256=current.state.read_plan_sha256,
    )
    logger.info(
        "agent.read correlation_id=%s run_id=%s tool=%s revision=%d state=%s reason=%s duration_ms=%.3f",
        getattr(context.request.state, "correlation_id", None),
        completed.state.run_id,
        call.name,
        completed.revision,
        completed.state.state,
        completed.state.abstention_reason,
        (perf_counter() - started) * 1000,
    )
    return {"checkpoint": completed}


def _finish(state: ReviewFrame, *, runtime: Runtime[ReviewContext]) -> ReviewFrame:
    current = state["checkpoint"]
    return {
        "checkpoint": transition_review(
            runtime.context.request,
            current,
            lambda state, now: finish_collection(state, now=now),
        )
    }


def _provider_request(state: RunState) -> ProviderRequest:
    citations = {
        citation.chunk_id: citation
        for result in state.evidence
        if isinstance(result, SearchEvidence)
        for citation in result.citations
    }
    findings = tuple(
        dict.fromkeys(
            uuid5(result.assessment_id, finding_id)
            for result in state.evidence
            if isinstance(result, FindingsEvidence)
            for finding_id in result.finding_ids
        )
    )
    return ProviderRequest(
        request_id=uuid5(state.run_id, "migration-review-draft:1"),
        objective="migration_review",
        evidence=tuple(citations.values())[:MAX_TOP_K],
        finding_ids=findings[:32],
        max_output_tokens=state.limits.output_tokens,
    )


def _claim_draft(
    state: RunState, now: datetime, invocation: ProviderRequest
) -> RunState:
    if now >= state.deadline:
        return abstain(state, "deadline_exceeded")
    if not invocation.evidence:
        return abstain(state, "missing_evidence")
    if state.counters.iterations >= state.limits.iterations:
        return abstain(state, "iteration_limit_exceeded")
    counters = state.counters.model_copy(
        update={"iterations": state.counters.iterations + 1}
    )
    return state.model_copy(
        update={"pending_invocation": invocation.request_id, "counters": counters}
    )


def _store_outcome(
    state: RunState, now: datetime, outcome: ProviderOutcome
) -> RunState:
    usage = InvocationAccounting(request_id=outcome.request_id, usage=outcome.usage)
    state = state.model_copy(
        update={"usage": (*state.usage, usage), "pending_invocation": None}
    )
    if now >= state.deadline:
        return abstain(state, "deadline_exceeded")
    if outcome.status == "success":
        return state.model_copy(
            update={"state": "draft_ready", "draft": outcome.output}
        )
    if outcome.status == "refused":
        return abstain(state, "provider_refused")
    if outcome.code in ("quota_unavailable", "quota_exhausted"):
        return abstain(state, outcome.code)
    return abstain(state, "provider_unavailable")


def _draft(state: ReviewFrame, *, runtime: Runtime[ReviewContext]) -> ReviewFrame:
    current = state["checkpoint"]
    context = runtime.context
    invocation = _provider_request(current.state)
    claimed = transition_review(
        context.request,
        current,
        lambda state, now: _claim_draft(state, now, invocation),
    )
    if claimed.state.pending_invocation is None:
        return {"checkpoint": claimed}
    outcome = invoke_provider(
        context.request, context.provider, invocation, estimate_mock(invocation)
    )
    return {
        "checkpoint": transition_review(
            context.request,
            claimed,
            lambda state, now: _store_outcome(state, now, outcome),
        ),
    }


def _build_graph() -> StateGraph[ReviewFrame, ReviewContext, ReviewFrame, ReviewFrame]:
    workflow = StateGraph(ReviewFrame, context_schema=ReviewContext)
    workflow.add_node("read", _read)
    workflow.add_node("finish", _finish)
    workflow.add_node("draft", _draft)
    for entry in (START, "read", "finish"):
        workflow.add_conditional_edges(entry, _route, ["read", "finish", "draft", END])
    workflow.add_edge("draft", END)
    return workflow


GRAPH = _build_graph().compile()


def stream_review(
    request: Request,
    *,
    run_id: UUID,
    plan: EvidencePlan,
    mock: MockProvider | None = None,
) -> Generator[Checkpoint, None, None]:
    """Resume a pinned plan and yield only the authorized durable checkpoints."""
    checkpoint = resume_run(request, run_id=run_id, read_plan_sha256=plan.fingerprint())
    state = checkpoint.state
    tools = tuple(call.name for call in plan.calls)
    if state.required_tools != tools or (
        state.state in ("collecting", "ready_for_draft")
        and (
            tuple(item.name for item in state.evidence)
            != tools[: state.counters.tool_calls]
            or len(state.evidence) != state.counters.tool_calls
        )
    ):
        raise AccessError(
            409,
            "checkpoint_incompatible",
            "The checkpoint does not match the evidence plan.",
        )
    provider = mock if mock is not None else MockProvider()
    if checkpoint.state.provider != MOCK_IDENTITY or provider.identity != MOCK_IDENTITY:
        raise AccessError(
            409, "provider_conflict", "The run requires the pinned mock provider."
        )
    context = ReviewContext(request, plan, provider)
    correlation = getattr(request.state, "correlation_id", None)
    started = perf_counter()
    logger.info(
        "agent.entered correlation_id=%s run_id=%s revision=%d resumed=%s",
        correlation,
        run_id,
        checkpoint.revision,
        checkpoint.revision > 0,
    )
    latest = checkpoint
    with tracing_context(enabled=False):
        for frame in GRAPH.stream(
            {"checkpoint": checkpoint},
            context=context,
            stream_mode="values",
            config={"recursion_limit": MAX_TOOL_CALLS + 4},
        ):
            latest = frame["checkpoint"]
            yield latest
    logger.info(
        "agent.finished correlation_id=%s run_id=%s revision=%d state=%s reason=%s duration_ms=%.3f",
        correlation,
        run_id,
        latest.revision,
        latest.state.state,
        latest.state.abstention_reason,
        (perf_counter() - started) * 1000,
    )


def run_review(
    request: Request,
    *,
    run_id: UUID,
    plan: EvidencePlan,
    mock: MockProvider | None = None,
) -> Checkpoint:
    *_, final = stream_review(request, run_id=run_id, plan=plan, mock=mock)
    return final
