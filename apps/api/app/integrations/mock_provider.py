"""Deterministic structured provider for the local profile and offline fixtures."""

from app.integrations.provider_contract import (
    InvocationEstimate,
    MeteredUsage,
    ProviderDraft,
    ProviderIdentity,
    ProviderOutcome,
    ProviderRefusal,
    ProviderRequest,
    ProviderSuccess,
    Recommendation,
    validate_outcome,
)

MOCK_IDENTITY = ProviderIdentity(
    name="mock", model_id="quantumguard.migration-review.v1"
)


def _simulated_tokens(payload: str) -> int:
    return (len(payload.encode("utf-8")) + 3) // 4


def estimate_mock(request: ProviderRequest) -> InvocationEstimate:
    return InvocationEstimate(
        input_tokens=_simulated_tokens(request.model_dump_json()), cost_microusd=0
    )


class MockProvider:
    identity = MOCK_IDENTITY

    def __init__(self, fixture_reply: bytes | None = None) -> None:
        self.fixture_reply = fixture_reply

    def invoke(self, request: ProviderRequest) -> ProviderOutcome:
        if self.fixture_reply is not None:
            return validate_outcome(request, self.identity, self.fixture_reply)

        draft = (
            ProviderDraft(
                summary="Review migration constraints against the cited evidence.",
                recommendations=(
                    Recommendation(
                        summary="Verify compatibility with the selected platform and dependency versions.",
                        citation_ids=(request.evidence[0].chunk_id,),
                        finding_ids=request.finding_ids,
                    ),
                ),
            )
            if request.evidence
            else None
        )
        input_tokens = estimate_mock(request).input_tokens
        output_tokens = _simulated_tokens(draft.model_dump_json()) if draft else 0
        usage = MeteredUsage(
            kind="simulated",
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            total_tokens=input_tokens + output_tokens,
            estimated_cost_microusd=0,
        )
        outcome = (
            ProviderSuccess(
                status="success",
                request_id=request.request_id,
                provider=self.identity,
                usage=usage,
                output=draft,
            )
            if draft
            else ProviderRefusal(
                status="refused",
                request_id=request.request_id,
                provider=self.identity,
                usage=usage,
                reason="insufficient_evidence",
            )
        )
        return validate_outcome(
            request, self.identity, outcome.model_dump_json().encode("utf-8")
        )
