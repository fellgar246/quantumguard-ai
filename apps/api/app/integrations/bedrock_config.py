"""Validate operator-provided configuration for Bedrock inference."""

from collections.abc import Mapping
from typing import Annotated

from pydantic import Field, StringConstraints

from app.integrations.provider_contract import (
    DEFAULT_MAX_OUTPUT_TOKENS,
    InvocationEstimate,
    ModelID,
    ProviderRecord,
)

PositiveQuotaAmount = Annotated[int, Field(gt=0, le=9223372036854775807)]
AwsRegion = Annotated[
    str, StringConstraints(pattern=r"^[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+$")
]


class BedrockSettings(ProviderRecord):
    region: AwsRegion
    model_id: ModelID
    input_token_bound: PositiveQuotaAmount
    input_microusd_per_mtok: PositiveQuotaAmount
    output_microusd_per_mtok: PositiveQuotaAmount

    def estimate_cost(self, input_tokens: int, output_tokens: int) -> int:
        total = (
            input_tokens * self.input_microusd_per_mtok
            + output_tokens * self.output_microusd_per_mtok
        )
        return (total + 999_999) // 1_000_000

    def estimate(self, max_output_tokens: int) -> InvocationEstimate:
        return InvocationEstimate(
            input_tokens=self.input_token_bound,
            cost_microusd=self.estimate_cost(self.input_token_bound, max_output_tokens),
        )

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "BedrockSettings":
        try:
            settings = cls(
                region=env["AWS_REGION"],
                model_id=env["BEDROCK_MODEL_ID"],
                input_token_bound=int(env["BEDROCK_INPUT_TOKEN_BOUND"]),
                input_microusd_per_mtok=int(env["BEDROCK_INPUT_MICROUSD_PER_MTOK"]),
                output_microusd_per_mtok=int(env["BEDROCK_OUTPUT_MICROUSD_PER_MTOK"]),
            )
            settings.estimate(DEFAULT_MAX_OUTPUT_TOKENS)
        except (KeyError, ValueError):
            raise ValueError(
                "Set a valid Bedrock region, model, input bound and token rates."
            ) from None
        return settings
