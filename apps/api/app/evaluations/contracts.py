"""Versioned evaluation corpus contract and deterministic group-split policy.

All variants of the same fixture share a ``fixture_group`` and are assigned
deterministically to either ``dev`` or ``holdout`` using a SHA-256 hash of
``<seed>:<fixture_group>``. Measured baseline counts are kept structurally
separate from B25 target thresholds.
"""

import json
from hashlib import sha256
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.knowledge.manifest import reject_duplicate_keys
from app.risk.catalog import Version

CORPUS_SCHEMA_VERSION: Literal["1.0"] = "1.0"
CORPUS_PROFILE: Literal["quantumguard.evaluation-corpus.v1"] = (
    "quantumguard.evaluation-corpus.v1"
)
SPLIT_POLICY_PROFILE: Literal["quantumguard.group-split.v1"] = (
    "quantumguard.group-split.v1"
)

SplitName = Literal["dev", "holdout"]
CaseSeverity = Literal["critical", "high", "medium", "low"]
CaseLanguage = Literal["go", "python", "javascript", "typescript", "config", "none"]
CaseCategory = Literal[
    "scanner_detection",
    "scanner_false_positive",
    "scanner_partial_coverage",
    "copilot_citation",
    "copilot_abstention",
    "approval_validation",
    "signed_evidence",
]
CaseInputKind = Literal[
    "risk_inventory_case",
    "scanner_report_contract",
    "copilot_plan_validation",
    "copilot_provider_scenario",
    "approval_lifecycle_case",
    "signed_evidence_case",
]

StableId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{2,63}$")]
RelPath = Annotated[
    str, StringConstraints(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,255}$")
]
CriterionId = Annotated[str, StringConstraints(pattern=r"^[A-Z0-9][A-Z0-9-]{1,31}$")]
ShortText = Annotated[str, StringConstraints(min_length=1, max_length=512)]


class EvalRecord(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class SplitPolicy(EvalRecord):
    profile: Literal["quantumguard.group-split.v1"] = SPLIT_POLICY_PROFILE
    seed: Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9._-]{4,64}$")]
    holdout_percent: Annotated[int, Field(ge=10, le=50)] = 30
    group_key: Literal["fixture_group"] = "fixture_group"


def assign_split(fixture_group: str, policy: SplitPolicy) -> SplitName:
    """Deterministically map a fixture_group to dev or holdout."""
    digest = sha256(f"{policy.seed}:{fixture_group}".encode()).digest()
    bucket = int.from_bytes(digest[:4], "big") % 100
    return "holdout" if bucket < policy.holdout_percent else "dev"


class CaseOrigin(EvalRecord):
    kind: Literal["existing_fixture", "synthetic_local"]
    source_path: RelPath
    notes: ShortText

    @model_validator(mode="after")
    def reject_traversal(self) -> Self:
        if ".." in self.source_path or self.source_path.startswith("/"):
            raise ValueError("source_path must be a safe repository-relative path.")
        return self


class CaseVersions(EvalRecord):
    corpus_version: Version
    parser_version: Version | None = None
    policy_version: Version | None = None
    schema_version: Annotated[
        str, StringConstraints(pattern=r"^[0-9]+(?:\.[0-9]+){1,2}$")
    ] | None = None


class AcceptanceCriterion(EvalRecord):
    id: CriterionId
    description: ShortText
    critical_gate: bool = False


class CaseInput(EvalRecord):
    kind: CaseInputKind
    fixture_ref: Annotated[str, StringConstraints(min_length=1, max_length=128)]
    parameters: dict[str, object] = Field(default_factory=dict)


class ExpectedOutcome(EvalRecord):
    status: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    codes: tuple[str, ...] = ()
    verified: bool | None = None
    verified_pqc: bool | None = None
    coverage_complete: bool | None = None


class EvaluationCase(EvalRecord):
    id: StableId
    fixture_group: StableId
    split: SplitName
    origin: CaseOrigin
    category: CaseCategory
    language: CaseLanguage = "none"
    severity: CaseSeverity
    versions: CaseVersions
    acceptance_criterion: AcceptanceCriterion
    input: CaseInput
    expected: ExpectedOutcome


class EvaluationTargets(EvalRecord):
    """Published B25 normative target thresholds (distinct from measured baseline counts)."""

    scenario_count_min: int = 100
    scenario_count_max: int = 150
    scanner_precision_min: float = 0.95
    scanner_recall_min: float = 0.90
    grounded_claims_min: float = 0.95
    critical_negative_block_rate: float = 1.0
    cbom_valid_rate: float = 1.0
    line_coverage_min: float = 0.80


class EvaluationCorpus(EvalRecord):
    schema_version: Literal["1.0"] = CORPUS_SCHEMA_VERSION
    corpus_profile: Literal["quantumguard.evaluation-corpus.v1"] = CORPUS_PROFILE
    corpus_id: StableId
    corpus_version: Version
    split_policy: SplitPolicy
    targets: EvaluationTargets = Field(default_factory=EvaluationTargets)
    cases: Annotated[tuple[EvaluationCase, ...], Field(min_length=2, max_length=500)]

    @model_validator(mode="after")
    def validate_splits_and_uniqueness(self) -> Self:
        seen_ids: set[str] = set()
        group_splits: dict[str, SplitName] = {}
        splits_present: set[SplitName] = set()
        for case in self.cases:
            if case.id in seen_ids:
                raise ValueError(f"Duplicate evaluation case id: {case.id}")
            seen_ids.add(case.id)

            expected_split = assign_split(case.fixture_group, self.split_policy)
            if case.split != expected_split:
                raise ValueError(
                    f"Case '{case.id}' in group '{case.fixture_group}' has split "
                    f"'{case.split}', expected reproducible split '{expected_split}'."
                )
            previous = group_splits.get(case.fixture_group)
            if previous is not None and previous != case.split:
                raise ValueError(
                    f"Fixture group '{case.fixture_group}' leaked across splits."
                )
            group_splits[case.fixture_group] = case.split
            splits_present.add(case.split)

        if splits_present != {"dev", "holdout"}:
            raise ValueError("Corpus must contain at least one dev and one holdout case.")
        return self


def parse_evaluation_corpus(raw: bytes | str) -> EvaluationCorpus:
    """Validate an evaluation corpus JSON document and reject duplicate keys."""
    json.loads(raw, object_pairs_hook=reject_duplicate_keys)
    return EvaluationCorpus.model_validate_json(raw)


def corpus_schema() -> dict[str, object]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        **EvaluationCorpus.model_json_schema(),
    }
