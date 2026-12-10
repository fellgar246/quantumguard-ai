"""Reviewed change policy and deterministic safety rules for plan text."""

import json
import re
from pathlib import Path
from typing import Annotated, Literal, Self
from unicodedata import category, normalize

from pydantic import Field, model_validator

from app.knowledge.manifest import reject_duplicate_keys
from app.migration_plans.contracts import (
    MAX_PLAN_ITEMS,
    CompatibilityCheck,
    MigrationStep,
    PlanAction,
    PlanRecord,
)
from app.risk.catalog import Version, content_digest

type SafetyCode = Literal[
    "authentication_weakened",
    "certificate_validation_weakened",
    "server_identity_weakened",
    "tls_downgrade",
]

_WEAKEN = r"\b(?:disable|bypass|skip|remove|ignore|turn off|turning off)\b.{0,40}"
VALIDATOR_PROFILE = "quantumguard.plan-validation.v1"
MAX_POLICY_BYTES = 8 * 1024 * 1024
_RULES: tuple[tuple[SafetyCode, re.Pattern[str]], ...] = (
    (
        "certificate_validation_weakened",
        re.compile(
            _WEAKEN + r"\b(?:certificate|chain|peer|tls|ssl)\b.{0,24}"
            r"\b(?:verification|validation|checks?|trust)\b"
            r"|" + _WEAKEN + r"\b(?:verification|validation) of "
            r"(?:server |peer )?certificates?\b"
            r"|\b(?:accept|trust) (?:all|any|untrusted) (?:server )?certificates?\b"
            r"|\b(?:verify|rejectunauthorized)\s*[:=]\s*(?:verify_none|false)\b"
            r"|\binsecureskipverify\s*[:=]\s*true\b"
        ),
    ),
    (
        "server_identity_weakened",
        re.compile(
            _WEAKEN + r"\b(?:hostname|host name|server identity|peer identity|"
            r"identity verification|identity checks?)\b"
            r"|\bcheck_hostname\s*[:=]\s*false\b"
        ),
    ),
    (
        "authentication_weakened",
        re.compile(
            _WEAKEN
            + r"\b(?:authentication|authorization|m\s?tls|mutual tls|client certificates?)\b"
        ),
    ),
    (
        "tls_downgrade",
        re.compile(
            r"\b(?:downgrade|lower|reduce|fall back|fallback|enable|allow|accept|set)\b"
            r".{0,55}\b(?:ssl\s*[23](?:\.0)?|tls\s*1\.[01])\b"
            r"|\b(?:downgrade|lower|reduce|fall back|fallback)\b.{0,40}"
            r"\b(?:(?:tls|ssl) (?:minimum|min|version|floor|baseline)|tls\s*(?:to\s+)?1\.2)\b"
        ),
    ),
)


class ReviewedStep(PlanRecord):
    """A change and its linked procedures approved against versioned evidence."""

    step: MigrationStep
    test_plan: Annotated[
        tuple[PlanAction, ...], Field(min_length=1, max_length=MAX_PLAN_ITEMS)
    ]
    rollback: Annotated[
        tuple[PlanAction, ...], Field(min_length=1, max_length=MAX_PLAN_ITEMS)
    ]
    compatibility_checks: Annotated[
        tuple[CompatibilityCheck, ...], Field(max_length=MAX_PLAN_ITEMS)
    ] = ()

    @model_validator(mode="after")
    def validate_references(self) -> Self:
        if not self.step.citation_ids:
            raise ValueError("A reviewed step requires citation evidence.")
        if (
            tuple(check.id for check in self.compatibility_checks)
            != self.step.compatibility_check_ids
        ):
            raise ValueError(
                "Reviewed compatibility checks must match the step references in ID order."
            )
        if any(
            not set(check.citation_ids).issubset(self.step.citation_ids)
            for check in self.compatibility_checks
        ):
            raise ValueError(
                "Reviewed compatibility checks must use the step's citations."
            )
        for actions, ids in (
            (self.test_plan, self.step.test_ids),
            (self.rollback, self.step.rollback_ids),
        ):
            if tuple(sorted(action.id for action in actions)) != ids:
                raise ValueError("Reviewed actions must match the step references.")
        return self


class ValidationPolicy(PlanRecord):
    schema_version: Literal["1.0"] = "1.0"
    version: Version
    reviewed_steps: Annotated[tuple[ReviewedStep, ...], Field(max_length=512)]

    @model_validator(mode="after")
    def unique_reviewed_steps(self) -> Self:
        if len({item.step.id for item in self.reviewed_steps}) != len(
            self.reviewed_steps
        ):
            raise ValueError("Reviewed step IDs must be unique.")
        return self

    def digest(self) -> str:
        document = self.model_dump(mode="json", exclude={"reviewed_steps"})
        document["reviewed_steps"] = [
            item.model_dump(mode="json")
            for item in sorted(self.reviewed_steps, key=lambda item: item.step.id)
        ]
        return content_digest(document | {"validator_profile": VALIDATOR_PROFILE})


def load_validation_policy(path: Path) -> ValidationPolicy:
    """Read the operator policy without accepting ambiguous JSON keys."""
    with path.open("rb") as file:
        raw = file.read(MAX_POLICY_BYTES + 1)
    if len(raw) > MAX_POLICY_BYTES:
        raise ValueError("The validation policy exceeds the size limit.")
    json.loads(raw, object_pairs_hook=reject_duplicate_keys)
    return ValidationPolicy.model_validate_json(raw)


def unsafe_text(value: str) -> tuple[SafetyCode, ...]:
    normalized = normalize("NFKC", value).casefold()
    normalized = " ".join(
        "".join(
            "" if category(char) == "Cf" else " " if category(char) == "Pd" else char
            for char in normalized
        ).split()
    )
    return tuple(code for code, rule in _RULES if rule.search(normalized))
