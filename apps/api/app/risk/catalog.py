"""Load a bounded declarative catalog and produce its canonical policy digest."""

import json
from datetime import date
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml  # type: ignore[import-untyped]
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from app.scanner_contract import AlgorithmID, AssetType, UsageLevel

Version = Annotated[
    str,
    StringConstraints(
        pattern=r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$", max_length=32
    ),
]
RuleID = Annotated[str, StringConstraints(pattern=r"^(PQC|CRYPTO)-[0-9]{3}$")]
ReferenceID = Annotated[str, StringConstraints(pattern=r"^[A-Z0-9][A-Z0-9-]{0,47}$")]
Text = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=512)
]
Purpose = Literal[
    "key_establishment",
    "encryption",
    "signature",
    "hashing",
    "mac",
    "kdf",
    "random",
    "unknown",
]
Confidence = Literal["high", "medium", "low", "unknown"]
Operation = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z_]{0,47}$")]
Severity = Literal["critical", "high", "medium", "low", "informational", "unassessed"]
RiskCategory = Literal["conventional", "pqc_transition", "evidence_quality"]
Disposition = Literal["risk", "observation", "needs_review", "control_observed"]
type Selection[T] = Annotated[
    tuple[T, ...],
    Field(min_length=1, max_length=16, json_schema_extra={"uniqueItems": True}),
]


class PolicyModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


def canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def content_digest(value: object) -> str:
    return "sha256:" + sha256(canonical_json(value).encode()).hexdigest()


class Match(PolicyModel):
    def criteria(self) -> dict[str, str | list[str]]:
        values: dict[str, str | list[str]] = self.model_dump(
            mode="json", exclude={"source"}, exclude_none=True
        )
        return values

    @model_validator(mode="after")
    def unique_criteria(self) -> Self:
        fields = self.criteria()
        if not fields or any(
            isinstance(value, list) and len(value) != len(set(value))
            for value in fields.values()
        ):
            raise ValueError(
                "A match clause requires distinct values and at least one criterion."
            )
        return self


class InventoryMatch(Match):
    source: Literal["inventory"]
    asset_type: AssetType
    algorithm_id: Selection[AlgorithmID] | None = None
    purpose: Selection[Purpose] | None = None
    operation: Selection[Operation] | None = None
    usage_level: Selection[UsageLevel] | None = None
    confidence: Selection[Confidence] | None = None

    @model_validator(mode="after")
    def algorithm_target(self) -> Self:
        if self.algorithm_id is not None and self.asset_type != "algorithm":
            raise ValueError("Algorithm selectors require the algorithm asset type.")
        return self


class TLSMatch(Match):
    source: Literal["tls"]
    outcome: Selection[Literal["verified", "inconclusive", "blocked"]] | None = None
    key_establishment: (
        Selection[Literal["classical_observed", "confirmed_hybrid", "unknown"]] | None
    ) = None
    certificate_trust: Selection[Literal["verified", "failed", "unknown"]] | None = None
    server_identity: Selection[Literal["verified", "failed", "unknown"]] | None = None
    profile_capability: (
        Selection[Literal["confirmed", "not_observed", "unknown"]] | None
    ) = None


class Reference(PolicyModel):
    id: ReferenceID
    title: Text
    edition: Text
    location: Annotated[
        str,
        StringConstraints(
            pattern=r"^(https://[A-Za-z0-9.-]+/[^\s]+|packages/contracts/v1/[a-z0-9][a-z0-9.-]*\.json)$",
            max_length=512,
        ),
    ]


class RuleTest(PolicyModel):
    case: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{0,63}$")]
    expect: Literal["match", "no_match"]


class Rule(PolicyModel):
    id: RuleID
    version: Version
    category: RiskCategory
    disposition: Disposition
    match: Annotated[
        tuple[Annotated[InventoryMatch | TLSMatch, Field(discriminator="source")], ...],
        Field(min_length=1, max_length=16),
    ]
    base_severity: Severity
    rationale: Text
    reference_ids: Selection[ReferenceID]
    recommendation_category: Literal[
        "replace_legacy_primitive",
        "plan_key_establishment_transition",
        "plan_signature_transition",
        "verify_tls_profile",
        "review_evidence",
        "review_dependency",
        "record_hybrid_observation",
    ]
    effective_date: date
    tests: Annotated[tuple[RuleTest, ...], Field(min_length=2, max_length=32)]

    @model_validator(mode="after")
    def validate_rule(self) -> Self:
        if len(self.reference_ids) != len(set(self.reference_ids)):
            raise ValueError("Rule references must be distinct.")
        if len(self.tests) != len({case.case for case in self.tests}) or {
            case.expect for case in self.tests
        } != {"match", "no_match"}:
            raise ValueError(
                "A rule requires distinct positive and negative test cases."
            )
        if self.disposition == "needs_review" and self.base_severity != "unassessed":
            raise ValueError("Evidence requiring review has unassessed severity.")
        if (
            self.disposition in {"observation", "control_observed"}
            and self.base_severity != "informational"
        ):
            raise ValueError("Observations and controls have informational severity.")
        if self.disposition == "risk" and self.base_severity not in {
            "low",
            "medium",
            "high",
            "critical",
        }:
            raise ValueError("A risk finding needs an assessed base severity.")
        for clause in self.match:
            if (
                self.disposition == "risk"
                and isinstance(clause, InventoryMatch)
                and (
                    clause.usage_level != ("observed_call",)
                    or not clause.confidence
                    or not set(clause.confidence) <= {"medium", "high"}
                )
            ):
                raise ValueError(
                    "Inventory risks require an observed call and bounded confidence."
                )
            if (
                self.disposition in {"risk", "observation", "control_observed"}
                and isinstance(clause, TLSMatch)
                and clause.outcome != ("verified",)
            ):
                raise ValueError(
                    "TLS risk and control claims require a verified handshake."
                )
            if self.disposition == "control_observed" and (
                not isinstance(clause, TLSMatch)
                or clause.key_establishment != ("confirmed_hybrid",)
                or clause.profile_capability != ("confirmed",)
            ):
                raise ValueError(
                    "A control requires confirmed hybrid key establishment and its tested profile."
                )
        return self


class Catalog(PolicyModel):
    schema_version: Literal["1.0"]
    version: Version
    references: Annotated[tuple[Reference, ...], Field(min_length=1, max_length=128)]
    rules: Annotated[tuple[Rule, ...], Field(min_length=1, max_length=128)]

    @model_validator(mode="after")
    def validate_bindings(self) -> Self:
        refs = {reference.id for reference in self.references}
        if len(refs) != len(self.references) or len(
            {rule.id for rule in self.rules}
        ) != len(self.rules):
            raise ValueError("Catalog rule and reference IDs must be unique.")
        if any(not set(rule.reference_ids) <= refs for rule in self.rules):
            raise ValueError("A rule references an unknown catalog entry.")
        return self

    def digest(self) -> str:
        policy = self.model_dump(mode="json", exclude_none=True)
        policy["references"].sort(key=lambda row: row["id"])
        policy["rules"].sort(key=lambda row: row["id"])
        for rule in policy["rules"]:
            rule["reference_ids"].sort()
            rule["tests"].sort(key=lambda row: row["case"])
            for clause in rule["match"]:
                for values in clause.values():
                    if isinstance(values, list):
                        values.sort()
            rule["match"].sort(key=canonical_json)
        return content_digest(policy)


class _CatalogLoader(yaml.BaseLoader):  # type: ignore[misc]
    def construct_mapping(self, node: Any, deep: bool = False) -> dict[str, object]:
        result: dict[str, object] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise ValueError(
                    "Catalog keys must be strings and unique within their mapping."
                )
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def parse_catalog(text: str) -> Catalog:
    if len(text.encode("utf-8")) > 65536:
        raise ValueError("Catalog exceeds the size limit.")
    depth = 0
    try:
        for event in yaml.parse(text, Loader=_CatalogLoader):
            if (
                isinstance(event, yaml.AliasEvent)
                or getattr(event, "anchor", None)
                or getattr(event, "tag", None)
            ):
                raise ValueError(
                    "Catalog aliases, anchors and explicit tags are forbidden."
                )
            if isinstance(event, yaml.CollectionStartEvent):
                depth += 1
                if depth > 12:
                    raise ValueError("Catalog exceeds the nesting limit.")
            elif isinstance(event, yaml.CollectionEndEvent):
                depth -= 1
        loader = _CatalogLoader(text)
        try:
            materialized: object = loader.get_single_data()
        finally:
            loader.dispose()
    except yaml.YAMLError:
        raise ValueError("Catalog YAML is invalid.") from None
    return Catalog.model_validate_json(canonical_json(materialized))


def load_catalog(path: Path) -> Catalog:
    with path.open("rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("Catalog exceeds the size limit.")
    return parse_catalog(data.decode("utf-8"))
