"""Validate the versioned artifact at storage and API response boundaries."""

import json
from pathlib import Path
from typing import Annotated, Literal

from jsonschema import Draft202012Validator
from pydantic import JsonValue, WithJsonSchema

TLSProfile = Literal["tls13-x25519-v1", "tls13-x25519mlkem768-v1"]
SCHEMA_PATH = Path(__file__).with_name("tls-evidence.schema.json")
EVIDENCE_SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
_validator = Draft202012Validator(
    EVIDENCE_SCHEMA, format_checker=Draft202012Validator.FORMAT_CHECKER
)
TLSEvidence = Annotated[dict[str, JsonValue], WithJsonSchema(EVIDENCE_SCHEMA)]


def is_valid_tls_evidence(evidence: TLSEvidence) -> bool:
    return _validator.is_valid(evidence)


def valid_fixture_evidence(
    evidence: TLSEvidence, *, profile: str, trust_bundle: str
) -> bool:
    return (
        evidence.get("source") == "fixture"
        and evidence.get("profile_id") == profile
        and evidence.get("trust_bundle_id") == trust_bundle
        and evidence.get("outcome") in ("verified", "inconclusive")
        and is_valid_tls_evidence(evidence)
    )
