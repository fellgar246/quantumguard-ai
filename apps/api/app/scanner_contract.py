"""Versioned, bounded reader for local scanner reports."""

import json
import sys
from datetime import timedelta
from typing import Annotated, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    model_validator,
)

Digest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
Count = Annotated[int, Field(ge=0)]
Line = Annotated[int, Field(ge=1)]
WarningCode = Literal[
    "binary_file", "deadline", "depth_limit", "directory_changed", "directory_excluded",
    "directory_unavailable", "entry_limit", "entry_unavailable", "evidence_limit",
    "file_changed", "file_size_limit", "file_unavailable", "input_size_limit",
    "mount_skipped", "parse_error", "unsafe_file", "unsupported_file",
]
MAX_REPORT_BYTES = 8 << 20


class ScannerModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Coverage(ScannerModel):
    files_eligible: Annotated[int, Field(ge=0, le=4096)]
    files_analyzed: Count
    files_skipped: Count
    bytes_read: Annotated[int, Field(ge=0, le=20 << 20)]
    traversal_complete: bool

    @model_validator(mode="after")
    def consistent_counts(self) -> Self:
        if self.files_eligible != self.files_analyzed + self.files_skipped:
            raise ValueError("Scanner coverage counts are inconsistent.")
        return self


class Warning(ScannerModel):
    code: WarningCode
    count: Annotated[int, Field(ge=1, le=4096)]


class Evidence(ScannerModel):
    asset_type: Literal["algorithm"]
    algorithm_id: Annotated[str, Field(pattern=r"^[a-z0-9-]{1,64}$")]
    key_size_bits: Annotated[int, Field(ge=1)] | None
    operation: Annotated[str, Field(pattern=r"^[a-z][a-z_]{0,47}$")]
    purpose: Literal["key_establishment", "encryption", "signature", "hashing", "mac", "kdf", "random", "unknown"]
    language: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
    path: Annotated[str, Field(pattern=r"^source/[0-9a-f]{64}\.[a-z0-9]{1,8}$")]
    line_start: Line
    line_end: Line
    detection_method: Literal["ast"]
    usage_level: Literal["declared_dependency", "imported", "observed_call", "configured", "runtime_observed"]
    confidence: Literal["high", "medium", "low", "unknown"]
    rule_id: Annotated[str, Field(pattern=r"^DISC-[A-Z0-9-]{1,60}$")]
    evidence_hash: Digest

    @model_validator(mode="after")
    def ordered_lines(self) -> Self:
        if self.line_end < self.line_start:
            raise ValueError("Scanner line numbers are out of order.")
        return self


class RegistryEvidence(Evidence):
    asset_id: Digest
    parameter_set: Annotated[str, Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", max_length=64)] | None = None


class ScannerEnvelope[Version, EvidenceType](ScannerModel):
    schema_version: Version
    scanner_version: Annotated[str, Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")]
    snapshot_id: Digest
    config_hash: Digest
    started_at: AwareDatetime
    duration_ms: Count
    status: Literal["completed", "partial"]
    coverage: Coverage
    evidence: Annotated[list[EvidenceType], Field(max_length=4096)]
    warnings: Annotated[list[Warning], Field(max_length=32)]

    @model_validator(mode="after")
    def terminal_state(self) -> Self:
        if self.started_at.utcoffset() != timedelta(0):
            raise ValueError("Scanner timestamps must use UTC.")
        if self.coverage.traversal_complete != (self.status == "completed"):
            raise ValueError("Scanner status does not match coverage.")
        if self.status == "partial" and (self.coverage.files_analyzed == 0 or not self.warnings):
            raise ValueError("A partial scan requires usable coverage and a warning.")
        return self


class ScannerReport(ScannerEnvelope[Literal["1.0"], Evidence]):
    pass


class ScannerReportV11(ScannerEnvelope[Literal["1.1"], RegistryEvidence]):
    registry_version: Annotated[str, Field(pattern=r"^1\.[0-9]+\.[0-9]+$")]
    registry_digest: Digest


report_reader = TypeAdapter(Annotated[ScannerReport | ScannerReportV11, Field(discriminator="schema_version")])


def verify_fixture(data: bytes) -> None:
    first, second = data.splitlines()
    a, b = (ScannerReportV11.model_validate_json(value) for value in (first, second))
    if a.model_dump(exclude={"started_at", "duration_ms"}) != b.model_dump(exclude={"started_at", "duration_ms"}):
        raise ValueError("Fixture reports differ after removing timing fields.")
    if (
        a.status != "completed"
        or a.coverage.files_analyzed != 1
        or sorted(record.algorithm_id for record in a.evidence) != ["md5", "rsa"]
        or any(record.usage_level != "imported" for record in a.evidence)
    ):
        raise ValueError("Fixture report does not match its expected coverage and evidence.")
    print("Scanner fixture matched its versioned contract and reproduced normalized evidence.")


def main() -> int:
    if sys.argv[1:] in (["schema"], ["schema-1.1"]):
        model = ScannerReport if sys.argv[1] == "schema" else ScannerReportV11
        schema = model.model_json_schema()
        schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
        print(json.dumps(schema, indent=2, sort_keys=True))
        return 0

    if sys.argv[1:] in (["validate"], ["verify-fixture"]):
        data = sys.stdin.buffer.read(MAX_REPORT_BYTES + 1)
        try:
            if len(data) > MAX_REPORT_BYTES:
                raise ValueError("Scanner report exceeds size limit.")
            if sys.argv[1] == "verify-fixture":
                verify_fixture(data)
            else:
                report_reader.validate_json(data)
        except ValueError:
            print("Scanner report did not pass contract validation.", file=sys.stderr)
            return 2
        return 0

    print("Usage: python -m app.scanner_contract schema|schema-1.1|validate|verify-fixture", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
