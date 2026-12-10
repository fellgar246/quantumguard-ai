"""Versioned, bounded reader for local scanner reports."""

import json
import sys
from datetime import timedelta
from typing import Annotated, Literal, Self, get_args

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    model_validator,
)

Digest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
LibraryID = Annotated[str, Field(pattern=r"^(npm|go|pypi):[a-z0-9@._/-]{1,96}$")]
Count = Annotated[int, Field(ge=0)]
Line = Annotated[int, Field(ge=1)]
AlgorithmID = Annotated[str, Field(pattern=r"^[a-z0-9-]{1,64}$")]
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
    algorithm_id: AlgorithmID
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


class ScannerEnvelope[Version, EvidenceType, WarningType](ScannerModel):
    schema_version: Version
    scanner_version: Annotated[str, Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")]
    snapshot_id: Digest
    config_hash: Digest
    started_at: AwareDatetime
    duration_ms: Count
    status: Literal["completed", "partial"]
    coverage: Coverage
    evidence: Annotated[list[EvidenceType], Field(max_length=4096)]
    warnings: Annotated[list[WarningType], Field(max_length=32)]

    @model_validator(mode="after")
    def terminal_state(self) -> Self:
        if self.started_at.utcoffset() != timedelta(0):
            raise ValueError("Scanner timestamps must use UTC.")
        if self.coverage.traversal_complete != (self.status == "completed"):
            raise ValueError("Scanner status does not match coverage.")
        if self.status == "partial" and (self.coverage.files_analyzed == 0 or not self.warnings):
            raise ValueError("A partial scan requires usable coverage and a warning.")
        return self


class ScannerReport(ScannerEnvelope[Literal["1.0"], Evidence, Warning]):
    pass


class ScannerReportV11(ScannerEnvelope[Literal["1.1"], RegistryEvidence, Warning]):
    registry_version: Annotated[str, Field(pattern=r"^1\.[0-9]+\.[0-9]+$")]
    registry_digest: Digest


class AnalyzerWarning(ScannerModel):
    code: WarningCode | Literal["parser_unavailable", "parser_resource_limit"]
    count: Annotated[int, Field(ge=1, le=4096)]


class LanguageCoverage(ScannerModel):
    language: Literal["go", "python", "other"]
    files_eligible: Count
    files_analyzed: Count
    files_skipped: Count
    parse_errors: Count
    parser_failures: Count
    unsupported_files: Count

    @model_validator(mode="after")
    def consistent_counts(self) -> Self:
        if self.files_eligible != self.files_analyzed + self.files_skipped:
            raise ValueError("Language coverage counts are inconsistent.")
        if self.parse_errors + self.parser_failures + self.unsupported_files > self.files_skipped:
            raise ValueError("Language skip reasons exceed the skipped count.")
        return self


class ScannerReportV12(ScannerEnvelope[Literal["1.2"], RegistryEvidence, AnalyzerWarning]):
    registry_version: Annotated[str, Field(pattern=r"^1\.[0-9]+\.[0-9]+$")]
    registry_digest: Digest
    language_coverage: Annotated[list[LanguageCoverage], Field(min_length=3, max_length=3)]

    @model_validator(mode="after")
    def validate_languages(self) -> Self:
        if {row.language for row in self.language_coverage} != {"go", "python", "other"}:
            raise ValueError("The report requires distinct language coverage rows.")
        if (
            sum(row.files_eligible for row in self.language_coverage) != self.coverage.files_eligible
            or sum(row.files_analyzed for row in self.language_coverage) != self.coverage.files_analyzed
            or sum(row.files_skipped for row in self.language_coverage) != self.coverage.files_skipped
        ):
            raise ValueError("Language coverage does not reconcile with report coverage.")
        return self


Format = Literal[
    "go", "python", "javascript", "typescript", "npm_manifest", "npm_lock", "go_module",
    "python_project", "requirements", "terraform", "nginx", "certificate", "other",
]
FORMAT_NAMES = get_args(Format)
Protocol = Literal["ssl-2", "ssl-3", "tls-1-0", "tls-1-1", "tls-1-2", "tls-1-3"]
AssetType = Literal["algorithm", "library", "tls_protocol", "certificate"]
UsageLevel = Literal["declared_dependency", "imported", "observed_call", "configured"]


class FormatCoverage(ScannerModel):
    language: Format
    files_eligible: Count
    files_analyzed: Count
    files_skipped: Count
    parse_errors: Count
    parser_failures: Count
    unsupported_files: Count
    limited_files: Count

    @model_validator(mode="after")
    def consistent_counts(self) -> Self:
        if self.files_eligible != self.files_analyzed + self.files_skipped:
            raise ValueError("Format coverage counts are inconsistent.")
        if self.parse_errors + self.parser_failures + self.unsupported_files > self.files_skipped:
            raise ValueError("Format skip reasons exceed the skipped count.")
        if self.limited_files > self.files_analyzed:
            raise ValueError("Limited format coverage exceeds analyzed files.")
        return self


class CertificateMetadata(ScannerModel):
    public_key_algorithm: Literal["rsa", "ecdsa", "ed25519", "unknown"]
    signature_algorithm: Annotated[str, Field(pattern=r"^[a-z0-9-]{1,32}$")]
    not_before: AwareDatetime
    not_after: AwareDatetime
    is_ca: bool

    @model_validator(mode="after")
    def ordered_validity(self) -> Self:
        if (
            self.not_before.utcoffset() != timedelta(0) or self.not_after.utcoffset() != timedelta(0)
            or self.not_after < self.not_before
        ):
            raise ValueError("Certificate validity must be an ordered UTC interval.")
        return self


class DiscoveryEvidence(ScannerModel):
    asset_type: AssetType
    algorithm_id: AlgorithmID | None = None
    asset_id: Digest
    parameter_set: Annotated[str, Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", max_length=64)] | None = None
    key_size_bits: Annotated[int, Field(ge=1, le=16384)] | None
    operation: Annotated[str, Field(pattern=r"^[a-z][a-z_]{0,47}$")]
    purpose: Literal["key_establishment", "encryption", "signature", "hashing", "mac", "kdf", "random", "unknown"]
    language: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
    path: Annotated[str, Field(pattern=r"^source/[0-9a-f]{64}\.[a-z0-9]{1,8}$")]
    line_start: Line
    line_end: Line
    detection_method: Literal["ast", "manifest", "lockfile", "configuration", "certificate"]
    usage_level: UsageLevel
    confidence: Literal["high", "medium", "low", "unknown"]
    rule_id: Annotated[str, Field(pattern=r"^DISC-[A-Z0-9-]{1,60}$")]
    evidence_hash: Digest
    library_id: LibraryID | None = None
    protocol: Protocol | None = None
    certificate: CertificateMetadata | None = None

    @model_validator(mode="after")
    def evidence_matches_asset(self) -> Self:
        if self.line_end < self.line_start:
            raise ValueError("Scanner line numbers are out of order.")
        fields = {
            "algorithm": self.algorithm_id, "library": self.library_id,
            "tls_protocol": self.protocol, "certificate": self.certificate,
        }
        if fields[self.asset_type] is None or sum(value is not None for value in fields.values()) != 1:
            raise ValueError("Evidence requires the payload for its asset type.")
        if self.asset_type == "algorithm":
            expected = {"ast": {"imported", "observed_call"}, "configuration": {"configured"}}
            valid = self.usage_level in expected.get(self.detection_method, set())
        elif self.asset_type == "library":
            valid = (
                self.detection_method in {"manifest", "lockfile"} and self.usage_level == "declared_dependency"
                and self.operation == "unknown" and self.purpose == "unknown" and self.key_size_bits is None
            )
        elif self.asset_type == "tls_protocol":
            valid = (
                self.detection_method == "configuration" and self.usage_level == "configured"
                and self.operation == "protocol_configuration" and self.key_size_bits is None
            )
        else:
            valid = self.detection_method == "certificate" and self.usage_level == "configured" and self.operation == "certificate_metadata"
        if not valid or (self.asset_type != "algorithm" and self.parameter_set is not None):
            raise ValueError("Evidence source does not match its asset type and usage.")
        return self


class DiscoveryWarning(ScannerModel):
    code: WarningCode | Literal["parser_unavailable", "parser_resource_limit", "unsupported_construct"]
    count: Annotated[int, Field(ge=1, le=4096)]


class ScannerReportV13(ScannerEnvelope[Literal["1.3"], DiscoveryEvidence, DiscoveryWarning]):
    registry_version: Annotated[str, Field(pattern=r"^1\.[0-9]+\.[0-9]+$")]
    registry_digest: Digest
    language_coverage: Annotated[list[FormatCoverage], Field(min_length=len(FORMAT_NAMES), max_length=len(FORMAT_NAMES))]

    @model_validator(mode="after")
    def validate_formats(self) -> Self:
        if {row.language for row in self.language_coverage} != set(FORMAT_NAMES):
            raise ValueError("The report requires distinct format coverage rows.")
        if (
            sum(row.files_eligible for row in self.language_coverage) != self.coverage.files_eligible
            or sum(row.files_analyzed for row in self.language_coverage) != self.coverage.files_analyzed
            or sum(row.files_skipped for row in self.language_coverage) != self.coverage.files_skipped
        ):
            raise ValueError("Format coverage does not reconcile with report coverage.")
        limited = sum(row.limited_files for row in self.language_coverage)
        if limited != sum(warning.count for warning in self.warnings if warning.code == "unsupported_construct"):
            raise ValueError("Limited format coverage does not reconcile with warnings.")
        return self


report_reader = TypeAdapter(
    Annotated[ScannerReport | ScannerReportV11 | ScannerReportV12 | ScannerReportV13, Field(discriminator="schema_version")],
)


def verify_fixture(data: bytes, fixture: str) -> None:
    first, second = data.splitlines()
    a, b = (ScannerReportV13.model_validate_json(value) for value in (first, second))
    if a.model_dump(exclude={"started_at", "duration_ms"}) != b.model_dump(exclude={"started_at", "duration_ms"}):
        raise ValueError("Fixture reports differ after removing timing fields.")
    legacy = {
        "go": [("go", "md5", "imported"), ("go", "rsa", "imported")],
        "python": [("python", "md5", "imported"), ("python", "sha-256", "imported"), ("python", "sha-256", "observed_call")],
    }
    expected = legacy.get(fixture)
    files = 1
    if expected is None:
        files = 10
        expected = [
            ("go", "go:filippo.io/edwards25519", "declared_dependency"),
            ("javascript", "npm:@noble/hashes", "declared_dependency"),
            ("javascript", "npm:@noble/hashes", "declared_dependency"),
            ("javascript", "sha-256", "observed_call"),
            ("typescript", "rsa", "observed_call"),
            ("typescript", "sha-512", "observed_call"),
            ("python", "pypi:cryptography", "declared_dependency"),
            ("python", "pypi:pynacl", "declared_dependency"),
            ("terraform", "rsa", "configured"),
            ("nginx", "tls-1-2", "configured"),
            ("nginx", "tls-1-3", "configured"),
            ("certificate", "ed25519", "configured"),
        ]
    actual = sorted(
        (
            record.language,
            record.algorithm_id or record.library_id or record.protocol or (
                record.certificate.public_key_algorithm if record.certificate else ""
            ),
            record.usage_level,
        )
        for record in a.evidence
    )
    if a.status != "completed" or a.coverage.files_analyzed != files or actual != sorted(expected):
        raise ValueError("Fixture report does not match its expected coverage and evidence.")
    print(f"The {fixture} scanner fixture matched its versioned contract and reproduced normalized evidence.")


def main() -> int:
    command = sys.argv[1] if len(sys.argv) == 2 else ""
    schemas: dict[str, type[BaseModel]] = {
        "schema": ScannerReport,
        "schema-1.1": ScannerReportV11,
        "schema-1.2": ScannerReportV12,
        "schema-1.3": ScannerReportV13,
    }
    if command in schemas:
        model = schemas[command]
        schema = model.model_json_schema()
        schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
        print(json.dumps(schema, indent=2, sort_keys=True))
        return 0

    fixtures = {"verify-fixture": "go", "verify-python-fixture": "python", "verify-discovery-fixture": "discovery"}
    if command == "validate" or command in fixtures:
        data = sys.stdin.buffer.read(MAX_REPORT_BYTES + 1)
        try:
            if len(data) > MAX_REPORT_BYTES:
                raise ValueError("Scanner report exceeds size limit.")
            if command == "validate":
                report_reader.validate_json(data)
            else:
                verify_fixture(data, fixtures[command])
        except ValueError:
            print("Scanner report did not pass contract validation.", file=sys.stderr)
            return 2
        return 0

    print(
        "Usage: python -m app.scanner_contract schema|schema-1.1|schema-1.2|schema-1.3|validate|"
        "verify-fixture|verify-python-fixture|verify-discovery-fixture",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
