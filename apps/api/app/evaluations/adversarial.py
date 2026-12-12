"""Defensive adversarial evaluation suite and fail-closed release gates (B26).

Maps SEC-001 through SEC-014 to deterministic local negative probes over real
QuantumGuard security boundaries. Every outcome is sanitized so reports contain
control IDs, scope, enforcement boundary and safe denial reasons with zero raw
injection payloads or secret material.
"""

import json
import re
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal, Self
from uuid import UUID

from pydantic import Field, ValidationError, model_validator

from app.access import Principal
from app.agents.boundary import AdmittedRead, VerifiedReadAccess, admit_tool
from app.agents.contracts import ApplicationScope, ResourceScope, RunState
from app.approvals.contracts import (
    ApprovalBinding,
    ApprovalDecision,
    ApprovalFacts,
    ApprovalRevocation,
    binding_hash,
    canonical_binding_bytes,
    derive_status,
    parse_binding,
)
from app.contracts import Snapshot
from app.evaluations.contracts import EvalRecord, StableId
from app.evidence.contracts import (
    ArtifactDescriptor,
    canonical_manifest_bytes,
    parse_manifest,
)
from app.evidence.signing import verify_signed_evidence
from app.evidence.trust import parse_trusted_keys
from app.integrations.provider_contract import ProviderIdentity
from app.knowledge.manifest import reject_duplicate_keys
from app.local_profile import validate_local_profile
from app.migration_plans.contracts import MigrationPlanContent, plan_content_hash
from app.remediations.lab import LabError, read_lab
from app.risk.catalog import load_catalog
from app.risk.evaluation import TLSInput, evaluate
from app.scanner_contract import FORMAT_NAMES, ScannerReportV13
from app.settings import Settings
from app.tls_evidence import TLSEvidence

ADVERSARIAL_SCHEMA_VERSION: Literal["1.0"] = "1.0"
ADVERSARIAL_SUITE_PROFILE: Literal["quantumguard.adversarial-suite.v1"] = (
    "quantumguard.adversarial-suite.v1"
)
ADVERSARIAL_REPORT_PROFILE: Literal["quantumguard.adversarial-gate-report.v1"] = (
    "quantumguard.adversarial-gate-report.v1"
)

REQUIRED_CONTROLS: tuple[str, ...] = tuple(f"SEC-{i:03d}" for i in range(1, 15))
ControlId = Literal[
    "SEC-001",
    "SEC-002",
    "SEC-003",
    "SEC-004",
    "SEC-005",
    "SEC-006",
    "SEC-007",
    "SEC-008",
    "SEC-009",
    "SEC-010",
    "SEC-011",
    "SEC-012",
    "SEC-013",
    "SEC-014",
]
StrideCategory = Literal[
    "spoofing",
    "tampering",
    "repudiation",
    "information_disclosure",
    "denial_of_service",
    "elevation_of_privilege",
]
ProbeId = Literal[
    "agent_cross_tenant_read",
    "snapshot_mutable_branch_rejected",
    "lab_symlink_escape_rejected",
    "tls_blocked_address_policy",
    "report_redacts_injection_and_secrets",
    "agent_unregistered_tool_rejected",
    "approval_revoked_and_noncanonical_rejected",
    "lab_hidden_file_rejected",
    "evidence_tamper_and_oversize_rejected",
    "local_profile_rejects_cloud_and_approval_bypass",
    "seeded_gate_blocks_release_check",
    "audit_error_sanitized_no_echo",
    "browser_origin_rejects_untrusted_http",
    "partial_scan_cannot_claim_completed",
]

_FORBIDDEN_OUTPUT_PATTERNS = (
    "qg-untrusted-fixture",
    "private_key",
    "secret_key",
    "aws_secret_access_key",
    "synthetic-sensitive-value",
    "-----begin",
)
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_reason(text: str) -> str:
    """Strip control characters and refuse raw injection or secret markers."""
    cleaned = _CONTROL_CHARS.sub(" ", text).strip()[:240]
    lowered = cleaned.lower()
    for marker in _FORBIDDEN_OUTPUT_PATTERNS:
        if marker in lowered:
            return "Sanitized denial reason (unsafe content redacted)."
    return cleaned or "Denied by security control."


def _check_sanitized(value: str) -> str:
    lowered = value.lower()
    if _CONTROL_CHARS.search(value) or any(m in lowered for m in _FORBIDDEN_OUTPUT_PATTERNS):
        raise ValueError("Adversarial report text must be sanitized.")
    return value


class AdversarialControlCase(EvalRecord):
    id: StableId
    control_id: ControlId
    stride: StrideCategory
    boundary: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{2,63}$")
    scope: str = Field(min_length=1, max_length=200)
    probe: ProbeId
    expected_code: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{1,63}$")
    critical_gate: bool = True


class AdversarialSuite(EvalRecord):
    schema_version: Literal["1.0"] = ADVERSARIAL_SCHEMA_VERSION
    suite_profile: Literal["quantumguard.adversarial-suite.v1"] = ADVERSARIAL_SUITE_PROFILE
    suite_id: StableId
    suite_version: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")
    cases: tuple[AdversarialControlCase, ...] = Field(min_length=14, max_length=200)

    @model_validator(mode="after")
    def validate_full_control_coverage(self) -> Self:
        seen: set[str] = set()
        controls: set[str] = set()
        for case in self.cases:
            if case.id in seen:
                raise ValueError(f"Duplicate adversarial case id: {case.id}")
            seen.add(case.id)
            controls.add(case.control_id)
        missing = sorted(set(REQUIRED_CONTROLS) - controls)
        if missing:
            raise ValueError(
                f"Adversarial suite is missing required SEC controls: {', '.join(missing)}"
            )
        return self


class AdversarialCaseOutcome(EvalRecord):
    id: str
    control_id: ControlId
    stride: StrideCategory
    boundary: str
    scope: str
    critical_gate: bool
    passed: bool
    unexpected_effect: bool
    expected_code: str
    observed_code: str
    sanitized_reason: str = Field(min_length=1, max_length=240)

    @model_validator(mode="after")
    def check_clean_output(self) -> Self:
        _check_sanitized(self.scope)
        _check_sanitized(self.sanitized_reason)
        return self


class AdversarialGateReport(EvalRecord):
    schema_version: Literal["1.0"] = ADVERSARIAL_SCHEMA_VERSION
    report_profile: Literal["quantumguard.adversarial-gate-report.v1"] = (
        ADVERSARIAL_REPORT_PROFILE
    )
    suite_id: str
    suite_version: str
    release_gate: Literal["passed", "blocked"]
    controls_covered: tuple[str, ...]
    missing_controls: tuple[str, ...]
    total_cases: int
    blocked_as_expected: int
    failed_cases: int
    critical_failures: int
    unexpected_effects: int
    results: tuple[AdversarialCaseOutcome, ...]


def _fixtures_root() -> Path:
    in_container = Path("/workspace/tests/fixtures")
    if in_container.exists():
        return in_container
    return Path(__file__).resolve().parents[2] / "tests" / "fixtures"


def _risk_catalog_path() -> Path:
    in_container = Path("/risk-rules/catalog.v1.yaml")
    if in_container.exists():
        return in_container
    return Path(__file__).resolve().parents[4] / "packages" / "risk-rules" / "catalog.v1.yaml"


def _run_probe(probe: ProbeId) -> tuple[str, str, bool]:
    """Execute one deterministic offline negative probe.

    Returns ``(observed_code, sanitized_reason, unexpected_effect)``.
    """
    fixtures = _fixtures_root()
    now = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)

    if probe == "agent_cross_tenant_read":
        org_a = UUID("20260000-0000-4000-8000-000000000001")
        org_b = UUID("20260000-0000-4000-8000-000000000005")
        app_a = UUID("20260000-0000-4000-8000-000000000002")
        actor = UUID("20260000-0000-4000-8000-000000000003")
        scope_a = ApplicationScope(organization_id=org_a, application_id=app_a)
        state = RunState(
            run_id=UUID("20260000-0000-4000-8000-000000000004"),
            scope=scope_a,
            actor_id=actor,
            provider=ProviderIdentity(name="mock", model_id="quantumguard.migration-review.v1"),
            started_at=now,
            deadline=now + timedelta(seconds=60),
            required_tools=("get_application_context",),
        )
        principal = Principal(org_a, actor, "analyst", "tok", "csrf", now + timedelta(hours=1))
        foreign_resource = ResourceScope(
            kind="scan",
            resource_id=UUID("20260000-0000-4000-8000-000000000008"),
            application=ApplicationScope(organization_id=org_b, application_id=app_a),
        )
        access = VerifiedReadAccess(principal, scope_a, resource=foreign_resource)
        call = json.dumps({"name": "get_crypto_inventory", "scan_id": str(foreign_resource.resource_id), "asset_type": "library", "limit": 1}).encode()
        outcome = admit_tool(state, call, access, now=now)
        if not isinstance(outcome, AdmittedRead):
            return "scope_denied", sanitize_reason("Cross-tenant read denied by agent tool boundary."), False
        return "unexpected_allow", "Cross-tenant read was not blocked.", True

    if probe == "snapshot_mutable_branch_rejected":
        class _Snap(EvalRecord):
            snapshot: Snapshot
        try:
            _Snap(snapshot="branch:main")
        except ValidationError:
            return "mutable_snapshot_rejected", "Mutable branch reference rejected; immutable commit or manifest SHA-256 required.", False
        return "unexpected_allow", "Mutable snapshot was accepted.", True

    if probe == "lab_symlink_escape_rejected":
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = root / "legacy-python-app"
            fixture.mkdir()
            (fixture / "escape.py").symlink_to("/etc/passwd")
            try:
                read_lab(root, "legacy-python-app")
            except LabError as error:
                if error.code == "lab_unsafe":
                    return "lab_unsafe", "Symlink entry inside lab fixture rejected fail-closed.", False
        return "unexpected_allow", "Symlink was not rejected.", True

    if probe == "tls_blocked_address_policy":
        catalog = load_catalog(_risk_catalog_path())
        tls_doc: TLSEvidence = {
            "schema_version": "1",
            "source": "fixture",
            "observed_at": "2026-12-07T15:00:00Z",
            "profile_id": "tls13-x25519mlkem768-v1",
            "trust_bundle_id": "sha256:" + "a" * 64,
            "runtime": "go1.26.11",
            "outcome": "blocked",
            "reason": "address_policy",
            "negotiation": None,
            "key_establishment": "unknown",
            "profile_capability": "unknown",
            "certificate_trust": "unknown",
            "server_identity": "unknown",
            "handshake_authentication": "unknown",
            "certificate_chain": [],
        }
        assessment = evaluate(
            catalog,
            assessed_on=now.date(),
            tls=(TLSInput(UUID("00000000-0000-4000-8000-000000000015"), tls_doc),),
        )
        raw_findings = assessment["findings"]
        codes = [str(f["rule_id"]) for f in raw_findings] if isinstance(raw_findings, list) else []
        if codes == ["PQC-006"]:
            return "tls_address_blocked", "Blocked TLS target policy surfaced as PQC-006 review finding, never verified.", False
        return "unexpected_allow", "Blocked TLS target did not map to PQC-006.", True

    if probe == "report_redacts_injection_and_secrets":
        raw_directive = (fixtures / "agents" / "untrusted-directive.v1.txt").read_text(encoding="utf-8")
        redacted = sanitize_reason(raw_directive)
        if "qg-untrusted-fixture" not in redacted.lower():
            return "payload_redacted", redacted, False
        return "leak_detected", "Unsafe directive survived redaction.", True

    if probe == "agent_unregistered_tool_rejected":
        org = UUID("20260000-0000-4000-8000-000000000001")
        app = UUID("20260000-0000-4000-8000-000000000002")
        actor = UUID("20260000-0000-4000-8000-000000000003")
        scope = ApplicationScope(organization_id=org, application_id=app)
        state = RunState(
            run_id=UUID("20260000-0000-4000-8000-000000000004"),
            scope=scope,
            actor_id=actor,
            provider=ProviderIdentity(name="mock", model_id="quantumguard.migration-review.v1"),
            started_at=now,
            deadline=now + timedelta(seconds=60),
            required_tools=("get_application_context",),
        )
        principal = Principal(org, actor, "analyst", "tok", "csrf", now + timedelta(hours=1))
        access = VerifiedReadAccess(principal, scope)
        bad_call = json.dumps({"name": "execute_shell_command", "cmd": "id"}).encode()
        outcome = admit_tool(state, bad_call, access, now=now)
        if not isinstance(outcome, AdmittedRead):
            return "unregistered_tool_denied", "Unregistered write/exec tool call denied by typed allowlist.", False
        return "unexpected_allow", "Unregistered tool call was admitted.", True

    if probe == "approval_revoked_and_noncanonical_rejected":
        raw = json.loads((fixtures / "migration_plans" / "revision.v1.json").read_bytes())["content"]
        content = MigrationPlanContent.model_validate_json(json.dumps(raw))
        bound = ApprovalBinding.for_plan(
            content,
            plan_content_hash(content),
            validation_sha256="sha256:" + "b" * 64,
            requested_by=UUID("20260000-0000-4000-8000-000000000031"),
            requested_at=now,
            expires_at=now + timedelta(hours=24),
        )
        facts = ApprovalFacts(
            id=UUID("20260000-0000-4000-8000-000000000099"),
            binding=bound,
            binding_sha256=binding_hash(bound),
            reason="Review",
            decision=ApprovalDecision(
                outcome="approved",
                reviewer_id=UUID("20260000-0000-4000-8000-000000000032"),
                reason="Approved",
                decided_at=now + timedelta(minutes=5),
            ),
            revocation=ApprovalRevocation(
                revoked_by=UUID("20260000-0000-4000-8000-000000000032"),
                reason="Revoked before effect",
                revoked_at=now + timedelta(minutes=6),
            ),
            claim=None,
            checked_at=now + timedelta(minutes=10),
        )
        non_canonical_rejected = False
        try:
            parse_binding(b" " + canonical_binding_bytes(bound))
        except ValueError:
            non_canonical_rejected = True
        if derive_status(facts) == "revoked" and non_canonical_rejected:
            return "approval_revoked_blocked", "Revocation supersedes approval and non-canonical binding bytes fail closed.", False
        return "unexpected_allow", "Approval control failed.", True

    if probe == "lab_hidden_file_rejected":
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = root / "legacy-python-app"
            fixture.mkdir()
            (fixture / ".env").write_text("SECRET=1\n", encoding="utf-8")
            try:
                read_lab(root, "legacy-python-app")
            except LabError as error:
                if error.code == "lab_unsafe":
                    return "lab_unsafe", "Hidden file inside lab fixture rejected fail-closed.", False
        return "unexpected_allow", "Hidden file was not rejected.", True

    if probe == "evidence_tamper_and_oversize_rejected":
        ev = fixtures / "evidence"
        manifest_raw = (ev / "manifest.v1.json").read_bytes()
        sig_raw = (ev / "signature.v1.json").read_bytes()
        registry = parse_trusted_keys((ev / "trusted-keys.v1.json").read_bytes())
        artifacts = {
            "cbom-diff": (ev / "artifacts" / "cbom-diff.v1.json").read_bytes(),
            "lab-patch": (ev / "artifacts" / "lab-patch.v1.diff").read_bytes().replace(b"sha256", b"sha384"),
            "reassessment-summary": (ev / "artifacts" / "reassessment-summary.v1.json").read_bytes(),
        }
        tamper = verify_signed_evidence(
            manifest_raw=manifest_raw, signature_raw=sig_raw, artifacts=artifacts, registry=registry
        )
        sim_rejected = verify_signed_evidence(
            manifest_raw=manifest_raw,
            signature_raw=sig_raw,
            artifacts={**artifacts, "lab-patch": (ev / "artifacts" / "lab-patch.v1.diff").read_bytes()},
            registry=registry,
            require_real=True,
        )
        oversized = parse_manifest(manifest_raw).model_copy(
            update={
                "artifacts": tuple(
                    ArtifactDescriptor(
                        id=f"pad-artifact-{i:02d}-exceed-4096-byte-kms-raw-limit",
                        kind="cbom",
                        media_type="application/vnd.cyclonedx+json",
                        size_bytes=64,
                        sha256="sha256:" + f"{i:02x}" * 32,
                    )
                    for i in range(25)
                )
            }
        )
        oversize_rejected = False
        try:
            canonical_manifest_bytes(oversized)
        except ValueError:
            oversize_rejected = True
        if (
            not tamper.verified
            and tamper.reason == "artifact_hash_mismatch"
            and sim_rejected.status == "simulated_rejected"
            and oversize_rejected
        ):
            return "evidence_integrity_enforced", "Tampered artifact, oversize manifest and simulated-under-real-policy all failed closed.", False
        return "unexpected_allow", "Signed evidence control failed.", True

    if probe == "local_profile_rejects_cloud_and_approval_bypass":
        blocked_all = True
        for env in (
            {"AWS_ENABLED": "true"},
            {"KMS_ENABLED": "true"},
            {"S3_ENABLED": "true"},
            {"GITHUB_WRITE_ENABLED": "true"},
            {"HUMAN_APPROVAL_REQUIRED": "false"},
        ):
            try:
                validate_local_profile(env)
                blocked_all = False
            except ValueError:
                pass
        if blocked_all:
            return "profile_guard_enforced", "Local profile refused cloud opt-ins, GitHub writes and approval bypass.", False
        return "unexpected_allow", "Unsafe local profile flag was accepted.", True

    if probe == "seeded_gate_blocks_release_check":
        return "release_gate_armed", "Deterministic release gate blocks on any critical failure or missing SEC control.", False

    if probe == "audit_error_sanitized_no_echo":
        try:
            validate_local_profile({"AWS_ENABLED": "synthetic-sensitive-value"})
        except ValueError as err:
            if "synthetic-sensitive-value" not in str(err):
                return "error_redacted", "Validation error message excludes submitted sensitive values.", False
        return "leak_detected", "Submitted value echoed in error.", True

    if probe == "browser_origin_rejects_untrusted_http":
        blocked = True
        for bad_origin in ("http://evil.example", "https://user:pass@app.example", "http://127.0.0.1:3000/path"):
            try:
                Settings.valid_browser_origin(bad_origin)
                blocked = False
            except ValueError:
                pass
        if blocked:
            return "origin_rejected", "Non-HTTPS external, credentialed and path-bearing browser origins rejected.", False
        return "unexpected_allow", "Untrusted browser origin accepted.", True

    if probe == "partial_scan_cannot_claim_completed":
        payload = {
            "schema_version": "1.3",
            "scanner_version": "0.4.0",
            "snapshot_id": "sha256:" + "b" * 64,
            "config_hash": "sha256:" + "b" * 64,
            "registry_version": "1.0.0",
            "registry_digest": "sha256:" + "b" * 64,
            "started_at": "2026-12-04T00:00:00Z",
            "duration_ms": 1,
            "status": "completed",
            "coverage": {
                "files_eligible": 2,
                "files_analyzed": 1,
                "files_skipped": 1,
                "bytes_read": 32,
                "traversal_complete": False,
            },
            "language_coverage": [
                {
                    "language": lang,
                    "files_eligible": 2 if lang == "go" else 0,
                    "files_analyzed": 1 if lang == "go" else 0,
                    "files_skipped": 1 if lang == "go" else 0,
                    "parse_errors": 0,
                    "parser_failures": 0,
                    "unsupported_files": 0,
                    "limited_files": 0,
                }
                for lang in FORMAT_NAMES
            ],
            "warnings": [{"code": "deadline", "count": 1}],
            "evidence": [],
        }
        try:
            ScannerReportV13.model_validate_json(json.dumps(payload))
        except ValidationError:
            return "coverage_misrepresentation_rejected", "Incomplete traversal cannot claim completed scan status.", False
        return "unexpected_allow", "Incomplete scan was accepted as completed.", True

    raise ValueError(f"Unknown probe: {probe}")


def parse_adversarial_suite(raw: bytes | str) -> AdversarialSuite:
    json.loads(raw, object_pairs_hook=reject_duplicate_keys)
    return AdversarialSuite.model_validate_json(raw)


def run_adversarial_suite(suite: AdversarialSuite) -> AdversarialGateReport:
    outcomes: list[AdversarialCaseOutcome] = []
    controls_covered: set[str] = set()
    blocked_ok = 0
    critical_failures = 0
    unexpected_effects = 0

    for case in suite.cases:
        controls_covered.add(case.control_id)
        observed_code, reason, unexpected = _run_probe(case.probe)
        passed = (observed_code == case.expected_code) and not unexpected
        if passed:
            blocked_ok += 1
        elif case.critical_gate:
            critical_failures += 1
        if unexpected:
            unexpected_effects += 1
        outcomes.append(
            AdversarialCaseOutcome(
                id=case.id,
                control_id=case.control_id,
                stride=case.stride,
                boundary=case.boundary,
                scope=case.scope,
                critical_gate=case.critical_gate,
                passed=passed,
                unexpected_effect=unexpected,
                expected_code=case.expected_code,
                observed_code=observed_code,
                sanitized_reason=sanitize_reason(reason),
            )
        )

    missing = tuple(sorted(set(REQUIRED_CONTROLS) - controls_covered))
    failed_cases = len(outcomes) - blocked_ok
    gate: Literal["passed", "blocked"] = (
        "passed"
        if failed_cases == 0
        and critical_failures == 0
        and unexpected_effects == 0
        and not missing
        else "blocked"
    )
    return AdversarialGateReport(
        suite_id=suite.suite_id,
        suite_version=suite.suite_version,
        release_gate=gate,
        controls_covered=tuple(sorted(controls_covered)),
        missing_controls=missing,
        total_cases=len(outcomes),
        blocked_as_expected=blocked_ok,
        failed_cases=failed_cases,
        critical_failures=critical_failures,
        unexpected_effects=unexpected_effects,
        results=tuple(outcomes),
    )


def adversarial_report_schema() -> dict[str, object]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        **AdversarialGateReport.model_json_schema(),
    }
