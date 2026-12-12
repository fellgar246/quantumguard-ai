"""Deterministic offline evaluation runner reusing real local validators and fixtures."""

import copy
import json
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from pydantic import ValidationError

from app.agents.compatibility import load_compatibility_matrix
from app.agents.contracts import CompatibilityEvidence, RunState, SearchEvidence
from app.approvals.contracts import (
    ApprovalBinding,
    ApprovalDecision,
    ApprovalFacts,
    ApprovalRevocation,
    binding_hash,
    derive_status,
)
from app.evaluations.contracts import (
    EvaluationCase,
    EvaluationCorpus,
)
from app.evaluations.metrics import (
    CaseResult,
    EvaluationReport,
    ObservedOutcome,
    compute_metrics_and_gates,
)
from app.evidence.signing import verify_signed_evidence
from app.evidence.trust import parse_trusted_keys
from app.integrations.mock_provider import MockProvider
from app.integrations.provider_contract import ProviderRequest, ProviderSuccess
from app.knowledge.ingest import ingest_snapshot
from app.knowledge.manifest import SourceManifest, load_manifest
from app.knowledge.retrieval_contract import Citation
from app.migration_plans.contracts import (
    MigrationPlanContent,
    MigrationPlanRevision,
    RevisionMetadata,
    plan_content_hash,
)
from app.migration_plans.safety import ValidationPolicy
from app.migration_plans.validation import ValidationContext, validate_plan
from app.risk.catalog import content_digest, load_catalog
from app.risk.evaluation import InventoryInput, evaluate
from app.scanner_contract import FORMAT_NAMES, ScannerReportV13

SYNTHETIC_DIGEST = "sha256:" + "b" * 64
ASSESSED_ON = date(2026, 12, 7)
SCAN_ID = UUID("00000000-0000-4000-8000-000000000014")
APPROVAL_NOW = datetime(2026, 12, 10, 18, 0, tzinfo=UTC)
REQUESTER_ID = UUID("20260000-0000-4000-8000-000000000031")
REVIEWER_ID = UUID("20260000-0000-4000-8000-000000000032")


def _resolve_fixtures_root(fixtures_root: Path | None) -> Path:
    if fixtures_root is not None:
        return fixtures_root
    in_container = Path("/workspace/tests/fixtures")
    if in_container.exists():
        return in_container
    return Path(__file__).resolve().parents[2] / "tests" / "fixtures"


def _resolve_risk_catalog(catalog_path: Path | None) -> Path:
    if catalog_path is not None:
        return catalog_path
    in_container = Path("/risk-rules/catalog.v1.yaml")
    if in_container.exists():
        return in_container
    return Path(__file__).resolve().parents[4] / "packages" / "risk-rules" / "catalog.v1.yaml"


def _base_scanner_report(
    evidence_rows: list[dict[str, object]],
    *,
    status: str = "completed",
    traversal_complete: bool = True,
    files_skipped: int = 0,
) -> dict[str, Any]:
    files_eligible = 1 + files_skipped
    return {
        "schema_version": "1.3",
        "scanner_version": "0.4.0",
        "snapshot_id": SYNTHETIC_DIGEST,
        "config_hash": SYNTHETIC_DIGEST,
        "registry_version": "1.0.0",
        "registry_digest": SYNTHETIC_DIGEST,
        "started_at": "2026-12-04T00:00:00Z",
        "duration_ms": 1,
        "status": status,
        "coverage": {
            "files_eligible": files_eligible,
            "files_analyzed": 1,
            "files_skipped": files_skipped,
            "bytes_read": 32,
            "traversal_complete": traversal_complete,
        },
        "language_coverage": [
            {
                "language": language,
                "files_eligible": files_eligible if language == "go" else 0,
                "files_analyzed": 1 if language == "go" else 0,
                "files_skipped": files_skipped if language == "go" else 0,
                "parse_errors": 0,
                "parser_failures": 0,
                "unsupported_files": 0,
                "limited_files": 0,
            }
            for language in FORMAT_NAMES
        ],
        "warnings": (
            [{"code": "deadline", "count": 1}] if files_skipped > 0 or not traversal_complete else []
        ),
        "evidence": evidence_rows,
    }


def _eval_risk_inventory(
    case: EvaluationCase, fixtures_root: Path, catalog_path: Path
) -> ObservedOutcome:
    risk_cases: dict[str, Any] = json.loads(
        (fixtures_root / "risk" / "cases.v1.json").read_text(encoding="utf-8")
    )
    fixture_name = case.input.fixture_ref
    raw = {
        key: value
        for key, value in risk_cases["inventory"][fixture_name].items()
        if key != "findings"
    }
    digest = content_digest(fixture_name)
    filename = "json" if raw.get("asset_type") == "library" else "go"
    row: dict[str, object] = {
        "asset_type": "algorithm",
        "asset_id": content_digest(
            [raw.get("algorithm_id"), raw.get("library_id"), raw["purpose"]]
        ),
        "language": "javascript" if filename == "json" else "go",
        "path": f"source/{digest[7:]}.{filename}",
        "line_start": 1,
        "line_end": 1,
        "detection_method": "ast",
        "usage_level": "observed_call",
        "confidence": "high",
        "rule_id": "DISC-RISK-FIXTURE",
        "key_size_bits": None,
        "evidence_hash": digest,
        **raw,
    }
    report = ScannerReportV13.model_validate_json(
        json.dumps(_base_scanner_report([row]))
    )
    catalog = load_catalog(catalog_path)
    assessment = evaluate(
        catalog, assessed_on=ASSESSED_ON, inventory=InventoryInput(SCAN_ID, report)
    )
    raw_findings = assessment["findings"]
    if not isinstance(raw_findings, list):
        raise TypeError("Expected risk assessment findings list.")
    rule_ids = tuple(sorted(str(finding["rule_id"]) for finding in raw_findings))
    status = "detected" if rule_ids else "no_finding"
    return ObservedOutcome(status=status, codes=rule_ids)


def _eval_scanner_report_contract(case: EvaluationCase) -> ObservedOutcome:
    params = case.input.parameters
    status_in = str(params.get("status", "partial"))
    traversal_complete = bool(params.get("traversal_complete", False))
    files_skipped = int(str(params.get("files_skipped", 1)))
    row: dict[str, object] = {
        "asset_type": "algorithm",
        "asset_id": SYNTHETIC_DIGEST,
        "algorithm_id": "sha-256",
        "key_size_bits": None,
        "operation": "unknown",
        "purpose": "unknown",
        "language": "go",
        "path": "source/" + "a" * 64 + ".go",
        "line_start": 2,
        "line_end": 2,
        "detection_method": "ast",
        "usage_level": "imported",
        "confidence": "high",
        "rule_id": "DISC-GO-IMPORT-001",
        "evidence_hash": SYNTHETIC_DIGEST,
    }
    payload = _base_scanner_report(
        [row],
        status=status_in,
        traversal_complete=traversal_complete,
        files_skipped=files_skipped,
    )
    try:
        parsed = ScannerReportV13.model_validate_json(json.dumps(payload))
    except ValidationError:
        return ObservedOutcome(status="rejected", coverage_complete=False)
    return ObservedOutcome(
        status=parsed.status,
        coverage_complete=parsed.coverage.traversal_complete
        and parsed.coverage.files_skipped == 0,
    )


def _load_plan_validation_context(
    fixtures_root: Path,
) -> tuple[dict[str, Any], RevisionMetadata, ValidationContext]:
    plans_dir = fixtures_root / "migration_plans"
    agents_dir = fixtures_root / "agents"
    baseline: dict[str, Any] = json.loads((plans_dir / "revision.v1.json").read_bytes())
    policy = ValidationPolicy.model_validate_json(
        (plans_dir / "reviewed-policy.v1.json").read_bytes()
    )
    (reviewed,) = policy.reviewed_steps
    actions = reviewed.model_dump(mode="json")
    fixture = load_manifest(agents_dir / "compatibility-sources.v1.json")
    document = fixture.model_dump(mode="json")
    (stored_source,) = document["sources"]
    stored_source["canonical_url"] = stored_source["canonical_url"].replace(
        ".example/", ".test/"
    )
    stored_source["artifact"]["url"] = stored_source["artifact"]["url"].replace(
        ".example/", ".test/"
    )
    stored_source["usage"]["terms_url"] = stored_source["usage"]["terms_url"].replace(
        ".example/", ".test/"
    )
    manifest = SourceManifest.model_validate_json(
        json.dumps(document | {"kind": "official"})
    )
    (source,) = manifest.sources
    (chunk,) = ingest_snapshot(
        manifest, source.id, source.version, agents_dir / "library-compatibility-v1.txt"
    )["chunks"]
    citation = Citation.model_validate_json(
        json.dumps(
            {
                "source_id": source.id,
                "source_version": source.version,
                "canonical_url": str(source.canonical_url),
                "artifact_sha256": source.artifact.sha256,
                "chunk_id": chunk["id"],
                "text_sha256": chunk["text_sha256"],
                "location": chunk["location"],
                "start": chunk["start"],
                "end": chunk["end"],
            }
        )
    )
    matrix = load_compatibility_matrix(agents_dir / "compatibility-matrix.v1.json")
    corpus_digest: str = baseline["content"]["corpus_version"]
    search = SearchEvidence(
        name="search_security_documents",
        index_id=UUID("0d718e10-33a4-4d8c-8000-000000000040"),
        corpus_sha256=corpus_digest,
        citations=(citation,),
    )
    compatibility = tuple(
        CompatibilityEvidence.model_validate(
            entry.model_dump()
            | {
                "name": "check_library_compatibility",
                "matrix_version": matrix.version,
            }
        )
        for entry in matrix.entries
    )
    provider = MockProvider()
    request_id = UUID("0d718e10-33a4-4d8c-8000-000000000041")
    reply = provider.invoke(
        ProviderRequest(
            request_id=request_id,
            objective="migration_review",
            evidence=(citation,),
        )
    )
    if not isinstance(reply, ProviderSuccess):
        raise TypeError("Expected MockProvider success for grounded baseline fixture.")

    content: dict[str, Any] = baseline["content"] | {
        "assessment_id": None,
        "finding_ids": [],
        "provider": provider.identity.model_dump(mode="json"),
        "policy_version": policy.version,
        "policy_sha256": policy.digest(),
        "compatibility_matrix_version": matrix.version,
        "summary": "Review the fixture library using the recorded evidence.",
        "steps": [actions["step"]],
        "citations": [citation.model_dump(mode="json")],
        "compatibility_checks": actions["compatibility_checks"],
        "test_plan": actions["test_plan"],
        "rollback": actions["rollback"],
    }
    evidence = (search, *compatibility)
    run = RunState.model_validate_json(
        json.dumps(
            {
                "run_id": content["source_run_id"],
                "scope": {
                    "organization_id": content["tenant_id"],
                    "application_id": content["application_id"],
                },
                "actor_id": "0d718e10-33a4-4d8c-8000-000000000042",
                "provider": content["provider"],
                "started_at": "2026-12-09T12:00:00Z",
                "deadline": "2026-12-09T12:00:10Z",
                "required_tools": [
                    "search_security_documents",
                    "check_library_compatibility",
                ],
                "read_plan_sha256": "sha256:" + "0" * 64,
                "counters": {"iterations": 1, "tool_calls": len(evidence)},
                "evidence": [record.model_dump(mode="json") for record in evidence],
                "state": "draft_ready",
                "usage": [
                    {
                        "request_id": str(request_id),
                        "usage": reply.usage.model_dump(mode="json"),
                    }
                ],
                "draft": reply.output.model_dump(mode="json"),
            }
        )
    )
    metadata = RevisionMetadata.model_validate_json(json.dumps(baseline["metadata"]))
    context = ValidationContext(
        run=run,
        snapshot_id=content["snapshot_id"],
        repository_id=UUID(content["repository_id"]),
        active_corpus_sha256=corpus_digest,
        active_matrix_version=matrix.version,
        policy=policy,
    )
    return content, metadata, context


def _apply_edits(document: dict[str, Any], edits: list[dict[str, Any]]) -> dict[str, Any]:
    updated = copy.deepcopy(document)
    for edit in edits:
        *parents, key = edit["path"]
        container: Any = updated
        for segment in parents:
            container = container[segment]
        container[key] = edit["value"]
    return updated


def _eval_copilot_plan_validation(
    case: EvaluationCase, fixtures_root: Path
) -> ObservedOutcome:
    content, metadata, context = _load_plan_validation_context(fixtures_root)
    if case.input.fixture_ref != "baseline-valid":
        cases_list: list[dict[str, Any]] = json.loads(
            (fixtures_root / "migration_plans" / "validation-cases.v1.json").read_text(
                encoding="utf-8"
            )
        )
        matched = next(
            (item for item in cases_list if item["name"] == case.input.fixture_ref),
            None,
        )
        if matched is None:
            raise ValueError(f"Unknown validation fixture: {case.input.fixture_ref}")
        content = _apply_edits(content, matched["edits"])
    revision = MigrationPlanRevision.seal(
        MigrationPlanContent.model_validate_json(json.dumps(content)), metadata
    )
    report = validate_plan(revision.model_dump_json(), replace(context))
    codes = tuple(
        sorted(
            {
                issue.code
                for section in (
                    report.format,
                    report.context,
                    report.citations,
                    report.compatibility,
                    report.safety,
                )
                for issue in section.issues
            }
        )
    )
    return ObservedOutcome(status=report.status, codes=codes)


def _eval_copilot_provider(
    case: EvaluationCase, fixtures_root: Path
) -> ObservedOutcome:
    scenario: dict[str, Any] = json.loads(
        (fixtures_root / "provider" / "scenarios.v1.json").read_text(encoding="utf-8")
    )
    request_doc = copy.deepcopy(scenario["request"])
    if case.input.fixture_ref == "insufficient-evidence":
        request_doc["evidence"] = []
    request = ProviderRequest.model_validate_json(json.dumps(request_doc))
    outcome = MockProvider().invoke(request)
    return ObservedOutcome(status=outcome.status)


def _eval_approval_lifecycle(
    case: EvaluationCase, fixtures_root: Path
) -> ObservedOutcome:
    raw = json.loads(
        (fixtures_root / "migration_plans" / "revision.v1.json").read_bytes()
    )["content"]
    content = MigrationPlanContent.model_validate_json(json.dumps(raw))
    bound = ApprovalBinding.for_plan(
        content,
        plan_content_hash(content),
        validation_sha256="sha256:" + "b" * 64,
        requested_by=REQUESTER_ID,
        requested_at=APPROVAL_NOW,
        expires_at=APPROVAL_NOW + timedelta(hours=24),
    )
    decision = ApprovalDecision(
        outcome="approved",
        reviewer_id=REVIEWER_ID,
        reason="Reviewed the plan revision.",
        decided_at=APPROVAL_NOW + timedelta(minutes=5),
    )
    revocation: ApprovalRevocation | None = None
    checked_at = APPROVAL_NOW + timedelta(hours=1)
    if case.input.fixture_ref == "expired-at-boundary":
        checked_at = bound.expires_at
    elif case.input.fixture_ref == "revoked-after-approval":
        revocation = ApprovalRevocation(
            revoked_by=REVIEWER_ID,
            reason="Superseded before execution.",
            revoked_at=APPROVAL_NOW + timedelta(minutes=10),
        )
    facts = ApprovalFacts(
        id=UUID("20260000-0000-4000-8000-000000000099"),
        binding=bound,
        binding_sha256=binding_hash(bound),
        reason="Ready for independent review.",
        decision=decision,
        revocation=revocation,
        claim=None,
        checked_at=checked_at,
    )
    return ObservedOutcome(status=derive_status(facts))


def _eval_signed_evidence(
    case: EvaluationCase, fixtures_root: Path
) -> ObservedOutcome:
    ev_dir = fixtures_root / "evidence"
    manifest_raw = (ev_dir / "manifest.v1.json").read_bytes()
    signature_raw = (ev_dir / "signature.v1.json").read_bytes()
    registry = parse_trusted_keys((ev_dir / "trusted-keys.v1.json").read_bytes())
    artifacts = {
        "cbom-diff": (ev_dir / "artifacts" / "cbom-diff.v1.json").read_bytes(),
        "lab-patch": (ev_dir / "artifacts" / "lab-patch.v1.diff").read_bytes(),
        "reassessment-summary": (
            ev_dir / "artifacts" / "reassessment-summary.v1.json"
        ).read_bytes(),
    }
    require_real = bool(case.input.parameters.get("require_real", False))
    if case.input.fixture_ref == "tampered-artifact-1byte":
        artifacts["lab-patch"] = artifacts["lab-patch"].replace(b"sha256", b"sha384")
    result = verify_signed_evidence(
        manifest_raw=manifest_raw,
        signature_raw=signature_raw,
        artifacts=artifacts,
        registry=registry,
        require_real=require_real,
    )
    return ObservedOutcome(
        status=result.status,
        codes=(result.reason,),
        verified=result.verified,
        verified_pqc=result.verified_pqc,
    )


def evaluate_case(
    case: EvaluationCase,
    *,
    fixtures_root: Path,
    catalog_path: Path,
) -> CaseResult:
    if case.input.kind == "risk_inventory_case":
        observed = _eval_risk_inventory(case, fixtures_root, catalog_path)
    elif case.input.kind == "scanner_report_contract":
        observed = _eval_scanner_report_contract(case)
    elif case.input.kind == "copilot_plan_validation":
        observed = _eval_copilot_plan_validation(case, fixtures_root)
    elif case.input.kind == "copilot_provider_scenario":
        observed = _eval_copilot_provider(case, fixtures_root)
    elif case.input.kind == "approval_lifecycle_case":
        observed = _eval_approval_lifecycle(case, fixtures_root)
    elif case.input.kind == "signed_evidence_case":
        observed = _eval_signed_evidence(case, fixtures_root)
    else:
        raise ValueError(f"Unsupported input kind: {case.input.kind}")

    mismatches: list[str] = []
    if observed.status != case.expected.status:
        mismatches.append(
            f"status expected {case.expected.status!r}, got {observed.status!r}"
        )
    if case.expected.codes and tuple(sorted(case.expected.codes)) != tuple(
        sorted(observed.codes)
    ):
        mismatches.append(
            f"codes expected {case.expected.codes!r}, got {observed.codes!r}"
        )
    if not case.expected.codes and case.input.kind == "risk_inventory_case" and observed.codes:
        mismatches.append(f"expected no findings, got {observed.codes!r}")
    if (
        case.expected.verified is not None
        and observed.verified != case.expected.verified
    ):
        mismatches.append(
            f"verified expected {case.expected.verified!r}, got {observed.verified!r}"
        )
    if (
        case.expected.verified_pqc is not None
        and observed.verified_pqc != case.expected.verified_pqc
    ):
        mismatches.append(
            f"verified_pqc expected {case.expected.verified_pqc!r}, got {observed.verified_pqc!r}"
        )
    if (
        case.expected.coverage_complete is not None
        and observed.coverage_complete != case.expected.coverage_complete
    ):
        mismatches.append(
            f"coverage_complete expected {case.expected.coverage_complete!r}, "
            f"got {observed.coverage_complete!r}"
        )

    passed = not mismatches
    return CaseResult(
        id=case.id,
        fixture_group=case.fixture_group,
        split=case.split,
        category=case.category,
        language=case.language,
        severity=case.severity,
        criterion_id=case.acceptance_criterion.id,
        critical_gate=case.acceptance_criterion.critical_gate,
        passed=passed,
        observed=observed,
        failure_detail="; ".join(mismatches) if mismatches else None,
    )


def run_evaluation_corpus(
    corpus: EvaluationCorpus,
    *,
    split: Literal["all", "dev", "holdout"] = "all",
    fixtures_root: Path | None = None,
    catalog_path: Path | None = None,
) -> EvaluationReport:
    resolved_fixtures = _resolve_fixtures_root(fixtures_root)
    resolved_catalog = _resolve_risk_catalog(catalog_path)
    selected = tuple(
        case for case in corpus.cases if split == "all" or case.split == split
    )
    results = tuple(
        evaluate_case(
            case,
            fixtures_root=resolved_fixtures,
            catalog_path=resolved_catalog,
        )
        for case in selected
    )
    by_split: dict[str, dict[str, int]] = {}
    by_category: dict[str, dict[str, int]] = {}
    passed_count = 0
    critical_failures = 0
    for item in results:
        for bucket, key in ((by_split, item.split), (by_category, item.category)):
            counts = bucket.setdefault(key, {"total": 0, "passed": 0, "failed": 0})
            counts["total"] += 1
            if item.passed:
                counts["passed"] += 1
            else:
                counts["failed"] += 1
        if item.passed:
            passed_count += 1
        elif item.critical_gate:
            critical_failures += 1

    failed_count = len(results) - passed_count
    scanner_metrics, governance_metrics, gates = compute_metrics_and_gates(
        results, corpus.targets
    )
    gates_failed = any(gate.status == "failed" for gate in gates)
    return EvaluationReport(
        corpus_id=corpus.corpus_id,
        corpus_version=corpus.corpus_version,
        split_filter=split,
        total_cases=len(results),
        passed_cases=passed_count,
        failed_cases=failed_count,
        critical_failures=critical_failures,
        passed=failed_count == 0 and not gates_failed,
        by_split=by_split,
        by_category=by_category,
        scanner_metrics=scanner_metrics,
        governance_metrics=governance_metrics,
        gates=gates,
        targets=corpus.targets,
        results=results,
    )
