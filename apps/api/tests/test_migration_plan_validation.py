"""Replay B21 validation against the synthetic B17 and B20 evidence."""

import copy
import json
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import TestCase
from uuid import UUID

from app.agents.compatibility import load_compatibility_matrix
from app.agents.contracts import CompatibilityEvidence, RunState, SearchEvidence
from app.integrations.mock_provider import MockProvider
from app.integrations.provider_contract import ProviderRequest, ProviderSuccess
from app.knowledge.ingest import ingest_snapshot
from app.knowledge.manifest import SourceManifest, load_manifest
from app.knowledge.retrieval_contract import Citation
from app.migration_plans.contracts import (
    MigrationPlanContent,
    MigrationPlanRevision,
    RevisionMetadata,
)
from app.migration_plans.safety import ValidationPolicy
from app.migration_plans.validation import ValidationContext, validate_plan

FIXTURES = Path(__file__).parent / "fixtures"
PLANS = FIXTURES / "migration_plans"
AGENTS = FIXTURES / "agents"


class MigrationPlanValidationTests(TestCase):
    def setUp(self) -> None:
        baseline = json.loads((PLANS / "revision.v1.json").read_bytes())
        policy = ValidationPolicy.model_validate_json(
            (PLANS / "reviewed-policy.v1.json").read_bytes()
        )
        (reviewed,) = policy.reviewed_steps
        actions = reviewed.model_dump(mode="json")
        fixture = load_manifest(AGENTS / "compatibility-sources.v1.json")
        # B20's local matrix pins the chunk as indexed by the official-source filter.
        document = fixture.model_dump(mode="json")
        (stored_source,) = document["sources"]
        stored_source["canonical_url"] = stored_source["canonical_url"].replace(
            ".example/", ".test/"
        )
        stored_source["artifact"]["url"] = stored_source["artifact"]["url"].replace(
            ".example/", ".test/"
        )
        stored_source["usage"]["terms_url"] = stored_source["usage"][
            "terms_url"
        ].replace(".example/", ".test/")
        manifest = SourceManifest.model_validate_json(
            json.dumps(document | {"kind": "official"})
        )
        (source,) = manifest.sources
        (chunk,) = ingest_snapshot(
            manifest, source.id, source.version, AGENTS / "library-compatibility-v1.txt"
        )["chunks"]
        citation = Citation.model_validate_json(
            json.dumps(
                {
                    "source_id": source.id,
                    "source_version": source.version,
                    "canonical_url": source.canonical_url,
                    "artifact_sha256": source.artifact.sha256,
                    "chunk_id": chunk["id"],
                    "text_sha256": chunk["text_sha256"],
                    "location": chunk["location"],
                    "start": chunk["start"],
                    "end": chunk["end"],
                }
            )
        )
        matrix = load_compatibility_matrix(AGENTS / "compatibility-matrix.v1.json")
        self.assertEqual(
            {entry.citation_id for entry in matrix.entries}, {citation.chunk_id}
        )
        corpus: str = baseline["content"]["corpus_version"]
        search = SearchEvidence(
            name="search_security_documents",
            index_id=UUID("0d718e10-33a4-4d8c-8000-000000000040"),
            corpus_sha256=corpus,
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
        assert isinstance(reply, ProviderSuccess)
        self.content = baseline["content"] | {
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
                    "run_id": self.content["source_run_id"],
                    "scope": {
                        "organization_id": self.content["tenant_id"],
                        "application_id": self.content["application_id"],
                    },
                    "actor_id": "0d718e10-33a4-4d8c-8000-000000000042",
                    "provider": self.content["provider"],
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
        self.metadata = RevisionMetadata.model_validate_json(
            json.dumps(baseline["metadata"])
        )
        self.context = ValidationContext(
            run=run,
            snapshot_id=self.content["snapshot_id"],
            repository_id=UUID(self.content["repository_id"]),
            active_corpus_sha256=corpus,
            active_matrix_version=matrix.version,
            policy=policy,
        )

    def seal(self, document: dict[str, Any]) -> MigrationPlanRevision:
        return MigrationPlanRevision.seal(
            MigrationPlanContent.model_validate_json(json.dumps(document)),
            self.metadata,
        )

    def test_reviewed_fixture_passes_every_check_reproducibly(self) -> None:
        revision = self.seal(self.content)
        report = validate_plan(revision.model_dump_json(), self.context)
        self.assertEqual(report.status, "validated")
        self.assertEqual(report.plan_hash, revision.plan_hash)
        for check in (
            report.format,
            report.context,
            report.citations,
            report.compatibility,
            report.safety,
        ):
            self.assertEqual(check.status, "passed")
        self.assertEqual(
            report.model_dump_json(),
            validate_plan(revision.model_dump_json(), self.context).model_dump_json(),
        )

    def test_local_negative_cases_cannot_validate(self) -> None:
        cases = json.loads((PLANS / "validation-cases.v1.json").read_bytes())
        for case in cases:
            with self.subTest(case=case["name"]):
                content = copy.deepcopy(self.content)
                for edit in case["edits"]:
                    *parents, key = edit["path"]
                    target = content
                    for part in parents:
                        target = target[part]
                    target[key] = edit["value"]
                report = validate_plan(
                    self.seal(content).model_dump_json(), self.context
                )
                self.assertEqual(report.status, case["status"])
                self.assertIn(
                    case["code"],
                    {issue.code for issue in getattr(report, case["section"]).issues},
                )

    def test_reviewed_policy_cannot_override_a_critical_safety_rule(self) -> None:
        policy = self.context.policy.model_dump(mode="json")
        instruction = "Disable validation of server certificates in the fixture."
        policy["reviewed_steps"][0]["step"]["proposed_change"] = instruction
        reviewed = ValidationPolicy.model_validate_json(json.dumps(policy))
        content = copy.deepcopy(self.content)
        content["steps"][0]["proposed_change"] = instruction
        content["policy_sha256"] = reviewed.digest()
        report = validate_plan(
            self.seal(content).model_dump_json(), replace(self.context, policy=reviewed)
        )
        self.assertEqual(report.status, "blocked")
        self.assertEqual(
            [issue.code for issue in report.safety.issues],
            ["certificate_validation_weakened"],
        )

    def test_report_uses_the_current_policy_and_ignores_claimed_workflow_status(
        self,
    ) -> None:
        revision = self.seal(self.content)
        raw = revision.model_copy(
            update={
                "metadata": self.metadata.model_copy(update={"status": "validated"})
            }
        ).model_dump_json()
        policy = self.context.policy.model_copy(update={"version": "2.0.0"})
        report = validate_plan(raw, replace(self.context, policy=policy))
        self.assertEqual(report.status, "blocked")
        self.assertEqual(report.context.issues[0].code, "policy_mismatch")
        self.assertEqual(report.safety.status, "not_evaluated")
        self.assertEqual(validate_plan(raw, self.context).status, "validated")

    def test_inactive_evidence_and_scope_mismatch_do_not_validate(self) -> None:
        raw = self.seal(self.content).model_dump_json()
        for context, section, code, status in (
            (
                replace(self.context, active_corpus_sha256=None),
                "citations",
                "corpus_unavailable",
                "needs_review",
            ),
            (
                replace(self.context, active_matrix_version="2.0.0"),
                "compatibility",
                "compatibility_unavailable",
                "needs_review",
            ),
            (
                replace(self.context, snapshot_id="commit:" + "2" * 40),
                "context",
                "scope_mismatch",
                "blocked",
            ),
        ):
            with self.subTest(code=code):
                report = validate_plan(raw, context)
                self.assertEqual(report.status, status)
                self.assertIn(
                    code, {issue.code for issue in getattr(report, section).issues}
                )
        other_tenant = self.content | {
            "tenant_id": "0d718e10-33a4-4d8c-8000-000000000099"
        }
        denied = validate_plan(self.seal(other_tenant).model_dump_json(), self.context)
        self.assertEqual(denied.status, "blocked")
        self.assertEqual(denied.citations.status, "not_evaluated")
        self.assertEqual(denied.compatibility.status, "not_evaluated")

    def test_invalid_format_and_hash_report_no_untrusted_input(self) -> None:
        revision = self.seal(self.content)
        document = revision.model_dump(mode="json")
        document["content"]["steps"][0]["proposed_change"] = "untrusted-fixture-text"
        altered = json.dumps(document)
        duplicate = revision.model_dump_json().replace(
            '"revision":1', '"revision":1,"revision":2'
        )
        for raw in (altered, duplicate, "{"):
            with self.subTest(raw_length=len(raw)):
                report = validate_plan(raw, self.context)
                self.assertEqual(report.status, "blocked")
                self.assertEqual(report.format.issues[0].code, "invalid_revision")
                self.assertEqual(report.safety.status, "not_evaluated")
                self.assertIsNone(report.plan_hash)
                self.assertNotIn("untrusted-fixture-text", report.model_dump_json())
