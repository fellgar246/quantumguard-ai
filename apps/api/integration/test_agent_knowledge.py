"""Replay documentary search and cited library decisions with offline fixtures."""

import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.access import AccessError, context_value
from app.agents.__main__ import main as agent_cli
from app.agents.checkpoints import (
    Checkpoint,
    RunPlan,
    execute_evidence_read,
    resume_run,
    start_run,
)
from app.agents.compatibility import (
    install_compatibility_matrix,
    load_compatibility_matrix,
)
from app.agents.contracts import RunState
from app.integrations.mock_provider import MOCK_IDENTITY
from app.knowledge.ingest import ingest_snapshot
from app.knowledge.manifest import ManifestError, SourceManifest, load_manifest
from app.knowledge.retrieval import activate_index, build_index
from app.knowledge.retrieval_contract import RetrievalIndex
from app.knowledge.store import activate_source, deactivate_source, register_source
from integration.test_agent_checkpoints import agent_request
from integration.test_scan_jobs import ANALYST_EMAIL, ScanPersistenceTestCase

FIXTURES = Path(__file__).parents[1] / "tests" / "fixtures" / "agents"
SOURCE = "synthetic-library-compatibility"
SOURCE_VERSION = "1.0"
QUERY = "Quartz compatibility"

SEARCH_CALL: dict[str, object] = {
    "name": "search_security_documents",
    "query": QUERY,
    "top_k": 1,
    "sources": [{"source_id": SOURCE, "version": SOURCE_VERSION}],
}
COMPATIBILITY_CALL: dict[str, object] = {
    "name": "check_library_compatibility",
    "library_id": "pypi:fixture-library",
    "library_version": "1.2.3",
    "algorithm_id": "ml-kem-768",
    "purpose": "key_establishment",
}
type Caller = tuple[TestClient, dict[str, str]]


def official_compatibility_fixture() -> tuple[SourceManifest, Path]:
    fixture = load_manifest(FIXTURES / "compatibility-sources.v1.json")
    # Exercise the production filter with a synthetic source in the disposable database.
    document = fixture.model_dump(mode="json")
    (source,) = document["sources"]
    source["canonical_url"] = source["canonical_url"].replace(".example/", ".test/")
    source["artifact"]["url"] = source["artifact"]["url"].replace(".example/", ".test/")
    source["usage"]["terms_url"] = source["usage"]["terms_url"].replace(
        ".example/", ".test/"
    )
    manifest = SourceManifest.model_validate_json(
        json.dumps(document | {"kind": "official"})
    )
    return manifest, FIXTURES / "library-compatibility-v1.txt"


class AgentKnowledgeTestCase(ScanPersistenceTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.manifest, snapshot = official_compatibility_fixture()
        register_source(self.owner, self.manifest, SOURCE, SOURCE_VERSION, snapshot)
        activate_source(self.owner, self.manifest, SOURCE, SOURCE_VERSION)
        (self.chunk,) = ingest_snapshot(
            self.manifest, SOURCE, SOURCE_VERSION, snapshot
        )["chunks"]
        self.matrix = load_compatibility_matrix(
            FIXTURES / "compatibility-matrix.v1.json"
        )
        self.assertEqual(
            {entry.citation_id for entry in self.matrix.entries}, {self.chunk["id"]}
        )
        self.caller = self.signed_in(ANALYST_EMAIL)

    def index(self, organization: UUID) -> RetrievalIndex:
        index = build_index(self.owner, organization)
        self.assertTrue(activate_index(self.owner, organization, index.index_id))
        return index

    def start(
        self, caller: Caller | None = None, grant: UUID | None = None
    ) -> Checkpoint:
        with self.owner.transaction() as session:
            app = session.execute(
                text(
                    "SELECT application_id FROM quantumguard.authorizations WHERE id = :id"
                ),
                {"id": grant or self.alpha_grant},
            ).scalar_one()
        return start_run(
            agent_request(*(caller or self.caller)),
            submission_id=uuid4(),
            plan=RunPlan(
                application_id=app,
                provider=MOCK_IDENTITY,
                required_tools=(
                    "search_security_documents",
                    "check_library_compatibility",
                ),
            ),
        )

    def read_checkpoint(
        self,
        checkpoint: Checkpoint,
        call: dict[str, object],
        caller: Caller | None = None,
    ) -> Checkpoint:
        return execute_evidence_read(
            agent_request(*(caller or self.caller)),
            run_id=checkpoint.state.run_id,
            expected_revision=checkpoint.revision,
            raw_call=json.dumps(call).encode(),
        )

    def persisted(self, checkpoint: Checkpoint) -> str:
        with self.owner.transaction() as session:
            state = session.execute(
                text("""
                    SELECT state::text FROM quantumguard.agent_checkpoints
                    WHERE organization_id = :org AND run_id = :run AND revision = :revision
                """),
                {
                    "org": checkpoint.state.scope.organization_id,
                    "run": checkpoint.state.run_id,
                    "revision": checkpoint.revision,
                },
            ).scalar_one()
        assert isinstance(state, str)
        return state


class AgentKnowledgeTests(AgentKnowledgeTestCase):
    def test_search_and_matrix_citations_survive_resume(self) -> None:
        organization = self.alpha.organization_id
        index = self.index(organization)
        with (
            patch(
                "sys.argv",
                [
                    "app.agents",
                    "install-compatibility",
                    str(organization),
                    str(FIXTURES / "compatibility-matrix.v1.json"),
                ],
            ),
            redirect_stdout(StringIO()) as output,
        ):
            agent_cli()
        self.assertEqual(output.getvalue().strip(), "Activated matrix 1.0.0.")
        retrieved = self.read_checkpoint(self.start(), SEARCH_CALL)
        supported = self.read_checkpoint(retrieved, COMPATIBILITY_CALL)
        unsupported = self.read_checkpoint(
            supported, COMPATIBILITY_CALL | {"library_version": "0.9.0"}
        )

        raw = self.persisted(unsupported)
        state = RunState.model_validate_json(raw)
        source = self.manifest.approved_source(SOURCE, SOURCE_VERSION)
        self.assertTrue(state.has_required_evidence())
        self.assertEqual(
            (unsupported.revision, state.counters.tool_calls, state.pending),
            (3, 3, None),
        )
        self.assertEqual(
            state.model_dump(mode="json")["evidence"],
            [
                {
                    "name": "search_security_documents",
                    "index_id": str(index.index_id),
                    "corpus_sha256": index.corpus_sha256,
                    "citations": [
                        {
                            "source_id": SOURCE,
                            "source_version": SOURCE_VERSION,
                            "canonical_url": source.canonical_url,
                            "artifact_sha256": source.artifact.sha256,
                            "chunk_id": self.chunk["id"],
                            "text_sha256": self.chunk["text_sha256"],
                            "location": self.chunk["location"],
                            "start": self.chunk["start"],
                            "end": self.chunk["end"],
                        }
                    ],
                },
                COMPATIBILITY_CALL
                | {
                    "matrix_version": self.matrix.version,
                    "disposition": "supported",
                    "citation_id": self.chunk["id"],
                },
                COMPATIBILITY_CALL
                | {
                    "library_version": "0.9.0",
                    "matrix_version": self.matrix.version,
                    "disposition": "unsupported",
                    "citation_id": self.chunk["id"],
                },
            ],
        )
        self.assertNotIn(QUERY, raw)
        self.assertNotIn(self.chunk["text"], raw)
        self.assertEqual(
            resume_run(agent_request(*self.caller), run_id=state.run_id), unsupported
        )

    def test_other_organization_cannot_use_the_index_matrix_or_run(self) -> None:
        org, other_org = self.alpha.organization_id, self.beta.organization_id
        alpha_index = self.index(org)
        self.assertTrue(install_compatibility_matrix(self.owner, org, self.matrix))
        other = self.signed_in(organization_id=other_org)
        alpha = self.read_checkpoint(self.start(), SEARCH_CALL)

        beta_search = self.read_checkpoint(
            self.start(other, self.beta_grant), SEARCH_CALL, other
        )
        self.assertEqual(beta_search.state.abstention_reason, "upstream_unavailable")
        self.assertEqual(beta_search.state.evidence, ())
        beta_index = self.index(other_org)
        beta_search = self.read_checkpoint(
            self.start(other, self.beta_grant), SEARCH_CALL, other
        )
        self.assertIn(str(beta_index.index_id), self.persisted(beta_search))
        self.assertNotIn(str(alpha_index.index_id), self.persisted(beta_search))
        beta_compatibility = self.read_checkpoint(
            self.start(other, self.beta_grant), COMPATIBILITY_CALL, other
        )
        self.assertEqual(
            beta_compatibility.state.abstention_reason, "compatibility_unknown"
        )
        self.assertEqual(beta_compatibility.state.evidence, ())
        beta_matrix = self.matrix.model_copy(update={"version": "2.0.0"})
        self.assertTrue(
            install_compatibility_matrix(self.owner, other_org, beta_matrix)
        )
        beta_compatibility = self.read_checkpoint(
            self.start(other, self.beta_grant), COMPATIBILITY_CALL, other
        )
        self.assertEqual(
            beta_compatibility.state.model_dump(mode="json")["evidence"][0][
                "matrix_version"
            ],
            beta_matrix.version,
        )

        for call in (SEARCH_CALL, COMPATIBILITY_CALL):
            with self.assertRaises(AccessError) as hidden:
                self.read_checkpoint(alpha, call, other)
            self.assertEqual(hidden.exception.status, 404)
        self.assertEqual(
            resume_run(agent_request(*self.caller), run_id=alpha.state.run_id), alpha
        )

        request = agent_request(*self.caller)
        resume_run(request, run_id=alpha.state.run_id)
        with self.runtime.transaction() as session:
            principal = request.state.principal
            context_value(session, "organization", other_org)
            context_value(session, "user", principal.user_id)
            context_value(session, "token", principal.token_digest)
            self.assertIsNone(
                session.scalar(
                    text("""
                SELECT quantumguard.read_library_compatibility(
                    'pypi:fixture-library', '1.2.3', 'ml-kem-768', 'key_establishment',
                    CAST(:profile AS jsonb), :ranking
                )
            """),
                    {
                        "profile": beta_index.embedding.model_dump_json(),
                        "ranking": beta_index.ranking_version,
                    },
                )
            )
        with self.assertRaises(DBAPIError), self.runtime.transaction() as session:
            session.execute(
                text("SELECT document FROM quantumguard.library_compatibility_matrices")
            )

    def test_no_search_matches_and_unknown_compatibility_keep_prior_references(
        self,
    ) -> None:
        organization = self.alpha.organization_id
        self.index(organization)
        install_compatibility_matrix(self.owner, organization, self.matrix)
        for search_filter in (
            {"sources": [{"source_id": SOURCE, "version": "0.9"}]},
            {"effective_on": "2026-01-01"},
            {"query": "third-party octopus"},
        ):
            with self.subTest(search_filter=search_filter):
                state = self.read_checkpoint(
                    self.start(), SEARCH_CALL | search_filter
                ).state
                self.assertEqual(
                    (state.abstention_reason, state.evidence), ("missing_evidence", ())
                )
        for change in (
            {"library_version": "1.2.4"},
            {"purpose": "signature"},
            {"algorithm_id": "ml-kem-1024"},
        ):
            with self.subTest(change=change):
                existing = self.read_checkpoint(self.start(), SEARCH_CALL)
                unknown = self.read_checkpoint(existing, COMPATIBILITY_CALL | change)
                persisted = RunState.model_validate_json(self.persisted(unknown))
                self.assertEqual(
                    (persisted.abstention_reason, persisted.evidence),
                    ("compatibility_unknown", existing.state.evidence),
                )

    def test_matrix_activation_preserves_versions_and_requires_a_retained_indexed_citation(
        self,
    ) -> None:
        organization = self.alpha.organization_id
        self.index(organization)
        self.assertTrue(
            install_compatibility_matrix(self.owner, organization, self.matrix)
        )
        self.assertFalse(
            install_compatibility_matrix(self.owner, organization, self.matrix)
        )
        entry = self.matrix.entries[0].model_copy(
            update={"citation_id": "sha256:" + "b" * 64}
        )
        changed = self.matrix.model_copy(update={"entries": (entry,)})
        with self.assertRaisesRegex(ManifestError, "different matrix"):
            install_compatibility_matrix(self.owner, organization, changed)
        with self.assertRaises(ValidationError):
            install_compatibility_matrix(
                self.owner,
                organization,
                self.matrix.model_copy(update={"entries": (entry, entry)}),
            )

        self.assertTrue(
            install_compatibility_matrix(
                self.owner,
                organization,
                changed.model_copy(update={"version": "1.0.1"}),
            )
        )
        unknown = self.read_checkpoint(self.start(), COMPATIBILITY_CALL)
        self.assertEqual(
            (unknown.state.abstention_reason, unknown.state.evidence),
            ("compatibility_unknown", ()),
        )
        self.assertTrue(
            install_compatibility_matrix(self.owner, organization, self.matrix)
        )
        self.assertEqual(
            self.read_checkpoint(self.start(), COMPATIBILITY_CALL).state.state,
            "collecting",
        )

        self.assertTrue(deactivate_source(self.owner, "official", SOURCE))
        stale_search = self.read_checkpoint(self.start(), SEARCH_CALL).state
        self.assertEqual(
            (stale_search.abstention_reason, stale_search.evidence),
            ("upstream_unavailable", ()),
        )
        stale_matrix = self.read_checkpoint(self.start(), COMPATIBILITY_CALL).state
        self.assertEqual(
            (stale_matrix.abstention_reason, stale_matrix.evidence),
            ("compatibility_unknown", ()),
        )
        self.index(organization)
        retired = self.read_checkpoint(self.start(), COMPATIBILITY_CALL).state
        self.assertEqual(
            (retired.abstention_reason, retired.evidence), ("compatibility_unknown", ())
        )
