"""Verify workspace-scoped hybrid retrieval with disposable PostgreSQL."""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from typing import Annotated
from unittest.mock import patch
from uuid import UUID

from fastapi import Body, FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import event, text
from sqlalchemy.exc import DBAPIError

from app.access import context_value, digest
from app.knowledge.embeddings import MOCK_PROFILE, embed_mock
from app.knowledge.ingest import canonical_json, ingest_snapshot, text_digest
from app.knowledge.manifest import ManifestError, SourceManifest, load_manifest
from app.knowledge.retrieval import (
    RANKING_VERSION,
    SEARCH,
    activate_index,
    build_index,
    search_knowledge,
)
from app.knowledge.retrieval_contract import RetrievalQuery
from app.knowledge.store import activate_source, purge_expired_sources, register_source
from app.main import create_app
from integration.test_scan_jobs import ANALYST_EMAIL, ScanPersistenceTestCase

FIXTURES = Path(__file__).parents[1] / "tests" / "fixtures" / "knowledge"
TOOL = "/api/v1/test-retrieval"
NOTE = "synthetic-transition-note"


def fixture_tool(
    request: Request, body: Annotated[dict[str, object], Body()]
) -> JSONResponse:
    """Expose the internal tool only inside the authenticated test app."""
    try:
        query = RetrievalQuery.model_validate_json(json.dumps(body))
    except ValidationError:
        return JSONResponse({"code": "invalid_request"}, status_code=422)
    return JSONResponse(search_knowledge(request, query).model_dump(mode="json"))


class KnowledgeRetrievalTests(ScanPersistenceTestCase):
    def setUp(self) -> None:
        super().setUp()
        fixture = load_manifest(FIXTURES / "sources.v1.0.0.json")
        golden = json.loads((FIXTURES / "retrieval.v1.json").read_text())
        records = []
        for entry in golden["chunks"]:
            source = fixture.approved_source(entry["source_id"], entry["version"])
            metadata = source.model_dump(mode="json")
            prefix = f"https://standards.test/{source.id}/{source.version}"
            metadata.update(status="final", canonical_url=prefix)
            metadata["artifact"]["url"] = f"{prefix}/artifact"
            metadata["usage"]["terms_url"] = "https://standards.test/terms"
            records.append(metadata)

        self.official = SourceManifest.model_validate_json(
            json.dumps(
                fixture.model_dump(mode="json")
                | {"kind": "official", "sources": records}
            )
        )
        self.chunk_ids: dict[tuple[str, str], str] = {}
        for entry in golden["chunks"]:
            source_id, version = entry["source_id"], entry["version"]
            snapshot = FIXTURES / entry["snapshot"]
            register_source(self.owner, self.official, source_id, version, snapshot)
            chunks = ingest_snapshot(self.official, source_id, version, snapshot)[
                "chunks"
            ]
            self.chunk_ids[source_id, version] = chunks[0]["id"]
            if entry["active"]:
                activate_source(self.owner, self.official, source_id, version)
        register_source(
            self.owner, fixture, NOTE, "2.0", FIXTURES / "transition-note-v2.txt"
        )
        activate_source(self.owner, fixture, NOTE, "2.0")

    def tool_client(
        self, organization_id: UUID, *, analyst: bool = False
    ) -> tuple[TestClient, dict[str, str]]:
        if analyst:
            client, headers = self.signed_in(
                ANALYST_EMAIL, organization_id=organization_id
            )
        else:
            client, headers = self.signed_in(organization_id=organization_id)
        app = client.app
        assert isinstance(app, FastAPI)
        app.post(TOOL, include_in_schema=False)(fixture_tool)
        return client, headers

    def install_index(self, organization_id: UUID) -> UUID:
        index = build_index(self.owner, organization_id)
        self.assertTrue(activate_index(self.owner, organization_id, index.index_id))
        return index.index_id

    def test_fts_vector_fusion_filters_and_no_evidence(self) -> None:
        organization = self.alpha.organization_id
        index = self.install_index(organization)
        client, headers = self.tool_client(organization)
        golden = {"query": "review dates", "top_k": 1}
        with self.assertLogs(
            "uvicorn.error.quantumguard.retrieval", level="INFO"
        ) as captured:
            response = client.post(TOOL, headers=headers, json=golden)
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertEqual(payload["status"], "matched")
        self.assertEqual(payload["index"]["index_id"], str(index))
        (cite,) = payload["citations"]
        self.assertEqual((cite["source_id"], cite["source_version"]), (NOTE, "2.0"))
        self.assertEqual(cite["chunk_id"], self.chunk_ids[NOTE, "2.0"])
        self.assertEqual(
            cite["artifact_sha256"],
            self.official.approved_source(NOTE, "2.0").artifact.sha256,
        )
        self.assertEqual(cite["location"], {"kind": "text"})
        self.assertNotIn("chunk_text", response.text)
        self.assertNotIn("Track component", response.text)
        (line,) = captured.output
        self.assertIn("duration_ms=", line)
        self.assertIn("results=1", line)
        self.assertIn(str(index), line)
        self.assertIn(payload["index"]["corpus_sha256"], line)
        self.assertNotIn(golden["query"], line)

        notes = {"sources": [{"source_id": NOTE, "version": "2.0"}]}
        embedding = embed_mock("review dates")
        assert embedding is not None
        with self.owner.transaction() as session:
            vector_only = session.scalar(
                text("""
                    SELECT chunk_id FROM quantumguard.knowledge_retrieval_entries
                    WHERE index_id = :index AND embedding IS NOT NULL
                    ORDER BY embedding OPERATOR(public.<=>) CAST(:vector AS public.vector), chunk_id
                    LIMIT 1
                """),
                {"index": index, "vector": json.dumps(embedding.vector)},
            )
            self.assertIsNotNone(vector_only)
            self.assertNotEqual(vector_only, cite["chunk_id"])
            manifest_tuples = session.execute(
                text("""
                SELECT source_id, version, artifact_sha256, ingestion_sha256
                FROM quantumguard.knowledge_retrieval_sources ORDER BY source_id COLLATE "C"
            """)
            ).all()
            self.assertEqual(
                payload["index"]["corpus_sha256"],
                text_digest(canonical_json([tuple(row) for row in manifest_tuples])),
            )

            # The vector leg can match a subset of the significant query terms.
            self.assertFalse(
                session.scalar(
                    text("""
                    SELECT document @@ plainto_tsquery('simple', 'review dates zephyr')
                    FROM quantumguard.knowledge_retrieval_entries
                    WHERE index_id = :index AND chunk_id = :chunk
                """),
                    {"index": index, "chunk": cite["chunk_id"]},
                )
            )
        vector_response = client.post(
            TOOL,
            headers=headers,
            json=golden | notes | {"query": "review dates zephyr"},
        )
        self.assertEqual(vector_response.status_code, 200, vector_response.text)
        self.assertEqual(vector_response.json()["citations"], [cite])

        for narrowed in (
            {"sources": [{"source_id": NOTE, "version": "1.0"}]},
            {"effective_on": "2026-01-01"},
            notes | {"query": "zephyr"},
            notes | {"query": "fuse"},
            {"query": "!!!"},
        ):
            with self.subTest(narrowed=narrowed):
                empty = client.post(TOOL, headers=headers, json=golden | narrowed)
                self.assertEqual(empty.status_code, 200, empty.text)
                self.assertEqual(
                    (empty.json()["status"], empty.json()["citations"]),
                    ("no_evidence", []),
                )

        with self.owner.transaction() as session:
            chunk_ids = session.scalars(
                text("""
                SELECT chunk_id FROM quantumguard.knowledge_retrieval_entries WHERE index_id = :id
            """),
                {"id": index},
            ).all()
        fixture_id = ingest_snapshot(
            load_manifest(FIXTURES / "sources.v1.0.0.json"),
            NOTE,
            "2.0",
            FIXTURES / "transition-note-v2.txt",
        )["chunks"][0]["id"]
        self.assertNotIn(fixture_id, chunk_ids)
        self.assertNotIn(self.chunk_ids[NOTE, "1.0"], chunk_ids)

    def test_indexes_are_isolated_by_authenticated_workspace(self) -> None:
        alpha_org, beta_org = self.alpha.organization_id, self.beta.organization_id
        alpha_index = self.install_index(alpha_org)
        alpha, a_headers = self.tool_client(alpha_org, analyst=True)
        beta, b_headers = self.tool_client(beta_org)
        query = {"query": "review dates"}
        result = alpha.post(TOOL, headers=a_headers, json=query)
        self.assertEqual(result.json()["index"]["index_id"], str(alpha_index))

        absent = beta.post(TOOL, headers=b_headers, json=query)
        self.assertEqual(absent.status_code, 200, absent.text)
        self.assertEqual(absent.json()["reason"], "index_unavailable")
        self.assertNotIn(str(alpha_index), absent.text)
        with self.assertRaisesRegex(ManifestError, "unavailable for this workspace"):
            activate_index(self.owner, beta_org, alpha_index)
        beta_index = self.install_index(beta_org)
        self.assertEqual(
            beta.post(TOOL, headers=b_headers, json=query).json()["index"]["index_id"],
            str(beta_index),
        )
        forged = a_headers | {"x-qg-workspace": str(beta_org)}
        self.assertEqual(alpha.post(TOOL, headers=forged, json=query).status_code, 409)
        self.assertEqual(
            alpha.post(
                TOOL, headers=a_headers, json=query | {"workspace_id": str(beta_org)}
            ).status_code,
            422,
        )
        anonymous_app = create_app(self.runtime_settings)
        anonymous_app.post(TOOL, include_in_schema=False)(fixture_tool)
        with TestClient(anonymous_app) as anonymous:
            self.assertEqual(anonymous.post(TOOL, json=query).status_code, 401)

        token = alpha.cookies.get("qg_session_local")
        assert token is not None
        with self.runtime.transaction() as session:
            context_value(session, "token", digest(token))
            context_value(session, "user", self.analyst.user_id)
            context_value(session, "organization", beta_org)
            search_parameters = {
                "query": "review dates",
                "top_k": 1,
                "sources": "[]",
                "effective_on": None,
                "profile": MOCK_PROFILE.model_dump_json(),
                "ranking": RANKING_VERSION,
                "vector": "[1,2]",
            }
            self.assertIsNone(session.scalar(SEARCH, search_parameters))
            context_value(session, "organization", alpha_org)
            denied = session.scalar(SEARCH, search_parameters)
            assert denied is not None
            self.assertEqual(
                (denied["reason"], denied["citations"]), ("index_incompatible", [])
            )
        for statement in (
            "SELECT * FROM quantumguard.knowledge_retrieval_indexes",
            "SELECT * FROM quantumguard.knowledge_retrieval_entries",
            "SELECT * FROM quantumguard.knowledge_retrieval_documents",
            "SELECT * FROM quantumguard.knowledge_retrieval_active",
        ):
            with (
                self.assertRaises(DBAPIError) as denied,
                self.runtime.transaction() as session,
            ):
                session.execute(text(statement))
            self.assertEqual(getattr(denied.exception.orig, "sqlstate", None), "42501")

    def test_activation_only_exposes_committed_complete_generations(self) -> None:
        organization = self.alpha.organization_id
        previous = self.install_index(organization)
        candidate = build_index(self.owner, organization)
        incomplete = build_index(self.owner, organization)
        with self.owner.transaction() as session:
            session.execute(
                text("""
                DELETE FROM quantumguard.knowledge_retrieval_entries
                WHERE index_id = :index AND chunk_id = :chunk
            """),
                {"index": incomplete.index_id, "chunk": self.chunk_ids[NOTE, "2.0"]},
            )
        with self.assertRaisesRegex(ManifestError, "complete active corpus"):
            activate_index(self.owner, organization, incomplete.index_id)

        client, headers = self.tool_client(organization)
        query = {"query": "review dates", "top_k": 1}
        before = client.post(TOOL, headers=headers, json=query).json()
        self.assertEqual(before["index"]["index_id"], str(previous))
        pointer_written, allow_commit = Event(), Event()

        def pause_after_write(*args: object) -> None:
            statement = args[2]
            if (
                isinstance(statement, str)
                and "INSERT INTO quantumguard.knowledge_retrieval_active" in statement
            ):
                pointer_written.set()
                if not allow_commit.wait(timeout=10):
                    raise RuntimeError(
                        "The activation test did not release the writer."
                    )

        event.listen(self.owner.engine, "after_cursor_execute", pause_after_write)
        try:
            with ThreadPoolExecutor(max_workers=1) as executor:
                swap = executor.submit(
                    activate_index, self.owner, organization, candidate.index_id
                )
                try:
                    self.assertTrue(pointer_written.wait(timeout=5))
                    self.assertEqual(
                        client.post(TOOL, headers=headers, json=query).json(), before
                    )
                finally:
                    allow_commit.set()
                self.assertTrue(swap.result(timeout=5))
        finally:
            event.remove(self.owner.engine, "after_cursor_execute", pause_after_write)

        after = client.post(TOOL, headers=headers, json=query).json()
        self.assertEqual(after["index"]["index_id"], str(candidate.index_id))
        self.assertEqual(after["citations"], before["citations"])
        self.assertFalse(activate_index(self.owner, organization, candidate.index_id))
        self.assertTrue(activate_index(self.owner, organization, previous))

    def test_stale_profile_and_purge_require_a_compatible_rebuild(self) -> None:
        organization = self.alpha.organization_id
        current = self.install_index(organization)
        client, headers = self.tool_client(organization)
        request = {"query": "review dates", "sources": [{"source_id": NOTE}]}
        incompatible = MOCK_PROFILE.model_copy(update={"dimensions": 32})
        with patch("app.knowledge.retrieval.MOCK_PROFILE", incompatible):
            response = client.post(TOOL, headers=headers, json=request)
            self.assertEqual(response.json()["reason"], "index_incompatible")

        self.assertTrue(activate_source(self.owner, self.official, NOTE, "1.0"))
        response = client.post(TOOL, headers=headers, json=request)
        self.assertEqual(response.json()["reason"], "index_incompatible")
        self.assertEqual(response.json()["citations"], [])
        with self.assertRaisesRegex(ManifestError, "incompatible"):
            activate_index(self.owner, organization, current)

        with self.owner.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.knowledge_source_versions
                SET inactive_since = clock_timestamp() - make_interval(days => retention_days + 1)
                WHERE kind = 'official' AND source_id = :source AND version = '2.0'
            """),
                {"source": NOTE},
            )
        self.assertEqual(
            purge_expired_sources(self.owner, "official", NOTE),
            {"versions": 1, "chunks": 1},
        )
        with self.owner.transaction() as session:
            self.assertIsNone(
                session.scalar(
                    text(
                        "SELECT chunk_id FROM quantumguard.knowledge_retrieval_entries WHERE chunk_id = :id"
                    ),
                    {"id": self.chunk_ids[NOTE, "2.0"]},
                )
            )

        self.install_index(organization)
        active = client.post(
            TOOL,
            headers=headers,
            json={
                "query": "catalogue",
                "sources": [{"source_id": NOTE}],
            },
        )
        self.assertEqual(active.status_code, 200, active.text)
        (citation,) = active.json()["citations"]
        self.assertEqual(citation["source_version"], "1.0")
        self.assertEqual(citation["chunk_id"], self.chunk_ids[NOTE, "1.0"])
