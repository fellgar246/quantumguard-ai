import json
from datetime import date
from math import hypot, sumprod
from pathlib import Path
from unittest import TestCase
from uuid import UUID

from jsonschema import Draft202012Validator
from pydantic import TypeAdapter, ValidationError

from app.knowledge.embeddings import MOCK_PROFILE, embed_mock
from app.knowledge.ingest import Chunk, ingest_snapshot
from app.knowledge.manifest import Source, SourceKind, load_manifest
from app.knowledge.retrieval_contract import (
    Citation,
    Embedding,
    EmbeddingProfile,
    RetrievalIndex,
    RetrievalQuery,
    RetrievalResult,
    SourceFilter,
    retrieval_schema,
)

FIXTURES = Path(__file__).parent / "fixtures" / "knowledge"
RESULT = TypeAdapter[RetrievalResult](RetrievalResult)
NOTE = "synthetic-transition-note"
INDEX = RetrievalIndex(
    index_id=UUID("81866d3f-143f-4edb-93a0-5233ee23683a"),
    corpus_sha256="sha256:" + "a" * 64,
    ranking_version="1.0.0",
    embedding=MOCK_PROFILE,
)


class RetrievalContractTests(TestCase):
    def setUp(self) -> None:
        self.fixture = json.loads((FIXTURES / "retrieval.v1.json").read_text())
        self.manifest = load_manifest(FIXTURES / "sources.v1.0.0.json")
        self.evaluated_on = date.fromisoformat(self.fixture["evaluated_on"])

    def materialize_fixture(self) -> list[tuple[Source, bool, Chunk]]:
        records = []
        for row in self.fixture["chunks"]:
            source = self.manifest.approved_source(row["source_id"], row["version"])
            ingestion = ingest_snapshot(
                self.manifest, source.id, source.version, FIXTURES / row["snapshot"]
            )
            (chunk,) = (
                chunk for chunk in ingestion["chunks"] if chunk["id"] == row["chunk_id"]
            )
            self.assertEqual(chunk["location"], row["location"])
            if "buckets" in row:
                embedding = embed_mock(chunk["text"])
                assert embedding is not None
                self.assertEqual(
                    embedding.vector,
                    tuple(
                        row["buckets"].get(str(i), 0)
                        for i in range(MOCK_PROFILE.dimensions)
                    ),
                )
            records.append((source, row["active"], chunk))
        return records

    def test_query_schema_and_bounds(self) -> None:
        schema = retrieval_schema("request")
        Draft202012Validator.check_schema(schema)
        request = {"query": "review dates", "sources": [{"source_id": NOTE}]}
        Draft202012Validator(schema).validate(request)
        self.assertEqual(
            RetrievalQuery.model_validate_json(json.dumps(request)).top_k, 5
        )

        invalid_requests: tuple[dict[str, object], ...] = (
            {"query": " "},
            {"query": "X" * 1001},
            {"top_k": 0},
            {"top_k": 21},
            {"top_k": "2"},
            {"workspace_id": str(INDEX.index_id)},
            {"kind": "fixture"},
            {"embedding": {}},
            {"schema_version": "2.0"},
            {"sources": [{"source_id": f"source-{i}"} for i in range(17)]},
            {"sources": [{"source_id": NOTE}, {"source_id": NOTE, "version": "2.0"}]},
        )
        for invalid in invalid_requests:
            with self.subTest(fields=list(invalid)), self.assertRaises(ValidationError):
                RetrievalQuery.model_validate_json(json.dumps(request | invalid))

    def test_source_filters_only_narrow_current_eligible_versions(self) -> None:
        previous = self.manifest.approved_source(NOTE, "1.0")
        current = self.manifest.approved_source(NOTE, "2.0")
        query = RetrievalQuery(query="review dates")
        final_previous = previous.model_copy(update={"status": "final"})

        def included(
            query: RetrievalQuery,
            source: Source,
            *,
            kind: SourceKind = "official",
            active: bool = True,
            text_retained: bool = True,
        ) -> bool:
            return query.includes_source(
                source,
                kind=kind,
                active=active,
                text_retained=text_retained,
                evaluated_on=self.evaluated_on,
            )

        self.assertTrue(included(query, current))
        self.assertFalse(included(query, current, kind="fixture"))
        self.assertFalse(included(query, previous))
        self.assertFalse(included(query, final_previous, active=False))
        self.assertFalse(included(query, current, text_retained=False))
        blocked = current.model_copy(
            update={
                "usage": current.usage.model_copy(update={"local_processing": "denied"})
            }
        )
        self.assertFalse(included(query, blocked))
        early = RetrievalQuery(query="review dates", effective_on=date(2026, 1, 1))
        self.assertFalse(included(early, current))
        future = current.model_copy(update={"published_on": date(2026, 1, 11)})
        later = RetrievalQuery(query="review dates", effective_on=date(2026, 1, 31))
        self.assertFalse(included(later, future))

        for pin, eligible in ((None, True), ("1.0", False), ("2.0", True)):
            selector = RetrievalQuery(
                query="review dates",
                sources=(SourceFilter(source_id=NOTE, version=pin),),
            )
            self.assertEqual(included(selector, current), eligible)
            self.assertFalse(included(selector, final_previous, active=False))
            self.assertFalse(
                included(
                    selector,
                    self.manifest.approved_source("synthetic-transition-pdf", "1.0"),
                )
            )

    def test_mock_embedding_golden_vectors_and_candidates(self) -> None:
        self.assertEqual(
            EmbeddingProfile.model_validate(self.fixture["embedding"]), MOCK_PROFILE
        )
        self.assertEqual(embed_mock("Café"), embed_mock("CAFE\u0301"))
        candidates = self.materialize_fixture()
        for case in self.fixture["queries"]:
            query = RetrievalQuery.model_validate_json(json.dumps(case["request"]))
            with self.subTest(query=query.query):
                embedding = embed_mock(query.query)
                if embedding is None:
                    self.assertEqual(case["buckets"], {})
                    self.assertIsNone(case["expected_best_chunk"])
                    continue
                expected = tuple(
                    case["buckets"].get(str(i), 0)
                    for i in range(MOCK_PROFILE.dimensions)
                )
                self.assertEqual(embedding.vector, expected)
                scores = []
                for source, active, chunk in candidates:
                    if not query.includes_source(
                        source,
                        kind="official",
                        active=active,
                        text_retained=True,
                        evaluated_on=self.evaluated_on,
                    ):
                        continue
                    document = embed_mock(chunk["text"])
                    assert document is not None
                    similarity = sumprod(embedding.vector, document.vector) / (
                        hypot(*embedding.vector) * hypot(*document.vector)
                    )
                    if similarity > 0:
                        scores.append((similarity, chunk["id"]))
                best = (
                    min(scores, key=lambda item: (-item[0], item[1]))[1]
                    if scores
                    else None
                )
                self.assertEqual(best, case["expected_best_chunk"])

    def test_index_requires_exact_embedding_and_corpus(self) -> None:
        self.assertTrue(
            INDEX.matches(
                corpus_sha256=INDEX.corpus_sha256,
                embedding=MOCK_PROFILE,
                ranking_version="1.0.0",
            )
        )
        for changed in (
            {"provider": "other"},
            {"model": "different-model"},
            {"revision": "2.0.0"},
            {"dimensions": 32},
        ):
            with self.subTest(fields=list(changed)):
                profile = EmbeddingProfile.model_validate(
                    MOCK_PROFILE.model_dump() | changed
                )
                self.assertFalse(
                    INDEX.matches(
                        corpus_sha256=INDEX.corpus_sha256,
                        embedding=profile,
                        ranking_version="1.0.0",
                    )
                )
        self.assertFalse(
            INDEX.matches(
                corpus_sha256="sha256:" + "b" * 64,
                embedding=MOCK_PROFILE,
                ranking_version="1.0.0",
            )
        )
        self.assertFalse(
            INDEX.matches(
                corpus_sha256=INDEX.corpus_sha256,
                embedding=MOCK_PROFILE,
                ranking_version="2.0.0",
            )
        )
        with self.assertRaises(ValidationError):
            EmbeddingProfile.model_validate(
                MOCK_PROFILE.model_dump() | {"metric": "l2"}
            )
        for vector in (
            (1.0,),
            (0.0,) * 64,
            (float("nan"),) + (1.0,) * 63,
            (float("inf"),) + (1.0,) * 63,
        ):
            with (
                self.subTest(first=vector[0], size=len(vector)),
                self.assertRaises(ValidationError),
            ):
                Embedding(profile=MOCK_PROFILE, vector=vector)

    def test_citation_payloads_and_result_states(self) -> None:
        schema = retrieval_schema("result")
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        citations = [
            Citation.model_validate(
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
            ).model_dump(mode="json")
            for source, active, chunk in self.materialize_fixture()
            if active
        ]
        index = INDEX.model_dump(mode="json")
        matched: dict[str, object] = {
            "status": "matched",
            "index": index,
            "citations": citations,
        }
        empty: dict[str, object] = {
            "status": "no_evidence",
            "index": index,
            "citations": [],
        }
        unavailable: dict[str, object] = {
            "status": "unavailable",
            "reason": "index_incompatible",
            "citations": [],
        }
        for payload in (
            matched,
            empty,
            unavailable,
            unavailable | {"reason": "index_unavailable"},
        ):
            with self.subTest(status=payload["status"]):
                validator.validate(payload)
                result = RESULT.validate_json(json.dumps(payload))
                self.assertEqual(
                    result.model_dump(mode="json"), payload | {"schema_version": "1.0"}
                )

        first = citations[0]
        for change in (
            {"location": {"kind": "pdf_page", "page": 0}},
            {"location": {"kind": "json_pointer", "pointer": "/bad~2escape"}},
            {"artifact_sha256": "a" * 64},
            {"start": first["end"]},
            {"end": 1201},
            {"text": "Fixture documents supply data."},
            {"snapshot": "private-path"},
        ):
            with self.subTest(fields=list(change)), self.assertRaises(ValidationError):
                RESULT.validate_json(
                    json.dumps(matched | {"citations": [first | change]})
                )
        for payload in (
            matched | {"citations": []},
            matched | {"citations": [first, first]},
            empty | {"citations": [first]},
            unavailable | {"index": index},
        ):
            with (
                self.subTest(status=payload["status"]),
                self.assertRaises(ValidationError),
            ):
                RESULT.validate_json(json.dumps(payload))
