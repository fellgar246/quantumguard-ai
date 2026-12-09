"""Measure citation hits and latency through the authenticated offline retriever."""

import json
import os
from math import ceil
from pathlib import Path
from platform import machine
from statistics import mean, median
from time import perf_counter
from urllib.parse import urlsplit
from uuid import uuid4

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from pydantic import SecretStr, TypeAdapter
from sqlalchemy import text

from app.database import Database
from app.knowledge.ingest import text_digest
from app.knowledge.manifest import (
    ManifestRecord,
    SourceID,
    SourceVersion,
    load_manifest,
)
from app.knowledge.retrieval import RESULT, activate_index, build_index
from app.knowledge.retrieval_contract import Citation, CitationAnchor, RetrievalQuery
from app.knowledge.store import activate_source, register_source
from app.main import create_app
from app.provision import configure_runtime, create_organization, create_user
from app.settings import Settings
from integration.test_knowledge_retrieval import TOOL, fixture_tool

MANIFEST = Path("/knowledge-manifests/sources.v1.0.0.json")
DATASET = Path("/retrieval-datasets/retrieval.v1.json")
ARCHIVES = Path("/knowledge-archives")
VENDORED = Path("app/cbom/schema/1.7/bom-1.7.schema.json")
WARMUPS = 3
SAMPLES = 30


class ExpectedAnchor(ManifestRecord):
    source_id: SourceID
    source_version: SourceVersion
    location: CitationAnchor

    def matches(self, citation: Citation) -> bool:
        return (
            citation.source_id == self.source_id
            and citation.source_version == self.source_version
            and citation.location == self.location
        )


class Scenario(ManifestRecord):
    id: SourceID
    archives_required: bool = False
    request: RetrievalQuery
    expected: tuple[ExpectedAnchor, ...] = ()


def latency(samples: list[float]) -> dict[str, int | float]:
    return {
        "samples": len(samples),
        "median_ms": round(median(samples), 3),
        "p95_ms": round(sorted(samples)[ceil(len(samples) * 0.95) - 1], 3),
        "max_ms": round(max(samples), 3),
    }


def measure(
    client: TestClient,
    scenario: Scenario,
    citations: dict[str, Citation],
) -> tuple[dict[str, object], list[float], int | None]:
    expected_status = "matched" if scenario.expected else "no_evidence"
    durations = []
    payload = scenario.request.model_dump(mode="json")
    baseline = None
    first_rank = None
    for sample in range(WARMUPS + SAMPLES):
        started = perf_counter()
        response = client.post(TOOL, json=payload)
        elapsed_ms = (perf_counter() - started) * 1000
        response.raise_for_status()
        result = RESULT.validate_json(response.content)
        if result.status != expected_status:
            raise RuntimeError(
                f"{scenario.id} expected {expected_status}, got {result.status}."
            )
        if baseline is None:
            baseline = result
            if scenario.expected:
                first_rank = next(
                    (
                        rank
                        for rank, citation in enumerate(result.citations, 1)
                        if any(anchor.matches(citation) for anchor in scenario.expected)
                    ),
                    None,
                )
                if first_rank is None:
                    raise RuntimeError(
                        f"{scenario.id} did not retrieve an expected citation."
                    )
            for citation in result.citations:
                if citations.get(citation.chunk_id) != citation:
                    raise RuntimeError(
                        f"{scenario.id} returned inconsistent B17 provenance."
                    )
        elif result != baseline:
            raise RuntimeError(f"{scenario.id} changed across identical requests.")
        if sample >= WARMUPS:
            durations.append(elapsed_ms)
    return (
        {
            "id": scenario.id,
            "status": expected_status,
            "first_expected_rank": first_rank,
            **latency(durations),
        },
        durations,
        first_rank,
    )


def seed_corpus(owner: Database) -> int:
    manifest = load_manifest(MANIFEST)
    sources = (
        manifest.sources
        if ARCHIVES.is_dir()
        else tuple(
            source for source in manifest.sources if source.id == "cyclonedx-bom-schema"
        )
    )
    if not sources:
        raise RuntimeError("The benchmark corpus is empty.")
    for source in sources:
        snapshot = (
            ARCHIVES / Path(urlsplit(source.artifact.url).path).name
            if ARCHIVES.is_dir()
            else VENDORED
        )
        register_source(owner, manifest, source.id, source.version, snapshot)
        activate_source(owner, manifest, source.id, source.version)
    return len(sources)


def main() -> None:
    settings = Settings.from_env()
    if (settings.db_host, settings.db_name) != ("db-test", "quantumguard_test"):
        raise SystemExit(
            "Use a disposable PostgreSQL database for the retrieval benchmark."
        )
    raw_dataset = DATASET.read_text(encoding="utf-8")
    adapter = TypeAdapter[tuple[Scenario, ...]](tuple[Scenario, ...])
    cases = [
        case
        for case in adapter.validate_json(raw_dataset)
        if ARCHIVES.is_dir() or not case.archives_required
    ]
    command.upgrade(Config("alembic.ini"), "head")
    configure_runtime(settings)
    runtime = settings.model_copy(
        update={
            "db_user": "quantumguard_api",
            "db_password": SecretStr(
                os.environ.get("QG_RUNTIME_DB_PASSWORD", "quantumguard-runtime-local")
            ),
        }
    )
    owner = Database(settings)
    try:
        source_count = seed_corpus(owner)
        email, password = "retrieval@benchmark.example", str(uuid4())
        with owner.transaction() as session:
            workspace = create_organization(
                session, "Retrieval benchmark", create_user(session, email, password)
            )
            citations = {
                row["chunk_id"]: Citation.model_validate(dict(row))
                for row in session.execute(
                    text("""
                    SELECT id AS chunk_id, source_id, version AS source_version, canonical_url,
                           artifact_sha256, text_sha256, location, start_offset AS start, end_offset AS end
                    FROM quantumguard.knowledge_retrieval_documents
                """)
                ).mappings()
            }
            database_version = session.scalar(text("SHOW server_version"))
            vector_version = session.scalar(
                text("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
            )

        started = perf_counter()
        index = build_index(owner, workspace)
        build_ms = (perf_counter() - started) * 1000
        started = perf_counter()
        if not activate_index(owner, workspace, index.index_id):
            raise RuntimeError("The benchmark index was not activated.")
        activation_ms = (perf_counter() - started) * 1000

        app = create_app(runtime)
        app.post(TOOL, include_in_schema=False)(fixture_tool)
        with TestClient(app, headers={"origin": runtime.browser_origin}) as client:
            login = client.post(
                "/api/v1/auth/login",
                headers={"x-qg-login": "1"},
                json={"email": email, "password": password},
            )
            login.raise_for_status()
            client.headers.update(
                {
                    "x-qg-workspace": str(workspace),
                    "x-qg-csrf": login.json()["csrf_token"],
                }
            )
            runs = [measure(client, case, citations) for case in cases]
    finally:
        owner.engine.dispose()

    ranks = [rank for _, _, rank in runs if rank is not None]
    print(
        json.dumps(
            {
                "mode": "official-archive"
                if ARCHIVES.is_dir()
                else "vendored-cyclonedx",
                "dataset_sha256": text_digest(raw_dataset),
                "postgresql": database_version,
                "pgvector": vector_version,
                "machine": machine(),
                "visible_cpus": os.cpu_count(),
                "source_count": source_count,
                "chunks": len(citations),
                "index": index.model_dump(mode="json", exclude={"index_id"}),
                "build_ms": round(build_ms, 3),
                "activation_ms": round(activation_ms, 3),
                "expected_hits": len(ranks),
                "expected_match_cases": sum(bool(case.expected) for case in cases),
                "mean_reciprocal_rank": round(mean(1 / rank for rank in ranks), 3),
                "verified_abstentions": sum(not case.expected for case in cases),
                "warmups_per_case": WARMUPS,
                "latency": latency(
                    [sample for _, durations, _ in runs for sample in durations]
                ),
                "cases": [data for data, _, _ in runs],
            },
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
