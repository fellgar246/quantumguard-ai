"""Verify the local knowledge lifecycle against disposable PostgreSQL."""

from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from alembic import command
from alembic.config import Config
from sqlalchemy import RowMapping, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.database import Database
from app.knowledge.__main__ import main
from app.knowledge.ingest import ingest_snapshot
from app.knowledge.manifest import ManifestError, load_manifest
from app.knowledge.store import (
    Registration,
    activate_source,
    deactivate_source,
    purge_expired_sources,
    register_source,
)
from app.settings import Settings

FIXTURES = Path(__file__).parents[1] / "tests" / "fixtures" / "knowledge"
MANIFEST = FIXTURES / "sources.v1.0.0.json"
NOTE = "synthetic-transition-note"
PDF = "synthetic-transition-pdf"
SCOPE = {"kind": "fixture", "source_id": NOTE}


class KnowledgeStoreTests(TestCase):
    def setUp(self) -> None:
        settings = Settings.from_env()
        self.assertEqual(
            (settings.db_host, settings.db_name), ("db-test", "quantumguard_test")
        )
        self.database = Database(settings)
        self.addCleanup(self.database.engine.dispose)
        config = Config("alembic.ini")
        self.addCleanup(command.downgrade, config, "base")
        command.upgrade(config, "head")
        self.manifest = load_manifest(MANIFEST)
        first, *others = self.manifest.sources
        self.final_manifest = self.manifest.model_copy(
            update={"sources": (first.model_copy(update={"status": "final"}), *others)}
        )

    def rows(
        self, query: str, params: Mapping[str, object] = SCOPE
    ) -> list[RowMapping]:
        with self.database.transaction() as session:
            return list(session.execute(text(query), params).mappings())

    def active_version(self) -> str | None:
        with self.database.transaction() as session:
            active: str | None = session.scalar(
                text("""
                SELECT version FROM quantumguard.knowledge_source_versions
                WHERE kind = :kind AND source_id = :source_id AND inactive_since IS NULL
            """),
                SCOPE,
            )
            return active

    def register_note(self, version: str, *, days: int = 30) -> Registration:
        return register_source(
            self.database,
            self.final_manifest,
            NOTE,
            version,
            FIXTURES / f"transition-note-v{version[0]}.txt",
            retention_days=days,
        )

    def test_repeated_and_concurrent_ingestion_keeps_one_version_and_its_provenance(
        self,
    ) -> None:
        original = ingest_snapshot(
            self.manifest, PDF, "1.0", FIXTURES / "transition-guide.pdf"
        )
        self.assertEqual(len(original["chunks"]), 2)
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = [
                executor.submit(
                    register_source,
                    self.database,
                    self.manifest,
                    PDF,
                    "1.0",
                    FIXTURES / "transition-guide.pdf",
                    retention_days=7,
                )
                for _ in range(2)
            ]
        self.assertCountEqual(
            [future.result()["created"] for future in results], [True, False]
        )
        replay = register_source(
            self.database,
            self.manifest.model_copy(update={"version": "1.1.0"}),
            PDF,
            "1.0",
            FIXTURES / "transition-guide.pdf",
            retention_days=14,
        )
        self.assertFalse(replay["created"])
        self.assertEqual(replay["chunk_count"], 2)
        key = {"kind": "fixture", "source_id": PDF}
        (version,) = self.rows(
            """
            SELECT source_metadata, ingestion_metadata, retention_days, artifact_sha256
            FROM quantumguard.knowledge_source_versions WHERE (kind, source_id) = (:kind, :source_id)
        """,
            key,
        )
        self.assertEqual(version["source_metadata"], original["source"])
        self.assertEqual(
            version["ingestion_metadata"]["manifest"], original["manifest"]
        )
        self.assertEqual(version["retention_days"], 7)
        self.assertEqual(version["artifact_sha256"], replay["artifact_sha256"])
        chunks = self.rows(
            """
            SELECT id, location, start_offset AS start, end_offset AS "end",
                   chunk_text AS text, text_sha256
            FROM quantumguard.knowledge_chunks
            WHERE (kind, source_id) = (:kind, :source_id) ORDER BY ordinal
        """,
            key,
        )
        self.assertEqual([dict(chunk) for chunk in chunks], original["chunks"])

    def test_rejects_digest_mismatch_and_conflicting_version_without_extra_rows(
        self,
    ) -> None:
        with self.assertRaisesRegex(ManifestError, "SHA-256"):
            register_source(
                self.database,
                self.manifest,
                NOTE,
                "1.0",
                FIXTURES / "transition-note-tampered.txt",
            )
        self.assertEqual(self.rows("SELECT * FROM quantumguard.knowledge_sources"), [])
        self.assertTrue(self.register_note("1.0")["created"])
        first, second, *_ = self.final_manifest.sources
        conflict = self.final_manifest.model_copy(
            update={
                "sources": (first.model_copy(update={"artifact": second.artifact}),)
            }
        )
        with self.assertRaisesRegex(ManifestError, "already pinned"):
            register_source(
                self.database,
                conflict,
                NOTE,
                "1.0",
                FIXTURES / "transition-note-v2.txt",
            )
        self.assertEqual(
            len(self.rows("SELECT * FROM quantumguard.knowledge_source_versions")), 1
        )
        self.assertEqual(
            len(self.rows("SELECT * FROM quantumguard.knowledge_chunks")), 1
        )

    def test_failed_chunk_insert_rolls_back_the_entire_registration(self) -> None:
        result = ingest_snapshot(
            self.final_manifest, NOTE, "1.0", FIXTURES / "transition-note-v1.txt"
        )
        result["chunks"][0]["text_sha256"] = "sha256:" + "0" * 64
        with (
            patch("app.knowledge.store.ingest_snapshot", return_value=result),
            self.assertRaises(IntegrityError),
        ):
            self.register_note("1.0")
        for rows in (
            self.rows("SELECT * FROM quantumguard.knowledge_sources"),
            self.rows("SELECT * FROM quantumguard.knowledge_source_versions"),
            self.rows("SELECT * FROM quantumguard.knowledge_chunks"),
        ):
            self.assertEqual(rows, [])

    def test_activation_denials_preserve_the_active_version(self) -> None:
        manifest = self.final_manifest
        with self.assertRaisesRegex(ManifestError, "trusted manifest"):
            activate_source(self.database, manifest, NOTE, "3.0")
        with self.assertRaisesRegex(ManifestError, "not been registered"):
            activate_source(self.database, manifest, NOTE, "2.0")
        self.register_note("2.0")
        self.assertTrue(activate_source(self.database, manifest, NOTE, "2.0"))
        self.assertFalse(activate_source(self.database, manifest, NOTE, "2.0"))
        with self.assertRaisesRegex(ManifestError, "not been registered"):
            activate_source(self.database, manifest, NOTE, "1.0")

        self.register_note("1.0")
        first = manifest.sources[0]
        wrong_digest = first.artifact.model_copy(
            update={"sha256": "sha256:" + "a" * 64}
        )
        candidates = [
            (self.manifest.sources[0], "requires a final"),
            (first.model_copy(update={"status": "withdrawn"}), "requires a final"),
            (first.model_copy(update={"status": "draft"}), "requires a final"),
            (first.model_copy(update={"artifact": wrong_digest}), "does not match"),
            (
                first.model_copy(update={"publisher": "Different publisher"}),
                "does not match",
            ),
            (
                first.model_copy(
                    update={"canonical_url": "https://standards.example/another"}
                ),
                "does not match",
            ),
            (
                first.model_copy(
                    update={
                        "usage": first.usage.model_copy(
                            update={"local_processing": "unknown"}
                        )
                    }
                ),
                "does not permit local processing",
            ),
        ]
        for candidate, reason in candidates:
            with self.subTest(reason=reason, status=candidate.status):
                review = manifest.model_copy(update={"sources": (candidate,)})
                with self.assertRaisesRegex(ManifestError, reason):
                    activate_source(self.database, review, NOTE, "1.0")
                self.assertEqual(self.active_version(), "2.0")

        with self.database.transaction() as session:
            session.execute(
                text("""
                DELETE FROM quantumguard.knowledge_chunks WHERE kind = :kind AND source_id = :source_id AND version = '1.0'
            """),
                SCOPE,
            )
        with self.assertRaisesRegex(ManifestError, "incomplete chunks"):
            activate_source(self.database, manifest, NOTE, "1.0")
        self.assertEqual(self.active_version(), "2.0")

    def test_concurrent_activation_keeps_one_active_version_and_supports_rollback(
        self,
    ) -> None:
        self.register_note("1.0")
        self.register_note("2.0")
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = [
                executor.submit(
                    activate_source, self.database, self.final_manifest, NOTE, version
                )
                for version in ("1.0", "2.0")
            ]
        self.assertTrue(all(result.result() for result in results))
        selected = self.active_version()
        previous = "2.0" if selected == "1.0" else "1.0"
        self.assertTrue(
            activate_source(self.database, self.final_manifest, NOTE, previous)
        )
        self.assertEqual(self.active_version(), previous)
        self.assertTrue(deactivate_source(self.database, "fixture", NOTE))
        self.assertFalse(deactivate_source(self.database, "fixture", NOTE))
        self.assertIsNone(self.active_version())

    def test_purge_retains_citation_markers_and_skips_other_sources_and_active_text(
        self,
    ) -> None:
        self.register_note("1.0", days=1)
        self.register_note("2.0", days=1)
        register_source(
            self.database,
            self.manifest,
            PDF,
            "1.0",
            FIXTURES / "transition-guide.pdf",
            retention_days=0,
        )
        self.assertTrue(
            activate_source(self.database, self.final_manifest, NOTE, "1.0")
        )
        self.assertTrue(
            activate_source(self.database, self.final_manifest, NOTE, "2.0")
        )
        self.assertEqual(
            purge_expired_sources(self.database, "fixture", NOTE),
            {"versions": 0, "chunks": 0},
        )
        with self.database.transaction() as session:
            session.execute(
                text("""
                UPDATE quantumguard.knowledge_source_versions
                SET inactive_since = clock_timestamp() - interval '1 day'
                WHERE kind = :kind AND source_id = :source_id AND version = '1.0'
            """),
                SCOPE,
            )
        marker = """
            SELECT id, location, start_offset, end_offset, text_sha256
            FROM quantumguard.knowledge_chunks WHERE (kind, source_id) = (:kind, :source_id)
            ORDER BY version
        """
        before = self.rows(marker)
        with self.assertRaisesRegex(ManifestError, "retention deadline"):
            activate_source(self.database, self.final_manifest, NOTE, "1.0")
        self.assertEqual(
            purge_expired_sources(self.database, "official", NOTE),
            {"versions": 0, "chunks": 0},
        )
        self.assertEqual(
            purge_expired_sources(self.database, "fixture", NOTE),
            {"versions": 1, "chunks": 1},
        )
        self.assertEqual(
            purge_expired_sources(self.database, "fixture", NOTE),
            {"versions": 0, "chunks": 0},
        )
        self.assertFalse(self.register_note("1.0")["created"])
        self.assertEqual(self.rows(marker), before)
        text_state = self.rows("""
            SELECT source_id, version, bool_and(chunk_text IS NULL) AS purged
            FROM quantumguard.knowledge_chunks GROUP BY source_id, version ORDER BY source_id, version
        """)
        self.assertEqual(
            [(row["source_id"], row["version"], row["purged"]) for row in text_state],
            [(NOTE, "1.0", True), (NOTE, "2.0", False), (PDF, "1.0", False)],
        )
        versions = self.rows("""
            SELECT source_metadata, purged_at, inactive_since FROM quantumguard.knowledge_source_versions
            WHERE (kind, source_id) = (:kind, :source_id) ORDER BY version
        """)
        self.assertEqual(versions[0]["source_metadata"]["version"], "1.0")
        self.assertIsNotNone(versions[0]["purged_at"])
        self.assertIsNone(versions[1]["inactive_since"])
        with self.assertRaisesRegex(ManifestError, "retention deadline"):
            activate_source(self.database, self.final_manifest, NOTE, "1.0")
        self.assertEqual(self.active_version(), "2.0")

    def test_cli_commands_use_persisted_versions_and_runtime_role_has_no_access(
        self,
    ) -> None:
        commands = (
            (
                [
                    "register",
                    str(MANIFEST),
                    NOTE,
                    "2.0",
                    str(FIXTURES / "transition-note-v2.txt"),
                ],
                "Registered",
            ),
            (["activate", str(MANIFEST), NOTE, "2.0"], "Activated"),
            (["deactivate", "fixture", NOTE], "Deactivated"),
            (["purge", "fixture", NOTE], "Purged 0 chunk texts"),
        )
        for args, message in commands:
            with (
                patch("sys.argv", ["knowledge", *args]),
                redirect_stdout(StringIO()) as output,
            ):
                main()
            self.assertIn(message, output.getvalue())
        self.assertIsNone(self.active_version())
        with self.assertRaises(DBAPIError), self.database.transaction() as session:
            session.execute(text("SET LOCAL ROLE quantumguard_api"))
            session.execute(
                text("SELECT chunk_text FROM quantumguard.knowledge_chunks")
            )
