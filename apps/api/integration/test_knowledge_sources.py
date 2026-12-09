"""Verify the B17 provenance API with real roles and disposable PostgreSQL."""

import json
from pathlib import Path

from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.knowledge.manifest import SourceManifest, load_manifest
from app.knowledge.store import activate_source, deactivate_source, register_source
from app.main import create_app
from app.provision import create_user
from integration.test_scan_jobs import ANALYST_EMAIL, ScanPersistenceTestCase

FIXTURES = Path(__file__).parents[1] / "tests" / "fixtures" / "knowledge"
MANIFEST = FIXTURES / "sources.v1.0.0.json"
PATH = "/api/v1/knowledge/sources"
SOURCE = "official-test-note"
FIXTURE = "synthetic-transition-note"
VIEWER_EMAIL = "knowledge-viewer@fixture.example"


class KnowledgeSourcesTests(ScanPersistenceTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.fixture = load_manifest(MANIFEST)
        with self.owner.transaction() as session:
            self.viewer = create_user(session, VIEWER_EMAIL, self.password)
            session.execute(
                text("""
                    INSERT INTO quantumguard.memberships (organization_id, user_id, role)
                    VALUES (:org, :user, 'viewer')
                """),
                {"org": self.alpha.organization_id, "user": self.viewer},
            )

    def official_version(
        self, version: str, release: str, *, source_id: str = SOURCE
    ) -> SourceManifest:
        """Create an official-namespace pin for synthetic bytes in the disposable DB."""
        approved = self.fixture.approved_source(FIXTURE, version).model_dump(
            mode="json"
        )
        approved.update(
            id=source_id,
            title="Official source fixture",
            publisher="Test publisher",
            canonical_url=f"https://csrc.nist.gov/test-only/{source_id}/{version}",
            status="final",
        )
        approved["artifact"]["url"] = (
            f"https://nvlpubs.nist.gov/test-only/{source_id}/{version}"
        )
        approved["usage"]["terms_url"] = "https://www.nist.gov/test-only/source-terms"
        return SourceManifest.model_validate_json(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "version": release,
                    "kind": "official",
                    "sources": [approved],
                }
            )
        )

    def register(self, manifest: SourceManifest, *, active: bool = False) -> None:
        (source,) = manifest.sources
        register_source(
            self.owner,
            manifest,
            source.id,
            source.version,
            FIXTURES / f"transition-note-v{source.version[0]}.txt",
        )
        if active:
            self.assertTrue(
                activate_source(self.owner, manifest, source.id, source.version)
            )

    def test_requires_a_session_and_an_active_matching_workspace(self) -> None:
        self.register(self.official_version("1.0", "1.0.0"), active=True)
        anonymous = self.enterContext(TestClient(create_app(self.runtime_settings)))
        denied = anonymous.get(PATH)
        self.assertEqual(denied.status_code, 401)
        self.assertEqual(denied.headers["cache-control"], "private, no-store")
        self.assertNotIn(SOURCE, denied.text)

        alpha, headers = self.signed_in(organization_id=self.alpha.organization_id)
        analyst, analyst_headers = self.signed_in(ANALYST_EMAIL)
        viewer, viewer_headers = self.signed_in(VIEWER_EMAIL)
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        allowed = alpha.get(PATH, headers=headers)
        self.assertEqual(allowed.status_code, 200, allowed.text)
        self.assertEqual(allowed.headers["cache-control"], "private, no-store")
        self.assertEqual(allowed.json()["items"][0]["id"], SOURCE)
        for client, scope in (
            (analyst, analyst_headers),
            (viewer, viewer_headers),
            (beta, beta_headers),
        ):
            response = client.get(PATH, headers=scope)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json(), allowed.json())

        switched = alpha.get(
            PATH, headers=headers | {"x-qg-workspace": beta_headers["x-qg-workspace"]}
        )
        self.assertEqual(
            (switched.status_code, switched.json()["code"]), (409, "workspace_changed")
        )
        self.assertEqual(alpha.get(PATH).status_code, 409)
        with self.owner.transaction() as session:
            session.execute(
                text("""
                    UPDATE quantumguard.memberships SET active = false
                    WHERE organization_id = :org AND user_id = :user
                """),
                {"org": self.alpha.organization_id, "user": self.viewer},
            )
        self.assertEqual(viewer.get(PATH, headers=viewer_headers).status_code, 401)

    def test_only_active_official_metadata_is_visible_and_traces_version_changes(
        self,
    ) -> None:
        command.downgrade(self.config, "0017_knowledge_versions")
        original = self.official_version("1.0", "1.1.0")
        successor = self.official_version("2.0", "1.2.0")
        self.register(original, active=True)
        self.register(successor)
        self.register(
            self.official_version("1.0", "1.1.0", source_id="official-test-pending")
        )
        register_source(
            self.owner,
            self.fixture,
            FIXTURE,
            "2.0",
            FIXTURES / "transition-note-v2.txt",
        )
        self.assertTrue(activate_source(self.owner, self.fixture, FIXTURE, "2.0"))
        command.upgrade(self.config, "head")

        client, headers = self.signed_in()
        first = client.get(PATH, headers=headers)
        self.assertEqual(first.status_code, 200, first.text)
        (before,) = first.json()["items"]
        self.assertEqual(before["version"], "1.0")
        self.assertEqual(before["manifest_version"], "1.1.0")
        self.assertEqual(
            before["artifact"]["sha256"], original.sources[0].artifact.sha256
        )

        self.assertTrue(activate_source(self.owner, successor, SOURCE, "2.0"))
        with self.owner.transaction() as session:
            session.execute(
                text("""
                    UPDATE quantumguard.knowledge_source_versions
                    SET source_metadata = jsonb_set(
                        source_metadata, '{usage,operator_note}', '"Private test marker"'::jsonb
                    )
                    WHERE kind = 'official' AND source_id = :id AND version = '2.0'
                """),
                {"id": SOURCE},
            )
        next_response = client.get(PATH, headers=headers)
        self.assertEqual(next_response.status_code, 200, next_response.text)
        (after,) = next_response.json()["items"]
        self.assertEqual(
            set(after),
            {
                "id",
                "version",
                "title",
                "publisher",
                "status",
                "published_on",
                "canonical_url",
                "manifest_version",
                "activated_at",
                "artifact",
                "usage",
            },
        )
        (source,) = successor.sources
        self.assertEqual(after["id"], SOURCE)
        self.assertEqual(after["version"], source.version)
        self.assertEqual(after["title"], source.title)
        self.assertEqual(after["publisher"], source.publisher)
        self.assertEqual(after["status"], "final")
        self.assertEqual(after["canonical_url"], source.canonical_url)
        self.assertEqual(after["published_on"], source.published_on.isoformat())
        self.assertEqual(after["manifest_version"], "1.2.0")
        self.assertTrue(after["activated_at"].endswith("Z"))
        self.assertEqual(
            after["artifact"], source.artifact.model_dump(mode="json", exclude={"url"})
        )
        self.assertEqual(after["usage"], source.usage.model_dump(mode="json"))
        for hidden in (
            "Private test marker",
            "Synthetic transition note",
            before["artifact"]["sha256"],
            "official-test-pending",
            FIXTURE,
            "chunk_text",
            source.artifact.url,
        ):
            self.assertNotIn(hidden, next_response.text)
        self.assertTrue(deactivate_source(self.owner, "official", SOURCE))
        empty = client.get(PATH, headers=headers)
        self.assertEqual(empty.status_code, 200)
        self.assertEqual(empty.json(), {"items": [], "next_cursor": None})

    def test_cursor_is_scoped_and_query_cannot_select_nonpublic_records(self) -> None:
        for source_id in ("official-test-z", "official-test-a"):
            self.register(
                self.official_version("1.0", "1.0.0", source_id=source_id), active=True
            )
        alpha, headers = self.signed_in(organization_id=self.alpha.organization_id)
        beta, beta_headers = self.signed_in(organization_id=self.beta.organization_id)
        response = alpha.get(PATH, headers=headers, params={"limit": 1})
        self.assertEqual(response.status_code, 200, response.text)
        page = response.json()
        self.assertEqual([row["id"] for row in page["items"]], ["official-test-a"])
        cursor = page["next_cursor"]
        self.assertIsInstance(cursor, str)
        response = alpha.get(
            PATH, headers=headers, params={"limit": 1, "cursor": cursor}
        )
        self.assertEqual(response.status_code, 200, response.text)
        page = response.json()
        self.assertEqual([row["id"] for row in page["items"]], ["official-test-z"])
        self.assertIsNone(page["next_cursor"])
        for client, scope, params in (
            (beta, beta_headers, {"cursor": cursor}),
            (alpha, headers, {"cursor": "invalid"}),
            (alpha, headers, {"kind": "fixture"}),
            (alpha, headers, {"version": "1.0"}),
            (alpha, headers, {"limit": 101}),
        ):
            self.assertEqual(
                client.get(PATH, headers=scope, params=params).status_code, 422
            )

    def test_runtime_can_read_only_the_projection(self) -> None:
        self.register(self.official_version("1.0", "1.0.0"), active=True)
        with self.runtime.transaction() as session:
            public = session.execute(
                text(
                    "SELECT id, version FROM quantumguard.active_knowledge_source_metadata"
                )
            ).one()
            self.assertEqual(tuple(public), (SOURCE, "1.0"))
        for statement in (
            "SELECT * FROM quantumguard.knowledge_sources",
            "SELECT * FROM quantumguard.knowledge_source_versions",
            "SELECT * FROM quantumguard.knowledge_chunks",
            "UPDATE quantumguard.active_knowledge_source_metadata SET version = '2.0'",
        ):
            with (
                self.assertRaises(DBAPIError) as error,
                self.runtime.transaction() as session,
            ):
                session.execute(text(statement))
            self.assertEqual(getattr(error.exception.orig, "sqlstate", None), "42501")
