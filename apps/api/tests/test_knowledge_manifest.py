"""Offline contract and snapshot verification with synthetic fixtures."""

import json
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from jsonschema import Draft202012Validator
from pydantic import ValidationError

from app.knowledge.manifest import ManifestError, SourceManifest, load_manifest

FIXTURES = Path(__file__).parent / "fixtures" / "knowledge"
MANIFEST = FIXTURES / "sources.v1.0.0.json"
SOURCE_ID = "synthetic-transition-note"
SNAPSHOT = FIXTURES / "transition-note-v1.txt"


class KnowledgeManifestTests(TestCase):
    def setUp(self) -> None:
        self.manifest = load_manifest(MANIFEST)
        self.raw = json.loads(MANIFEST.read_text(encoding="utf-8"))

    def test_fixture_matches_the_declared_json_schema(self) -> None:
        schema = SourceManifest.model_json_schema()
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(
            schema, format_checker=Draft202012Validator.FORMAT_CHECKER
        ).validate(self.raw)
        self.assertEqual(self.manifest.kind, "fixture")
        self.assertEqual(self.manifest.version, "1.0.0")

    def test_exact_versions_verify_repeatably_against_local_bytes(self) -> None:
        first = self.manifest.verify_snapshot(SOURCE_ID, "1.0", SNAPSHOT)
        self.assertEqual(
            first, self.manifest.verify_snapshot(SOURCE_ID, "1.0", SNAPSHOT)
        )
        second = self.manifest.verify_snapshot(
            SOURCE_ID, "2.0", FIXTURES / "transition-note-v2.txt"
        )
        self.assertEqual(first.status, "superseded")
        self.assertEqual(second.status, "final")
        self.assertEqual(first.id, second.id)
        self.assertNotEqual(first.artifact.sha256, second.artifact.sha256)

    def test_rejects_unlisted_sources_and_versions_before_opening_bytes(self) -> None:
        for source_id, version in (("foreign-source", "1.0"), (SOURCE_ID, "3.0")):
            with (
                self.subTest(source_id=source_id, version=version),
                self.assertRaisesRegex(ManifestError, "trusted manifest"),
            ):
                self.manifest.verify_snapshot(source_id, version, FIXTURES / "missing")

    def test_rejects_same_length_tampering(self) -> None:
        altered = FIXTURES / "transition-note-tampered.txt"
        self.assertEqual(altered.stat().st_size, SNAPSHOT.stat().st_size)
        with self.assertRaisesRegex(ManifestError, "SHA-256"):
            self.manifest.verify_snapshot(SOURCE_ID, "1.0", altered)

    def test_rejects_wrong_length_and_non_file(self) -> None:
        with self.assertRaisesRegex(ManifestError, "size"):
            self.manifest.verify_snapshot(
                SOURCE_ID, "1.0", FIXTURES / "transition-note-v2.txt"
            )
        with self.assertRaisesRegex(ManifestError, "regular file"):
            self.manifest.verify_snapshot(SOURCE_ID, "1.0", FIXTURES)

    def test_rejects_unknown_and_denied_usage_before_opening_bytes(self) -> None:
        for permission in ("unknown", "denied"):
            with self.subTest(permission=permission):
                self.raw["sources"][0]["usage"]["local_processing"] = permission
                manifest = SourceManifest.model_validate_json(json.dumps(self.raw))
                with self.assertRaisesRegex(ManifestError, "local processing"):
                    manifest.verify_snapshot(SOURCE_ID, "1.0", FIXTURES / "missing")

    def test_local_processing_requires_license_and_terms(self) -> None:
        for key in ("license_id", "terms_url"):
            with self.subTest(key=key):
                document = deepcopy(self.raw)
                document["sources"][0]["usage"][key] = None
                with self.assertRaisesRegex(
                    ValidationError, "requires a license and terms"
                ):
                    SourceManifest.model_validate_json(json.dumps(document))

    def test_rejects_redistribution_approval_with_unknown_local_permission(
        self,
    ) -> None:
        self.raw["sources"][0]["usage"].update(
            local_processing="unknown", redistribution="with_notices"
        )
        with self.assertRaisesRegex(ValidationError, "redistribution requires"):
            SourceManifest.model_validate_json(json.dumps(self.raw))

    def test_rejects_duplicate_source_versions_and_json_keys(self) -> None:
        self.raw["sources"].append(self.raw["sources"][0])
        with self.assertRaisesRegex(ValidationError, "must be unique"):
            SourceManifest.model_validate_json(json.dumps(self.raw))
        with TemporaryDirectory() as directory:
            duplicate = Path(directory) / "duplicate.json"
            duplicate.write_text(
                MANIFEST.read_text(encoding="utf-8").replace(
                    '"version": "1.0.0"', '"version": "2.0.0", "version": "1.0.0"', 1
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ManifestError, "Duplicate JSON keys"):
                load_manifest(duplicate)

    def test_fixture_and_official_metadata_are_separated(self) -> None:
        self.raw["kind"] = "official"
        with self.assertRaisesRegex(ValidationError, "Fixture URLs must use"):
            SourceManifest.model_validate_json(json.dumps(self.raw))
        self.raw["kind"] = "fixture"
        self.raw["sources"][0]["artifact"]["url"] = (
            "https://csrc.nist.gov/pubs/fips/203/final"
        )
        with self.assertRaisesRegex(ValidationError, "Fixture URLs must use"):
            SourceManifest.model_validate_json(json.dumps(self.raw))

    def test_rejects_unsupported_schema_and_invalid_manifest_versions(self) -> None:
        for key, value in (("schema_version", "2.0"), ("version", "draft")):
            with self.subTest(key=key, value=value):
                document = deepcopy(self.raw)
                document[key] = value
                with self.assertRaises(ValidationError):
                    SourceManifest.model_validate_json(json.dumps(document))

    def test_rejects_invalid_provenance_metadata(self) -> None:
        for key, value in (
            ("url", "http://standards.example/transition-note"),
            ("url", "https://standards.example@other.example/transition-note"),
            ("retrieved_at", "2026-01-03T10:00:00-06:00"),
            ("retrieved_at", "2026-01-03T25:00:00Z"),
            ("retrieved_at", "2025-12-31T10:00:00Z"),
            ("sha256", "sha256:not-a-hash"),
            ("byte_size", "175"),
        ):
            with self.subTest(key=key, value=value):
                document = deepcopy(self.raw)
                document["sources"][0]["artifact"][key] = value
                with self.assertRaises(ValidationError):
                    SourceManifest.model_validate_json(json.dumps(document))
