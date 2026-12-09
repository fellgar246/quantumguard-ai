"""Verify offline extraction, citation coordinates and idempotent publication."""

import json
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from app.knowledge.__main__ import main
from app.knowledge.ingest import CHUNK_CHARS, ingest_snapshot, spans, write_ingestion
from app.knowledge.manifest import ManifestError, SourceManifest, load_manifest

FIXTURES = Path(__file__).parent / "fixtures" / "knowledge"
MANIFEST = FIXTURES / "sources.v1.0.0.json"
NOTE = "synthetic-transition-note"
ORIGINAL = FIXTURES / "transition-note-v1.txt"
TAMPERED = FIXTURES / "transition-note-tampered.txt"


class KnowledgeIngestionTests(TestCase):
    def setUp(self) -> None:
        self.manifest = load_manifest(MANIFEST)

    def test_replays_and_renamed_snapshots_keep_chunk_ids(self) -> None:
        original = ingest_snapshot(self.manifest, NOTE, "1.0", ORIGINAL)
        again = ingest_snapshot(self.manifest, NOTE, "1.0", ORIGINAL)
        self.assertEqual(original, again)
        with TemporaryDirectory() as directory:
            renamed = Path(directory) / "renamed.txt"
            renamed.write_bytes(ORIGINAL.read_bytes())
            release = self.manifest.model_copy(update={"version": "1.0.1"})
            replay = ingest_snapshot(release, NOTE, "1.0", renamed)
        self.assertEqual(original["chunks"], replay["chunks"])
        self.assertEqual(replay["manifest"]["version"], "1.0.1")
        self.assertEqual(replay["source"]["id"], NOTE)
        self.assertEqual(replay["source"]["version"], "1.0")

    def test_a_new_source_edition_changes_ids_even_for_the_same_bytes(self) -> None:
        version = self.manifest.sources[0].model_copy(update={"version": "3.0"})
        manifest = self.manifest.model_copy(
            update={"sources": (*self.manifest.sources, version)}
        )
        first = ingest_snapshot(manifest, NOTE, "1.0", ORIGINAL)
        latest = ingest_snapshot(manifest, NOTE, "3.0", ORIGINAL)
        self.assertEqual(first["chunks"][0]["text"], latest["chunks"][0]["text"])
        self.assertNotEqual(first["chunks"][0]["id"], latest["chunks"][0]["id"])

    def test_pdf_chunks_cite_physical_pages_and_record_blank_pages(self) -> None:
        result = ingest_snapshot(
            self.manifest,
            "synthetic-transition-pdf",
            "1.0",
            FIXTURES / "transition-guide.pdf",
        )
        self.assertEqual(result["parser"], {"name": "pypdf", "version": "7.3.0"})
        self.assertEqual(
            result["coverage"],
            {"sections": 3, "empty_sections": [{"kind": "pdf_page", "page": 2}]},
        )
        first, third = result["chunks"]
        self.assertEqual(first["location"], {"kind": "pdf_page", "page": 1})
        self.assertEqual(third["location"], {"kind": "pdf_page", "page": 3})
        self.assertEqual(
            first["text"],
            "Synthetic transition guide Page one records component ownership.",
        )
        self.assertEqual(
            third["text"],
            "Review schedule Page three records the next baseline review.",
        )
        for chunk in (first, third):
            self.assertEqual((chunk["start"], chunk["end"]), (0, len(chunk["text"])))
            self.assertEqual(
                chunk["text_sha256"],
                "sha256:" + sha256(chunk["text"].encode()).hexdigest(),
            )

    def test_json_chunks_resolve_to_escaped_pointers_and_exact_offsets(self) -> None:
        path = FIXTURES / "transition-schema.json"
        result = ingest_snapshot(
            self.manifest, "synthetic-transition-schema", "1.0", path
        )
        source = json.loads(path.read_bytes())
        verified = result["source"]
        self.assertEqual(verified, self.manifest.sources[-1].model_dump(mode="json"))
        self.assertEqual(result["coverage"]["sections"], 3)
        parts = []
        for chunk in result["chunks"]:
            location = chunk["location"]
            self.assertEqual(location["kind"], "json_pointer")
            if location["kind"] != "json_pointer":
                self.fail("The JSON fixture requires JSON Pointer coordinates.")
            value = source
            for token in location["pointer"][1:].split("/"):
                key = token.replace("~1", "/").replace("~0", "~")
                value = value[int(key)] if isinstance(value, list) else value[key]
            rendered = json.dumps(
                value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            )
            self.assertEqual(chunk["text"], rendered[chunk["start"] : chunk["end"]])
            self.assertLessEqual(len(chunk["text"]), CHUNK_CHARS)
            if location["pointer"] == "/group~1a~0b/0/description":
                parts.append(chunk)
        self.assertGreater(len(parts), 1)
        self.assertEqual(
            len(result["chunks"]), len({chunk["id"] for chunk in result["chunks"]})
        )
        self.assertTrue(
            any(
                "https://standards.example/other/schema.json" in chunk["text"]
                for chunk in result["chunks"]
            )
        )

    def test_long_text_spans_bound_length_and_preserve_non_space_characters(
        self,
    ) -> None:
        text = "component ownership " * 80 + "A" * 1300
        result = [text[start:end] for start, end in spans(text)]
        self.assertTrue(all(0 < len(part) <= CHUNK_CHARS for part in result))
        self.assertEqual("".join(result).replace(" ", ""), text.replace(" ", ""))

    def test_tampered_bytes_fail_before_dispatching_to_a_parser(self) -> None:
        with (
            patch("app.knowledge.ingest.parse_sections") as parse,
            self.assertRaisesRegex(ManifestError, "SHA-256"),
        ):
            ingest_snapshot(self.manifest, NOTE, "1.0", TAMPERED)
        parse.assert_not_called()

    def test_bad_approved_json_fails_with_a_safe_error(self) -> None:
        document = self.manifest.model_dump(mode="json")
        artifact = document["sources"][-1]["artifact"]
        data = b'{"duplicate":"first","duplicate":"second"}'
        artifact.update(
            byte_size=len(data), sha256="sha256:" + sha256(data).hexdigest()
        )
        manifest = SourceManifest.model_validate_json(json.dumps(document))
        with TemporaryDirectory() as directory:
            path = Path(directory) / "duplicate.json"
            path.write_bytes(data)
            with self.assertRaisesRegex(ManifestError, "Duplicate JSON keys"):
                ingest_snapshot(manifest, "synthetic-transition-schema", "1.0", path)

    def test_output_replay_preserves_bytes_and_refuses_a_different_result(self) -> None:
        first = ingest_snapshot(self.manifest, NOTE, "1.0", ORIGINAL)
        second = ingest_snapshot(
            self.manifest, NOTE, "2.0", FIXTURES / "transition-note-v2.txt"
        )
        with TemporaryDirectory() as directory:
            output = Path(directory) / "ingestion.json"
            write_ingestion(output, first)
            inode = output.stat().st_ino
            data = output.read_bytes()
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            write_ingestion(output, first)
            with self.assertRaisesRegex(ManifestError, "different ingestion result"):
                write_ingestion(output, second)
            self.assertEqual(inode, output.stat().st_ino)
            self.assertEqual(data, output.read_bytes())
            self.assertEqual(list(Path(directory).iterdir()), [output])

    def test_cli_leaves_no_output_when_verification_fails(self) -> None:
        with TemporaryDirectory() as directory:
            output = Path(directory) / "ingestion.json"
            argv = [
                "knowledge",
                "ingest",
                str(MANIFEST),
                NOTE,
                "1.0",
                str(TAMPERED),
                "--output",
                str(output),
            ]
            stderr = StringIO()
            with (
                patch("sys.argv", argv),
                redirect_stderr(stderr),
                self.assertRaises(SystemExit) as error,
            ):
                main()
            self.assertEqual(error.exception.code, 1)
            self.assertIn("SHA-256", stderr.getvalue())
            self.assertFalse(output.exists())
            argv[5] = str(ORIGINAL)
            with patch("sys.argv", argv), redirect_stdout(StringIO()) as stdout:
                main()
            self.assertIn("1 chunks", stdout.getvalue())
            published = output.read_bytes()
            self.assertEqual(json.loads(published)["source"]["id"], NOTE)
            argv[5] = str(TAMPERED)
            with (
                patch("sys.argv", argv),
                redirect_stderr(StringIO()),
                self.assertRaises(SystemExit),
            ):
                main()
            self.assertEqual(output.read_bytes(), published)
