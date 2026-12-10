"""Verify the portable B21 plan identity vectors."""

import copy
import json
from pathlib import Path
from typing import Any
from unittest import TestCase

from jsonschema import Draft202012Validator
from pydantic import ValidationError

from app.knowledge.manifest import ManifestError
from app.migration_plans.contracts import (
    MigrationPlanContent,
    MigrationPlanRevision,
    RevisionMetadata,
    canonical_plan_bytes,
    parse_plan_revision,
    plan_revision_schema,
)

FIXTURES = Path(__file__).parent / "fixtures" / "migration_plans"
BASELINE = (FIXTURES / "revision.v1.json").read_bytes()
CASES = json.loads((FIXTURES / "hash-cases.v1.json").read_text(encoding="utf-8"))


def with_change(document: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    updated = copy.deepcopy(document)
    *parents, key = case["path"]
    container = updated
    for name in parents:
        container = container[name]
    match case["operation"]:
        case "set":
            container[key] = case["value"]
        case "reverse":
            container[key].reverse()
        case "delete":
            del container[key]
        case _:
            raise ValueError("Unsupported fixture operation.")
    return updated


class MigrationPlanRevisionTests(TestCase):
    def test_committed_canonical_bytes_and_hash(self) -> None:
        revision = parse_plan_revision(BASELINE)
        expected = (FIXTURES / "revision-canonical.v1.json").read_bytes()
        self.assertEqual(canonical_plan_bytes(revision.content), expected)
        self.assertEqual(
            MigrationPlanRevision.seal(revision.content, revision.metadata), revision
        )
        schema = plan_revision_schema()
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(
            schema, format_checker=Draft202012Validator.FORMAT_CHECKER
        ).validate(json.loads(BASELINE))

    def test_fixture_changes_preserve_or_invalidate_existing_hash(self) -> None:
        baseline = json.loads(BASELINE)
        for case in CASES:
            with self.subTest(case=case["name"]):
                changed = with_change(baseline, case)
                content = MigrationPlanContent.model_validate_json(
                    json.dumps(changed["content"])
                )
                metadata = RevisionMetadata.model_validate_json(
                    json.dumps(changed["metadata"])
                )
                sealed = MigrationPlanRevision.seal(content, metadata)
                expected_change = case["changes_hash"]
                self.assertEqual(
                    sealed.plan_hash != baseline["plan_hash"], expected_change
                )
                if expected_change:
                    with self.assertRaisesRegex(ValidationError, "hash does not match"):
                        parse_plan_revision(json.dumps(changed))
                else:
                    self.assertEqual(parse_plan_revision(json.dumps(changed)), sealed)

    def test_json_key_order_whitespace_and_escapes_do_not_change_the_hash(self) -> None:
        value = json.loads(BASELINE)
        compact = json.dumps(
            value, sort_keys=True, ensure_ascii=True, separators=(",", ":")
        )
        formatted = json.dumps(value, ensure_ascii=False, indent=4)
        self.assertNotEqual(compact, formatted)
        self.assertIn("\\u00e9", compact)
        self.assertEqual(parse_plan_revision(compact), parse_plan_revision(formatted))

    def test_revision_content_and_nested_items_are_immutable(self) -> None:
        revision = parse_plan_revision(BASELINE)
        with self.assertRaisesRegex(ValidationError, "frozen"):
            revision.plan_hash = "sha256:" + "1" * 64
        with self.assertRaisesRegex(ValidationError, "frozen"):
            revision.content.revision = 2
        with self.assertRaisesRegex(ValidationError, "frozen"):
            revision.content.steps[0].target.version = "2.0.0"
        self.assertIsInstance(revision.content.steps, tuple)
        self.assertIsInstance(revision.content.steps[0].citation_ids, tuple)

    def test_rejects_duplicate_keys_and_a_supplied_wrong_hash(self) -> None:
        duplicate = BASELINE.replace(b'"revision": 1', b'"revision": 1, "revision": 2')
        with self.assertRaisesRegex(ManifestError, "Duplicate JSON keys"):
            parse_plan_revision(duplicate)
        wrong = json.loads(BASELINE) | {"plan_hash": "sha256:" + "0" * 64}
        with self.assertRaisesRegex(ValidationError, "hash does not match"):
            parse_plan_revision(json.dumps(wrong))

    def test_rejects_unknown_fields_and_inconsistent_content_before_sealing(
        self,
    ) -> None:
        revision = parse_plan_revision(BASELINE)
        amended = revision.content.model_copy(update={"assessment_id": None})
        with self.assertRaisesRegex(ValidationError, "require an assessment"):
            MigrationPlanRevision.seal(amended, revision.metadata)

        baseline = json.loads(BASELINE)["content"]
        for invalid in (
            baseline | {"status": "validated"},
            baseline | {"revision": 2_147_483_648},
            baseline | {"assessment_id": None},
            baseline | {"finding_ids": [baseline["finding_ids"][0]] * 2},
            baseline | {"citations": [baseline["citations"][0]] * 2},
            baseline | {"test_plan": []},
        ):
            with (
                self.subTest(invalid=tuple(invalid)),
                self.assertRaises(ValidationError),
            ):
                MigrationPlanContent.model_validate_json(json.dumps(invalid))
        step_changes: tuple[dict[str, str | list[str]], ...] = (
            {"depends_on": ["check-profile"]},
            {"citation_ids": ["sha256:" + "0" * 64]},
            {"test_ids": ["unknown-test"]},
            {"rollback_ids": []},
            {"objective": "  "},
        )
        for changes in step_changes:
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                invalid = copy.deepcopy(baseline)
                invalid["steps"][0].update(changes)
                MigrationPlanContent.model_validate_json(json.dumps(invalid))
