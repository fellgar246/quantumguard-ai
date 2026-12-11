import io
import json
import os
import tarfile
import tempfile
from pathlib import Path
from unittest import TestCase

from app.migration_plans.contracts import MigrationPlanContent
from app.remediations.lab import (
    TEMPLATES,
    LabError,
    export_tree,
    read_lab,
    render_patch,
    select_template,
)
from app.scan_runner import verify_snapshot

FIXTURES = Path(__file__).parent / "fixtures"
# The test containers mount the repository's lab fixtures read-only at /labs.
LAB_ROOT = Path(os.environ.get("QG_REMEDIATION_LAB_ROOT", "/labs"))
(DIGEST,) = TEMPLATES


def plan_with(step: dict[str, object]) -> MigrationPlanContent:
    document = json.loads(
        (FIXTURES / "migration_plans" / "revision.v1.json").read_bytes()
    )
    content = document["content"]
    policy = json.loads((FIXTURES / "remediations" / "lab-policy.v1.json").read_bytes())
    reviewed = next(
        item for item in policy["reviewed_steps"] if item["step"]["id"] == step["id"]
    )
    return MigrationPlanContent.model_validate_json(
        json.dumps(
            content
            | {
                "steps": [step],
                "compatibility_checks": reviewed["compatibility_checks"],
                "test_plan": reviewed["test_plan"],
                "rollback": reviewed["rollback"],
                "citations": [
                    content["citations"][0] | {"chunk_id": chunk}
                    for chunk in sorted(step["citation_ids"])  # type: ignore[call-overload]
                ],
            }
        )
    )


def archive(tree_root: Path) -> bytes:
    """Package a tree the way the runner reads an image's /snapshot directory."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as files:
        files.add(tree_root, arcname="snapshot", recursive=False)
        for path in sorted(tree_root.rglob("*")):
            files.add(
                path,
                arcname=f"snapshot/{path.relative_to(tree_root).as_posix()}",
                recursive=False,
            )
    return buffer.getvalue()


class RemediationLabTests(TestCase):
    def test_reviewed_template_patches_the_fixture_deterministically(self) -> None:
        base = read_lab(LAB_ROOT, DIGEST.fixture)
        first = render_patch(LAB_ROOT, DIGEST, base.snapshot())
        second = render_patch(LAB_ROOT, DIGEST, base.snapshot())
        self.assertEqual(first.identity_sha256, second.identity_sha256)
        self.assertEqual(first.content, second.content)
        self.assertNotEqual(first.result_snapshot, first.base_snapshot)
        self.assertEqual(first.changed_paths, ("example.py",))
        diff = first.content.decode()
        self.assertIn("-from hashlib import md5 as legacy_digest\n", diff)
        self.assertIn("+from hashlib import sha256 as legacy_digest\n", diff)
        self.assertEqual(DIGEST.run_check(first).status, "passed")
        unpatched = DIGEST.check({"example.py": base.files["example.py"]})
        self.assertEqual(unpatched, "legacy_digest_present")
        # The source fixture is untouched; only the in-memory copy changed.
        self.assertEqual(read_lab(LAB_ROOT, DIGEST.fixture).snapshot(), base.snapshot())

    def test_result_snapshot_matches_the_scan_runner_verification(self) -> None:
        base = read_lab(LAB_ROOT, DIGEST.fixture)
        patch = render_patch(LAB_ROOT, DIGEST, base.snapshot())
        with tempfile.TemporaryDirectory() as scratch:
            output = Path(scratch) / "tree"
            export_tree(patch.tree, output)
            verify_snapshot(archive(output), patch.result_snapshot)
            with self.assertRaises(FileExistsError):
                export_tree(patch.tree, output)

    def test_changed_base_and_inapplicable_content_have_no_patch(self) -> None:
        with self.assertRaises(LabError) as changed:
            render_patch(LAB_ROOT, DIGEST, "sha256:" + "0" * 64)
        self.assertEqual(changed.exception.code, "base_changed")
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            fixture = root / DIGEST.fixture
            fixture.mkdir()
            for content in (
                b"import hashlib\n",
                b"from hashlib import md5 as legacy_digest\n" * 2,
            ):
                (fixture / "example.py").write_bytes(content)
                tree = read_lab(root, DIGEST.fixture)
                with self.assertRaises(LabError) as inapplicable:
                    render_patch(root, DIGEST, tree.snapshot())
                self.assertEqual(inapplicable.exception.code, "template_inapplicable")

    def test_links_special_names_and_escapes_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            outside = root / "outside.py"
            outside.write_bytes(b"secret = 1\n")
            fixture = root / DIGEST.fixture
            fixture.mkdir()
            (fixture / "example.py").write_bytes(
                b"from hashlib import md5 as legacy_digest\n"
            )
            os.symlink(outside, fixture / "linked.py")
            with self.assertRaises(LabError) as linked:
                read_lab(root, DIGEST.fixture)
            self.assertEqual(linked.exception.code, "lab_unsafe")
            (fixture / "linked.py").unlink()
            os.symlink(root, fixture / "parent")
            with self.assertRaises(LabError) as directory:
                read_lab(root, DIGEST.fixture)
            self.assertEqual(directory.exception.code, "lab_unsafe")
            (fixture / "parent").unlink()
            (fixture / ".hidden").write_bytes(b"x")
            with self.assertRaises(LabError) as hidden:
                read_lab(root, DIGEST.fixture)
            self.assertEqual(hidden.exception.code, "lab_unsafe")
            (fixture / ".hidden").unlink()
            os.symlink(fixture, root / "alias")
            for name, root_path in (
                ("../outside", root),
                ("alias", root),
                ("missing", root),
                (DIGEST.fixture, None),
            ):
                with self.subTest(name=name), self.assertRaises(LabError) as refused:
                    read_lab(root_path, name)
                self.assertEqual(refused.exception.code, "lab_unavailable")
            self.assertEqual(len(read_lab(root, DIGEST.fixture).files), 1)

    def test_only_a_single_reviewed_step_with_its_target_selects_a_template(
        self,
    ) -> None:
        policy = json.loads(
            (FIXTURES / "remediations" / "lab-policy.v1.json").read_bytes()
        )
        steps = {item["step"]["id"]: item["step"] for item in policy["reviewed_steps"]}
        digest = steps["replace-legacy-digest"]
        selected, step = select_template(plan_with(digest))
        self.assertEqual((selected.id, step.id), (DIGEST.id, "replace-legacy-digest"))
        retargeted = digest | {"target": digest["target"] | {"version": "2.0.0"}}
        for candidate in (steps["verify-library-profile"], retargeted):
            with self.subTest(step=candidate["id"]), self.assertRaises(LabError):
                select_template(plan_with(candidate))
