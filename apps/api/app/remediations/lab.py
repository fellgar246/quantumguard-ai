"""Deterministic lab patch templates, guarded fixture reads and fixed static checks.

A template is selected by a reviewed plan step and its typed target, never by plan
text. It rewrites only allowlisted files of one lab fixture with a fixed
transformation. Fixture reads reject links, special files, path escapes and
oversized trees, and the snapshot digest matches the one the scan runner verifies.
Fixed checks parse the patched files without executing them.
"""

import ast
import difflib
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Literal

from app.knowledge.ingest import canonical_json
from app.migration_plans.contracts import MigrationPlanContent, MigrationStep
from app.scan_runner import (
    MAX_ENTRIES,
    MAX_FILE_BYTES,
    MAX_SNAPSHOT_BYTES,
    PATH_SEGMENT,
    manifest_digest,
)

PATCH_PROFILE = "quantumguard.lab-patch.v1"
MAX_DEPTH = 32
MAX_PATCH_BYTES = 256 << 10

type LabErrorCode = Literal[
    "lab_unavailable", "lab_unsafe", "base_changed", "template_inapplicable"
]
type CheckStatus = Literal["passed", "failed"]


class LabError(Exception):
    """A fixture or template condition that blocks the patch with no effect."""

    def __init__(self, code: LabErrorCode) -> None:
        super().__init__(code)
        self.code: LabErrorCode = code


@dataclass(frozen=True)
class LabTree:
    """File bytes and subdirectories of a fixture, keyed by relative POSIX path."""

    files: dict[str, bytes]
    directories: frozenset[str]

    def snapshot(self) -> str:
        entries: dict[str, str | None] = dict.fromkeys(self.directories)
        entries.update(
            (path, sha256(content).hexdigest()) for path, content in self.files.items()
        )
        return manifest_digest(entries)


@dataclass(frozen=True)
class CheckOutcome:
    test_id: str
    status: CheckStatus
    code: str


@dataclass(frozen=True)
class LabPatch:
    template_id: str
    template_version: str
    base_snapshot: str
    result_snapshot: str
    changed_paths: tuple[str, ...]
    content: bytes
    tree: LabTree

    @property
    def patch_sha256(self) -> str:
        return "sha256:" + sha256(self.content).hexdigest()

    @property
    def identity_sha256(self) -> str:
        """Bind the base, template, patch bytes and result into one identity."""
        document = {
            "profile": PATCH_PROFILE,
            "base_snapshot": self.base_snapshot,
            "template_id": self.template_id,
            "template_version": self.template_version,
            "patch_sha256": self.patch_sha256,
            "result_snapshot": self.result_snapshot,
        }
        return "sha256:" + sha256(canonical_json(document).encode()).hexdigest()


@dataclass(frozen=True)
class LabTemplate:
    """A reviewed, fixed transformation of named files in one lab fixture."""

    id: str
    version: str
    reviewed_step_id: str
    target: tuple[str, str, str]
    fixture: str
    paths: tuple[str, ...]
    test_id: str
    transform: Callable[[bytes], bytes]
    check: Callable[[dict[str, bytes]], str | None]

    def matches(self, step: MigrationStep) -> bool:
        target = step.target
        return (
            step.id == self.reviewed_step_id
            and (
                target.kind,
                target.id,
                target.version,
            )
            == self.target
        )

    def render(self, tree: LabTree) -> LabPatch:
        files = dict(tree.files)
        diff: list[str] = []
        for path in self.paths:
            before = files.get(path)
            if before is None:
                raise LabError("template_inapplicable")
            after = self.transform(before)
            if after == before or len(after) > MAX_FILE_BYTES:
                raise LabError("template_inapplicable")
            files[path] = after
            try:
                old, new = before.decode(), after.decode()
            except UnicodeDecodeError as error:
                raise LabError("template_inapplicable") from error
            diff.extend(
                difflib.unified_diff(
                    old.splitlines(keepends=True),
                    new.splitlines(keepends=True),
                    f"a/{path}",
                    f"b/{path}",
                )
            )
        content = "".join(diff).encode()
        if len(content) > MAX_PATCH_BYTES:
            raise LabError("template_inapplicable")
        result = LabTree(files, tree.directories)
        return LabPatch(
            self.id,
            self.version,
            tree.snapshot(),
            result.snapshot(),
            self.paths,
            content,
            result,
        )

    def run_check(self, patch: LabPatch) -> CheckOutcome:
        failure = self.check({path: patch.tree.files[path] for path in self.paths})
        return CheckOutcome(
            self.test_id, "failed" if failure else "passed", failure or "passed"
        )


def _replace_once(old: bytes, new: bytes) -> Callable[[bytes], bytes]:
    def transform(content: bytes) -> bytes:
        if content.count(old) != 1:
            raise LabError("template_inapplicable")
        return content.replace(old, new)

    return transform


def _legacy_digest_check(files: dict[str, bytes]) -> str | None:
    """Parse each file and report a remaining MD5 use. Nothing is executed."""
    for content in files.values():
        try:
            tree = ast.parse(content)
        except (SyntaxError, ValueError):
            return "syntax_error"
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ImportFrom)
                and node.module == "hashlib"
                and any(alias.name == "md5" for alias in node.names)
            ) or (
                isinstance(node, ast.Attribute)
                and node.attr == "md5"
                and isinstance(node.value, ast.Name)
                and node.value.id == "hashlib"
            ):
                return "legacy_digest_present"
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "new"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and str(node.args[0].value).lower() == "md5"
            ):
                return "legacy_digest_present"
    return None


TEMPLATES: tuple[LabTemplate, ...] = (
    LabTemplate(
        id="lab-python-digest-sha256",
        version="1.0.0",
        reviewed_step_id="replace-legacy-digest",
        target=("application", "lab:legacy-python-app", "1.0.0"),
        fixture="legacy-python-app",
        paths=("example.py",),
        test_id="digest-static-check",
        transform=_replace_once(
            b"from hashlib import md5 as legacy_digest\n",
            b"from hashlib import sha256 as legacy_digest\n",
        ),
        check=_legacy_digest_check,
    ),
)


def select_template(plan: MigrationPlanContent) -> tuple[LabTemplate, MigrationStep]:
    """Return the only template for a single-step plan, or deny the remediation."""
    if len(plan.steps) != 1:
        raise LabError("template_inapplicable")
    (step,) = plan.steps
    matches = [template for template in TEMPLATES if template.matches(step)]
    if len(matches) != 1:
        raise LabError("template_inapplicable")
    return matches[0], step


def template(template_id: str, version: str) -> LabTemplate:
    for item in TEMPLATES:
        if (item.id, item.version) == (template_id, version):
            return item
    raise LabError("template_inapplicable")


def read_lab(root: Path | None, fixture: str) -> LabTree:
    """Read an allowlisted fixture without following links or leaving its directory."""
    if root is None or not PATH_SEGMENT.fullmatch(fixture):
        raise LabError("lab_unavailable")
    base = root / fixture
    try:
        if not stat.S_ISDIR(os.lstat(base).st_mode):
            raise LabError("lab_unavailable")
        resolved = base.resolve(strict=True)
    except OSError as error:
        raise LabError("lab_unavailable") from error
    files: dict[str, bytes] = {}
    directories: set[str] = set()
    total = 0
    for current, names, filenames in os.walk(resolved, followlinks=False):
        relative = Path(current).relative_to(resolved)
        for name in sorted((*names, *filenames)):
            path = relative / name
            segments = path.parts
            if (
                len(segments) > MAX_DEPTH
                or any(not PATH_SEGMENT.fullmatch(part) for part in segments)
                or len(files) + len(directories) >= MAX_ENTRIES
            ):
                raise LabError("lab_unsafe")
            absolute = resolved / path
            mode = os.lstat(absolute).st_mode
            key = path.as_posix()
            if stat.S_ISDIR(mode):
                directories.add(key)
                continue
            if not stat.S_ISREG(mode) or not absolute.resolve().is_relative_to(
                resolved
            ):
                raise LabError("lab_unsafe")
            content = absolute.read_bytes()
            total += len(content)
            if len(content) > MAX_FILE_BYTES or total > MAX_SNAPSHOT_BYTES:
                raise LabError("lab_unsafe")
            files[key] = content
    return LabTree(files, frozenset(directories))


def render_patch(root: Path | None, item: LabTemplate, base_snapshot: str) -> LabPatch:
    """Render a template only over the exact fixture the approval bound."""
    tree = read_lab(root, item.fixture)
    if tree.snapshot() != base_snapshot:
        raise LabError("base_changed")
    return item.render(tree)


def export_tree(tree: LabTree, output: Path) -> None:
    """Write a rendered tree for a trusted operator to build a pinned scan image."""
    output.mkdir(mode=0o755, exist_ok=False)
    for directory in sorted(tree.directories):
        (output / directory).mkdir(mode=0o755)
    for path, content in sorted(tree.files.items()):
        target = output / path
        target.write_bytes(content)
        target.chmod(0o644)
