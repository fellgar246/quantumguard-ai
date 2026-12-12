"""Offline policy and negative-fixture tests for B28 Terraform infrastructure."""

from __future__ import annotations

import importlib.util
import os
import sys
import unittest
from pathlib import Path
from typing import Any


def _resolve_repo_root() -> Path | None:
    env_root = os.environ.get("QG_REPO_ROOT")
    if env_root:
        candidate = Path(env_root)
        if (candidate / "infra" / "terraform").is_dir():
            return candidate
    for parent in Path(__file__).resolve().parents:
        if (parent / "infra" / "terraform").is_dir():
            return parent
    return None


def _load_verifier(repo_root: Path) -> Any:
    script_path = repo_root / "scripts" / "verify-infra-policy.py"
    spec = importlib.util.spec_from_file_location("verify_infra_policy", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class InfraPolicyTest(unittest.TestCase):
    def test_repository_terraform_passes_and_negative_fixtures_fail(self) -> None:
        repo_root = _resolve_repo_root()
        if repo_root is None:
            self.skipTest("Repository root with infra/terraform is not mounted in this container.")
        verifier = _load_verifier(repo_root)
        report = verifier.verify_repository(repo_root)

        self.assertTrue(report["passed"], f"Unexpected violations: {report['violations']}")
        self.assertEqual(report["violations"], [])
        self.assertGreaterEqual(len(report["checked_directories"]), 7)

        negative = {item["fixture"]: item for item in report["negative_fixtures"]}
        self.assertIn(
            "infra/terraform/fixtures/noncompliant/public_s3_and_wildcard_iam.tf",
            negative,
        )
        self.assertIn(
            "infra/terraform/fixtures/noncompliant/unencrypted_sqs_and_rds.tf",
            negative,
        )
        public_codes = set(
            negative["infra/terraform/fixtures/noncompliant/public_s3_and_wildcard_iam.tf"][
                "detected_codes"
            ]
        )
        self.assertTrue({"TF-COST-001", "TF-S3-001", "TF-IAM-001"}.issubset(public_codes))

        sqs_codes = set(
            negative["infra/terraform/fixtures/noncompliant/unencrypted_sqs_and_rds.tf"][
                "detected_codes"
            ]
        )
        self.assertTrue({"TF-COST-001", "TF-SQS-001"}.issubset(sqs_codes))

    def test_env_example_keeps_all_cloud_flags_disabled_by_default(self) -> None:
        repo_root = _resolve_repo_root()
        if repo_root is None:
            self.skipTest("Repository root is not mounted in this container.")
        env_text = (repo_root / ".env.example").read_text(encoding="utf-8")
        for flag in (
            "AWS_ENABLED=false",
            "BEDROCK_ENABLED=false",
            "KMS_ENABLED=false",
            "S3_ENABLED=false",
            "SQS_ENABLED=false",
        ):
            self.assertIn(flag, env_text)
