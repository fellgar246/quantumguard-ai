"""Offline static policy verifier for QuantumGuard AI Terraform configurations (B28)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

FORBIDDEN_RECURRING_RESOURCES = (
    "aws_nat_gateway",
    "aws_lb",
    "aws_alb",
    "aws_db_instance",
    "aws_rds_cluster",
    "aws_ecs_service",
    "aws_eks_cluster",
    "aws_opensearch_domain",
    "aws_instance",
)

STATIC_CREDENTIAL_PATTERN = re.compile(r"AKIA[0-9A-Z]{16}|aws_access_key_id\s*=")
RESOURCE_PATTERN = re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"')
WILDCARD_ALLOW_PATTERNS = (
    re.compile(r'"?Action"?\s*[:=]\s*"(?:\*|s3:\*|kms:\*|bedrock:\*)"'),
    re.compile(r'"?Resource"?\s*[:=]\s*"\*"'),
    re.compile(r'actions\s*=\s*\[\s*"(?:\*|s3:\*|kms:\*|bedrock:\*)"\s*\]'),
)


@dataclass(frozen=True)
class PolicyViolation:
    code: str
    path: str
    detail: str


def _read_dir_hcl(directory: Path) -> str:
    parts = [
        tf_file.read_text(encoding="utf-8")
        for tf_file in sorted(directory.glob("*.tf"))
    ]
    return "\n".join(parts)


def check_terraform_directory(
    directory: Path,
    *,
    require_versions: bool = True,
) -> list[PolicyViolation]:
    """Validate a single Terraform module, environment, or fixture directory."""
    violations: list[PolicyViolation] = []
    rel = str(directory)
    hcl = _read_dir_hcl(directory)
    if not hcl.strip():
        return violations

    if STATIC_CREDENTIAL_PATTERN.search(hcl):
        violations.append(
            PolicyViolation(
                "TF-SEC-001",
                rel,
                "Hardcoded AWS access key pattern detected.",
            )
        )

    if require_versions:
        versions_file = directory / "versions.tf"
        if not versions_file.is_file():
            violations.append(
                PolicyViolation("TF-PIN-001", rel, "Missing versions.tf with pinned providers.")
            )
        else:
            versions_text = versions_file.read_text(encoding="utf-8")
            if not re.search(r'required_version\s*=\s*">=.*<.*"', versions_text):
                violations.append(
                    PolicyViolation(
                        "TF-PIN-001",
                        str(versions_file),
                        "Terraform required_version must be bounded with >= and <.",
                    )
                )
            if not re.search(r'source\s*=\s*"hashicorp/aws"', versions_text) or not re.search(
                r'version\s*=\s*"~>\s*[0-9]+\.[0-9]+\.[0-9]+"', versions_text
            ):
                violations.append(
                    PolicyViolation(
                        "TF-PIN-001",
                        str(versions_file),
                        "AWS provider must pin hashicorp/aws with ~> X.Y.Z.",
                    )
                )

    resources = RESOURCE_PATTERN.findall(hcl)
    resource_types = {rtype for rtype, _ in resources}

    for forbidden in FORBIDDEN_RECURRING_RESOURCES:
        if forbidden in resource_types:
            violations.append(
                PolicyViolation(
                    "TF-COST-001",
                    rel,
                    f"Disallowed always-on resource type {forbidden!r} in default stack.",
                )
            )

    if "aws_s3_bucket" in resource_types:
        if "aws_s3_bucket_public_access_block" not in resource_types:
            violations.append(
                PolicyViolation(
                    "TF-S3-001",
                    rel,
                    "S3 bucket missing aws_s3_bucket_public_access_block.",
                )
            )
        else:
            for flag in (
                "block_public_acls",
                "block_public_policy",
                "ignore_public_acls",
                "restrict_public_buckets",
            ):
                if not re.search(rf"{flag}\s*=\s*true", hcl):
                    violations.append(
                        PolicyViolation(
                            "TF-S3-001",
                            rel,
                            f"S3 public access block must set {flag} = true.",
                        )
                    )
        if "aws_s3_bucket_server_side_encryption_configuration" not in resource_types:
            violations.append(
                PolicyViolation(
                    "TF-S3-002",
                    rel,
                    "S3 bucket missing server-side encryption configuration.",
                )
            )
        if "aws_s3_bucket_versioning" not in resource_types or not re.search(
            r'status\s*=\s*"Enabled"', hcl
        ):
            violations.append(
                PolicyViolation(
                    "TF-S3-003",
                    rel,
                    "S3 bucket must enable versioning.",
                )
            )
        if "aws_s3_bucket_policy" not in resource_types or "aws:SecureTransport" not in hcl:
            violations.append(
                PolicyViolation(
                    "TF-S3-004",
                    rel,
                    "S3 bucket must enforce TLS-only access via aws:SecureTransport deny policy.",
                )
            )

    if "aws_iam_role_policy" in resource_types:
        for pattern in WILDCARD_ALLOW_PATTERNS:
            if pattern.search(hcl):
                violations.append(
                    PolicyViolation(
                        "TF-IAM-001",
                        rel,
                        "Overprivileged wildcard action or resource in IAM role policy.",
                    )
                )
                break

    if "AssumeRoleWithWebIdentity" in hcl and (
        "token.actions.githubusercontent.com:aud" not in hcl
        or "token.actions.githubusercontent.com:sub" not in hcl
    ):
        violations.append(
            PolicyViolation(
                "TF-IAM-002",
                rel,
                "GitHub OIDC trust policy must restrict both aud and sub claims.",
            )
        )

    if "aws_kms_key" in resource_types:
        if 'customer_master_key_spec = "ML_DSA_65"' not in hcl:
            violations.append(
                PolicyViolation(
                    "TF-KMS-001",
                    rel,
                    "KMS signing key must use customer_master_key_spec = ML_DSA_65.",
                )
            )
        if 'key_usage                = "SIGN_VERIFY"' not in hcl and not re.search(
            r'key_usage\s*=\s*"SIGN_VERIFY"', hcl
        ):
            violations.append(
                PolicyViolation(
                    "TF-KMS-001",
                    rel,
                    "KMS signing key must set key_usage = SIGN_VERIFY.",
                )
            )
        if "deletion_window_in_days" not in hcl:
            violations.append(
                PolicyViolation(
                    "TF-KMS-001",
                    rel,
                    "KMS signing key must define deletion_window_in_days.",
                )
            )

    if "aws_sqs_queue" in resource_types:
        if "kms_master_key_id" not in hcl:
            violations.append(
                PolicyViolation(
                    "TF-SQS-001",
                    rel,
                    "SQS queue must enable KMS encryption (kms_master_key_id).",
                )
            )
        if not re.search(r"receive_wait_time_seconds\s*=\s*20", hcl):
            violations.append(
                PolicyViolation(
                    "TF-SQS-001",
                    rel,
                    "SQS queue must enable long polling (receive_wait_time_seconds = 20).",
                )
            )
        if "redrive_policy" not in hcl:
            violations.append(
                PolicyViolation(
                    "TF-SQS-001",
                    rel,
                    "SQS queue must configure a dead-letter queue redrive_policy.",
                )
            )

    if "aws_budgets_budget" in resource_types:
        for threshold in ("50", "80", "100"):
            if not re.search(rf"threshold\s*=\s*{threshold}\b", hcl):
                violations.append(
                    PolicyViolation(
                        "TF-BUDGET-001",
                        rel,
                        f"AWS Budget must include a {threshold}% notification threshold.",
                    )
                )

    return violations


def check_workflows(workflows_dir: Path) -> list[PolicyViolation]:
    """Ensure CI workflows never execute automatic terraform apply or destroy."""
    violations: list[PolicyViolation] = []
    if not workflows_dir.is_dir():
        return violations
    for wf in sorted(workflows_dir.glob("*.yml")):
        text = wf.read_text(encoding="utf-8")
        if re.search(r"\bterraform\s+(apply|destroy)\b", text):
            violations.append(
                PolicyViolation(
                    "TF-CI-001",
                    str(wf),
                    "CI workflow must not invoke terraform apply or terraform destroy.",
                )
            )
    return violations


def verify_repository(repo_root: Path) -> dict[str, object]:
    """Run all offline B28 IaC policy checks and negative fixture verifications."""
    tf_root = repo_root / "infra" / "terraform"
    target_dirs = [
        tf_root / "bootstrap",
        *sorted((tf_root / "modules").iterdir()),
        *sorted((tf_root / "environments").iterdir()),
    ]
    target_dirs = [d for d in target_dirs if d.is_dir()]

    violations: list[PolicyViolation] = []
    checked_dirs: list[str] = []
    for directory in target_dirs:
        checked_dirs.append(str(directory.relative_to(repo_root)))
        violations.extend(check_terraform_directory(directory, require_versions=True))

    violations.extend(check_workflows(repo_root / ".github" / "workflows"))

    # Verify negative fixtures deliberately fail policy checks (AC-B28-01).
    negative_dir = tf_root / "fixtures" / "noncompliant"
    negative_results: list[dict[str, object]] = []
    for fixture_file in sorted(negative_dir.glob("*.tf")):
        # Check each fixture file in isolation via a lightweight inline scan.
        fixture_violations = check_single_fixture(fixture_file)
        negative_results.append(
            {
                "fixture": str(fixture_file.relative_to(repo_root)),
                "detected_codes": sorted({v.code for v in fixture_violations}),
                "rejected": len(fixture_violations) > 0,
            }
        )
        if not fixture_violations:
            violations.append(
                PolicyViolation(
                    "TF-NEG-001",
                    str(fixture_file.relative_to(repo_root)),
                    "Noncompliant negative fixture unexpectedly passed policy checks.",
                )
            )

    return {
        "checked_directories": checked_dirs,
        "negative_fixtures": negative_results,
        "violations": [
            {"code": v.code, "path": v.path, "detail": v.detail} for v in violations
        ],
        "passed": len(violations) == 0,
    }


def check_single_fixture(fixture_file: Path) -> list[PolicyViolation]:
    """Evaluate policy rules against a single standalone .tf negative fixture."""
    hcl = fixture_file.read_text(encoding="utf-8")
    rel = str(fixture_file)
    violations: list[PolicyViolation] = []
    resources = RESOURCE_PATTERN.findall(hcl)
    resource_types = {rtype for rtype, _ in resources}

    for forbidden in FORBIDDEN_RECURRING_RESOURCES:
        if forbidden in resource_types:
            violations.append(
                PolicyViolation("TF-COST-001", rel, f"Disallowed resource {forbidden!r}.")
            )
    if "aws_s3_bucket" in resource_types and "aws_s3_bucket_public_access_block" not in resource_types:
        violations.append(PolicyViolation("TF-S3-001", rel, "Missing public access block."))
    if "aws_iam_role_policy" in resource_types:
        for pattern in WILDCARD_ALLOW_PATTERNS:
            if pattern.search(hcl):
                violations.append(PolicyViolation("TF-IAM-001", rel, "Wildcard IAM policy."))
                break
    if "aws_sqs_queue" in resource_types and "kms_master_key_id" not in hcl:
        violations.append(PolicyViolation("TF-SQS-001", rel, "Unencrypted SQS queue."))
    return violations


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify B28 Terraform static policies offline.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Repository root path.",
    )
    args = parser.parse_args()
    report = verify_repository(args.repo_root.resolve())
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
