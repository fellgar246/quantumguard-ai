# Portfolio Release Checklist

**Scope:** Reproducible local-first portfolio release (`proposed tag: v0.1.0-portfolio`, pending explicit owner approval).  
**Important:** Do not tag or publish a release without owner sign-off. Optional cloud adapters (`AWS_ENABLED=false`) and GitHub draft PR writes (`GITHUB_WRITE_ENABLED=false`) remain disabled by default and are labeled `not_verified_live`.

## 1. Pre-Release Offline Verification Gates

Run all gates from a clean repository without `.planning/` dependencies or AWS credentials:

```sh
make release-verify
terraform fmt -check -recursive infra/terraform
make security security-negative
```

Expected outcomes:

- [ ] `make contracts`: 0 diff across `packages/contracts/v1/openapi.json` and all versioned JSON schemas.
- [ ] `make lint typecheck test`: 0 lint, typecheck, or unit test failures across API and web console.
- [ ] `make evidence-verify` and `make evidence-cloud-verify`: canonical manifest, simulated signer, tamper rejection, and KMS/S3 Stubber checks pass.
- [ ] `make eval-verify`: baseline evaluation corpus passes all gates and seeded critical regressions exit non-zero.
- [ ] `make adversarial-verify`: `SEC-001` through `SEC-014` pass with 0 unexpected effects and fail-closed gating.
- [ ] `make infra-verify` and `terraform fmt -check -recursive infra/terraform`: pinned Terraform modules pass policy checks and noncompliant fixtures fail.
- [ ] `make observability-verify`: sanitized telemetry, tenant-scoped RLS audit/usage API, and PostgreSQL upgrade/downgrade through `0028_audit_and_usage_reads` pass.
- [ ] `make web-image`: offline Next.js production build succeeds.

## 2. Clean-Clone & Governance Checks

- [ ] Repository builds and verifies cleanly from `git archive HEAD` with no private `.planning/` files present.
- [ ] `.gitignore` excludes `.planning/`, `.env`, Terraform state/plans, and local caches; zero private files or credentials are tracked or staged.
- [ ] All public docs (`README.md`, `docs/aws-deployment-runbook.md`, `docs/release-checklist.md`) are in English and accurately separate `verified_local` from `not_verified_live`.

## 3. Release Tagging (Owner Approval Required)

Only after owner approval:

```sh
git tag -a v0.1.0-portfolio -m "QuantumGuard AI portfolio release (local-first verified)"
```
