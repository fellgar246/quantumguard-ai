# AWS Cloud-Dev Deployment and Teardown Runbook

**Audience:** Cloud operators and security reviewers running optional AWS adapters (`cloud-dev` / `cloud-demo`).  
**Default posture:** Local development and CI run **100% offline with zero AWS spend** (`AWS_ENABLED=false`). No Terraform `apply` or `destroy` ever runs automatically in CI.

## 1. Runtime Profiles

| Profile | `APP_ENV` | `AWS_ENABLED` | Provider Flags | Expected AWS Spend |
|---|---|---|---|---|
| Local default | `local` | `false` | All `false` | USD 0/month |
| Synthetic TLS lab | `lab` | `false` | `TLS_LAB_ENABLED=true` | USD 0/month |
| Minimal cloud-dev | `cloud-dev` | `true` | Opt-in (`KMS_ENABLED`, `S3_ENABLED`, optional `BEDROCK_ENABLED`, `SQS_ENABLED`) | USD 5–15/month target |
| Temporary cloud-demo | `cloud-demo` | `true` | Same as `cloud-dev`, time-boxed with `ExpiresOn` tag | Time-boxed within USD 5–15/month |

PostgreSQL remains the system of record in all profiles. Optional SQS carries job IDs only—never secrets or source code.

## 2. Operator Preflight (Required Before Any Live Provisioning)

Before running `terraform plan` or `terraform apply` against an AWS account, verify and record:

1. **Account & IAM scope:** Confirm target AWS Account ID, SCPs, and that you assume a temporary IAM role (no static `AKIA...` access keys).
2. **Region capability:** Confirm `us-east-1` (or your approved `AWS_REGION`) supports:
   - AWS KMS `ML_DSA_65` (`SIGN_VERIFY` / `ML_DSA_SHAKE_256` / `RAW`) if `KMS_ENABLED=true`.
   - The exact pinned `BEDROCK_MODEL_ID` if `BEDROCK_ENABLED=true`.
3. **Cost preflight (USD 5–15/month planning target):**

| Component | Expected Monthly Quantity (cloud-dev) | Notes |
|---|---|---|
| KMS `ML_DSA_65` key | 1 customer-managed key + low-volume Sign/Verify calls | Primary fixed cost (~USD 1/month/key + API calls) |
| Private S3 (evidence + state) | < 1 GB storage, versioning + lifecycle expiration | Negligible at dev volume |
| CloudWatch Logs | 14-day retention (`/quantumguard/cloud-dev/audit`) | Short retention enforced |
| AWS Budgets | 1 monthly cost budget (`50%`, `80%`, `100%` alerts) | Free tier for first 2 budgets |
| Bedrock (opt-in) | Bounded by `AGENT_DAILY_INVOCATION_LIMIT` and atomic quota | Enforced in PostgreSQL before provider call |
| SQS + DLQ (opt-in) | Disabled by default (`enable_sqs = false`) | Long polling (`20s`) reduces requests |
| Always-on NAT / ALB / RDS / ECS / OpenSearch | **0** | Explicitly forbidden by `make infra-verify` |

> **Important:** Billing alerts at 50%, 80%, and 100% notify only; they do **not** stop spend. Hard enforcement comes from the API's atomic PostgreSQL quota reservation (`provider_quota_policies`) and keeping `AWS_ENABLED=false` outside approved smoke windows.

## 3. Offline Verification (No AWS Credentials)

Run locally before touching any AWS account:

```bash
terraform fmt -check -recursive infra/terraform
make infra-verify
```

`make infra-verify` validates version pinning, private encrypted S3, least-privilege IAM/OIDC, KMS `ML_DSA_65`, opt-in encrypted SQS, budget thresholds, absence of always-on compute/network/database resources, absence of `terraform apply` in CI, and confirms deliberately noncompliant fixtures in `infra/terraform/fixtures/noncompliant/` fail policy checks.

## 4. State Bootstrap and Minimal Provisioning

1. **Bootstrap remote state once (separate from app stack):**
   ```bash
   cd infra/terraform/bootstrap
   terraform init
   terraform plan -var="state_bucket_name=<unique-state-bucket>" -out=bootstrap.tfplan
   # Review bootstrap.tfplan before approving:
   terraform apply bootstrap.tfplan
   ```
2. **Plan `cloud-dev` with isolated state:**
   - Copy `infra/terraform/environments/cloud-dev/backend.hcl.example` to `backend.hcl` (gitignored).
   - Copy `infra/terraform/environments/cloud-dev/terraform.tfvars.example` to `terraform.tfvars` (gitignored).
   ```bash
   cd infra/terraform/environments/cloud-dev
   terraform init -backend-config=backend.hcl
   terraform plan -out=cloud-dev.tfplan
   # Inspect every resource and IAM statement before applying:
   terraform apply cloud-dev.tfplan
   ```
3. **Wire outputs into local `.env` (never committed):**
   - `KMS_KEY_ID` <- `kms_signing_key_arn`
   - `S3_EVIDENCE_BUCKET` <- `evidence_bucket_name`
   - `S3_EVIDENCE_PREFIX` <- `evidence_prefix`
   - Assume `runtime_role_arn` for a short-lived session (max 1 hour) and set `AWS_ENABLED=true` with only the approved adapter flags.

## 5. Scoped Teardown and Residual Reconciliation

1. **Disable runtime flags first:** Set `AWS_ENABLED=false`, `KMS_ENABLED=false`, `S3_ENABLED=false`, `BEDROCK_ENABLED=false`, `SQS_ENABLED=false` and revoke temporary role sessions.
2. **Archive public verification material:** Export and archive the KMS `ML_DSA_65` public key (`kms:GetPublicKey`) and trusted key metadata before scheduling key deletion so historical signed evidence manifests remain verifiable offline.
3. **Empty versioned S3 evidence objects** (if approved for disposal) and run scoped destroy:
   ```bash
   cd infra/terraform/environments/cloud-dev
   terraform plan -destroy -out=destroy.tfplan
   # Review destroy.tfplan; KMS key enters waiting period (deletion_window_in_days):
   terraform apply destroy.tfplan
   ```
4. **Preserve state bucket** until all residual checks pass:
   - Verify no remaining S3 objects/versions or incomplete multipart uploads in evidence bucket.
   - Verify KMS key is in `PendingDeletion` (with public key archived) or intentionally retained.
   - Verify CloudWatch log groups, optional SQS queues, and AWS Cost Explorer show zero unexpected recurring charges.
