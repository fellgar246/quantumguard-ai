output "evidence_bucket_name" {
  description = "Private S3 bucket name for S3_EVIDENCE_BUCKET."
  value       = module.evidence_storage.bucket_name
}

output "evidence_prefix" {
  description = "Scoped S3 prefix for S3_EVIDENCE_PREFIX."
  value       = module.evidence_storage.evidence_prefix
}

output "kms_signing_key_arn" {
  description = "Dedicated ML-DSA-65 KMS key ARN for KMS_KEY_ID."
  value       = module.kms_signing.key_arn
}

output "runtime_role_arn" {
  description = "Least-privilege temporary runtime role ARN to assume for approved smoke runs."
  value       = module.iam_oidc.runtime_role_arn
}

output "ci_plan_role_arn" {
  description = "Optional read-only GitHub OIDC plan role ARN."
  value       = module.iam_oidc.ci_plan_role_arn
}

output "optional_sqs_queue_arn" {
  description = "Optional SQS queue ARN (null when enable_sqs is false)."
  value       = module.optional_sqs.queue_arn
}

output "monthly_budget_name" {
  description = "AWS Budgets monthly budget name."
  value       = module.cost_guardrails.budget_name
}
