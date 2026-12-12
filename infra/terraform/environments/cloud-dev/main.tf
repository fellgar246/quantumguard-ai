# Minimal opt-in cloud-dev infrastructure for QuantumGuard AI.
# Intentionally provisions zero always-on compute, network (NAT/ALB), RDS or OpenSearch stacks.

module "evidence_storage" {
  source = "../../modules/evidence_storage"

  bucket_name     = var.evidence_bucket_name
  evidence_prefix = var.evidence_prefix
}

module "optional_sqs" {
  source = "../../modules/optional_sqs"

  enable_sqs  = var.enable_sqs
  environment = var.environment
}

module "kms_signing" {
  source = "../../modules/kms_signing"

  environment           = var.environment
  admin_principal_arn   = var.admin_principal_arn
  runtime_principal_arn = module.iam_oidc.runtime_role_arn
}

module "iam_oidc" {
  source = "../../modules/iam_oidc"

  environment              = var.environment
  operator_principal_arn   = var.operator_principal_arn
  evidence_bucket_arn      = module.evidence_storage.bucket_arn
  evidence_prefix          = module.evidence_storage.evidence_prefix
  kms_key_arn              = module.kms_signing.key_arn
  enable_bedrock           = var.enable_bedrock
  bedrock_model_arns       = var.bedrock_model_arns
  sqs_queue_arn            = module.optional_sqs.queue_arn
  github_oidc_provider_arn = var.github_oidc_provider_arn
  github_repository        = var.github_repository
}

module "cost_guardrails" {
  source = "../../modules/cost_guardrails"

  environment        = var.environment
  monthly_budget_usd = var.monthly_budget_usd
  alert_emails       = var.alert_emails
  log_retention_days = var.log_retention_days
}
