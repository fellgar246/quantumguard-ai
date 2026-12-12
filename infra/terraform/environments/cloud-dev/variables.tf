variable "aws_region" {
  description = "AWS region validated during operator preflight (proposed default us-east-1)."
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment label."
  type        = string
  default     = "cloud-dev"

  validation {
    condition     = contains(["cloud-dev", "cloud-demo"], var.environment)
    error_message = "Environment must be cloud-dev or cloud-demo."
  }
}

variable "expiration_date" {
  description = "ISO-8601 expiration tag used during teardown reconciliation."
  type        = string
  default     = "2026-12-31"
}

variable "evidence_bucket_name" {
  description = "Globally unique private S3 bucket name for signed evidence bundles."
  type        = string
}

variable "evidence_prefix" {
  description = "Scoped object prefix inside the evidence bucket."
  type        = string
  default     = "evidence"
}

variable "admin_principal_arn" {
  description = "Authorized IAM principal ARN for separate KMS key administration."
  type        = string
}

variable "operator_principal_arn" {
  description = "Authorized IAM principal ARN allowed to assume the temporary runtime role."
  type        = string
}

variable "enable_bedrock" {
  description = "Opt-in flag to grant bedrock:InvokeModel on pinned model ARNs only."
  type        = bool
  default     = false
}

variable "bedrock_model_arns" {
  description = "Pinned Bedrock model ARNs when enable_bedrock is true."
  type        = list(string)
  default     = []
}

variable "enable_sqs" {
  description = "Opt-in flag to provision encrypted SQS + DLQ for job IDs only."
  type        = bool
  default     = false
}

variable "github_oidc_provider_arn" {
  description = "Optional existing GitHub OIDC provider ARN for read-only CI plan verification."
  type        = string
  default     = null
}

variable "github_repository" {
  description = "GitHub repository in owner/name format for OIDC plan-only trust."
  type        = string
  default     = "owner/quantumguard-ai"
}

variable "monthly_budget_usd" {
  description = "Monthly AWS budget alert cap in USD (5 to 15 USD cloud-dev planning target)."
  type        = number
  default     = 10
}

variable "alert_emails" {
  description = "Operator emails notified at 50%, 80% and 100% of monthly budget."
  type        = list(string)
}

variable "log_retention_days" {
  description = "Short CloudWatch log retention in days."
  type        = number
  default     = 14
}
