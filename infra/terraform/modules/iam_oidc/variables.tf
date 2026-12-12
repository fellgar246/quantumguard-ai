variable "environment" {
  description = "Environment label."
  type        = string
}

variable "operator_principal_arn" {
  description = "Authorized operator IAM role or user ARN allowed to assume the short-lived runtime role."
  type        = string
}

variable "evidence_bucket_arn" {
  description = "ARN of the private evidence S3 bucket."
  type        = string
}

variable "evidence_prefix" {
  description = "Scoped object prefix inside the evidence bucket."
  type        = string
  default     = "evidence"
}

variable "kms_key_arn" {
  description = "ARN of the dedicated ML-DSA-65 KMS signing key."
  type        = string
}

variable "enable_bedrock" {
  description = "Opt-in flag to allow bedrock:InvokeModel on explicitly pinned model ARNs."
  type        = bool
  default     = false
}

variable "bedrock_model_arns" {
  description = "Explicit Bedrock model ARNs permitted when enable_bedrock is true."
  type        = list(string)
  default     = []
}

variable "sqs_queue_arn" {
  description = "Optional SQS queue ARN when SQS is enabled."
  type        = string
  default     = null
}

variable "github_oidc_provider_arn" {
  description = "Optional existing GitHub Actions OIDC provider ARN for read-only plan verification."
  type        = string
  default     = null
}

variable "github_repository" {
  description = "GitHub repository in owner/name format permitted for OIDC plan-only role."
  type        = string
  default     = "owner/quantumguard-ai"
}
