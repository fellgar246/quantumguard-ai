variable "environment" {
  description = "Environment identifier for key alias and description."
  type        = string
}

variable "admin_principal_arn" {
  description = "IAM role or account root ARN authorized to administer the KMS key separately from runtime signing."
  type        = string
}

variable "runtime_principal_arn" {
  description = "Scoped runtime IAM role ARN granted least-privilege GetPublicKey, Sign and Verify."
  type        = string
}

variable "deletion_window_in_days" {
  description = "Waiting period before scheduled KMS key deletion (archive public verification key first)."
  type        = number
  default     = 14

  validation {
    condition     = var.deletion_window_in_days >= 7 && var.deletion_window_in_days <= 30
    error_message = "KMS deletion window must be between 7 and 30 days."
  }
}
