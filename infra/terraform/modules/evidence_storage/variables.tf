variable "bucket_name" {
  description = "Globally unique private S3 bucket name for signed evidence bundles."
  type        = string
}

variable "evidence_prefix" {
  description = "Application key prefix inside the evidence bucket."
  type        = string
  default     = "evidence"

  validation {
    condition     = can(regex("^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$", var.evidence_prefix))
    error_message = "Evidence prefix must match the API S3EvidenceSettings prefix pattern."
  }
}

variable "sse_kms_key_arn" {
  description = "Optional KMS key ARN for SSE-KMS; falls back to AES256 when null."
  type        = string
  default     = null
}

variable "retention_days" {
  description = "Days before signed evidence objects expire under lifecycle policy."
  type        = number
  default     = 90

  validation {
    condition     = var.retention_days >= 1 && var.retention_days <= 365
    error_message = "Evidence retention must be between 1 and 365 days."
  }
}
