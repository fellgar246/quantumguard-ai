variable "enable_sqs" {
  description = "Opt-in flag to provision an encrypted SQS queue and DLQ for job IDs only."
  type        = bool
  default     = false
}

variable "environment" {
  description = "Environment label."
  type        = string
}

variable "kms_master_key_id" {
  description = "KMS key ID or alias used for SQS server-side encryption."
  type        = string
  default     = "alias/aws/sqs"
}
