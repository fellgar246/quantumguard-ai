variable "aws_region" {
  description = "AWS region for the isolated Terraform remote state bucket."
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment label (cloud-dev or cloud-demo)."
  type        = string
  default     = "cloud-dev"

  validation {
    condition     = contains(["cloud-dev", "cloud-demo"], var.environment)
    error_message = "Environment must be cloud-dev or cloud-demo."
  }
}

variable "state_bucket_name" {
  description = "Globally unique name for the private Terraform state bucket."
  type        = string
}

variable "expiration_date" {
  description = "ISO-8601 review or teardown target date tag for operator reconciliation."
  type        = string
  default     = "2026-12-31"
}

variable "noncurrent_retention_days" {
  description = "Days to retain noncurrent Terraform state versions before expiration."
  type        = number
  default     = 30

  validation {
    condition     = var.noncurrent_retention_days >= 7 && var.noncurrent_retention_days <= 90
    error_message = "Noncurrent state retention must be between 7 and 90 days."
  }
}
