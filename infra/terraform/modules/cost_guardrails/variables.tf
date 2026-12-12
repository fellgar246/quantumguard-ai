variable "environment" {
  description = "Environment label."
  type        = string
}

variable "monthly_budget_usd" {
  description = "Monthly AWS budget limit in USD (cloud-dev planning target is 5 to 15 USD)."
  type        = number
  default     = 10

  validation {
    condition     = var.monthly_budget_usd >= 5 && var.monthly_budget_usd <= 15
    error_message = "Monthly cloud-dev budget must stay within the 5 to 15 USD planning target."
  }
}

variable "alert_emails" {
  description = "Operator email addresses notified at 50%, 80% and 100% of monthly budget."
  type        = list(string)
}

variable "log_retention_days" {
  description = "Short CloudWatch log retention period in days."
  type        = number
  default     = 14

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30], var.log_retention_days)
    error_message = "Log retention must be a short CloudWatch interval (1 to 30 days)."
  }
}
