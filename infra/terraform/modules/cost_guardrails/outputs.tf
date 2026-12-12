output "budget_name" {
  description = "AWS Budgets monthly budget name."
  value       = aws_budgets_budget.monthly_cloud_dev.name
}

output "audit_log_group_name" {
  description = "Short-retention CloudWatch log group name."
  value       = aws_cloudwatch_log_group.cloud_dev_audit.name
}
