output "runtime_role_arn" {
  description = "Least-privilege temporary runtime role ARN."
  value       = aws_iam_role.runtime.arn
}

output "ci_plan_role_arn" {
  description = "Optional read-only GitHub OIDC plan role ARN (null when OIDC is not configured)."
  value       = var.github_oidc_provider_arn != null ? aws_iam_role.ci_plan_only[0].arn : null
}
