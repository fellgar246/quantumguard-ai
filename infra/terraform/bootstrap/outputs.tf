output "state_bucket_name" {
  description = "Private Terraform state bucket name."
  value       = aws_s3_bucket.terraform_state.id
}

output "state_bucket_arn" {
  description = "Private Terraform state bucket ARN."
  value       = aws_s3_bucket.terraform_state.arn
}
