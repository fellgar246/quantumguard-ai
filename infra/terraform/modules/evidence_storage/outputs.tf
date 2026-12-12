output "bucket_name" {
  description = "Private evidence S3 bucket name."
  value       = aws_s3_bucket.evidence.id
}

output "bucket_arn" {
  description = "Private evidence S3 bucket ARN."
  value       = aws_s3_bucket.evidence.arn
}

output "evidence_prefix" {
  description = "Scoped evidence object prefix."
  value       = var.evidence_prefix
}
