output "key_arn" {
  description = "ARN of the dedicated ML-DSA-65 KMS signing key."
  value       = aws_kms_key.evidence_signing.arn
}

output "key_id" {
  description = "Key ID of the dedicated ML-DSA-65 KMS signing key."
  value       = aws_kms_key.evidence_signing.key_id
}

output "alias_name" {
  description = "KMS alias for operator reference."
  value       = aws_kms_alias.evidence_signing.name
}
