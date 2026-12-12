output "queue_arn" {
  description = "ARN of the optional SQS job queue (null when disabled)."
  value       = var.enable_sqs ? aws_sqs_queue.jobs[0].arn : null
}

output "dlq_arn" {
  description = "ARN of the optional SQS dead-letter queue (null when disabled)."
  value       = var.enable_sqs ? aws_sqs_queue.jobs_dlq[0].arn : null
}
