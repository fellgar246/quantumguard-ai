# Optional encrypted SQS queue with DLQ and long polling.
# Carries job IDs only; PostgreSQL remains the state authority.

resource "aws_sqs_queue" "jobs_dlq" {
  count = var.enable_sqs ? 1 : 0

  name                       = "quantumguard-${var.environment}-jobs-dlq"
  kms_master_key_id          = var.kms_master_key_id
  message_retention_seconds  = 604800
  receive_wait_time_seconds  = 20
  visibility_timeout_seconds = 60
}

resource "aws_sqs_queue" "jobs" {
  count = var.enable_sqs ? 1 : 0

  name                       = "quantumguard-${var.environment}-jobs"
  kms_master_key_id          = var.kms_master_key_id
  message_retention_seconds  = 86400
  receive_wait_time_seconds  = 20
  visibility_timeout_seconds = 60

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.jobs_dlq[0].arn
    maxReceiveCount     = 3
  })
}
