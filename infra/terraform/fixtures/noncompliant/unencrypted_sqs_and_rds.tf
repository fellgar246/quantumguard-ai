# Deliberately noncompliant fixture for AC-B28-01 negative policy testing.
# Violates: forbidden always-on RDS instance, unencrypted SQS without DLQ or long polling.

resource "aws_db_instance" "disallowed_rds" {
  identifier        = "quantumguard-noncompliant-db"
  engine            = "postgres"
  instance_class    = "db.t4g.micro"
  allocated_storage = 20
}

resource "aws_sqs_queue" "unencrypted_jobs" {
  name = "quantumguard-noncompliant-jobs"
}
