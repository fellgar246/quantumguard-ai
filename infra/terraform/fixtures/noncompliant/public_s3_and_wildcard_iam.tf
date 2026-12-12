# Deliberately noncompliant fixture for AC-B28-01 negative policy testing.
# Violates: forbidden always-on NAT gateway, missing S3 public access block / encryption, wildcard IAM.

resource "aws_nat_gateway" "disallowed_default" {
  allocation_id = "eipalloc-00000000"
  subnet_id     = "subnet-00000000"
}

resource "aws_s3_bucket" "public_evidence" {
  bucket = "quantumguard-noncompliant-public"
}

resource "aws_iam_role_policy" "overprivileged_runtime" {
  name = "noncompliant-wildcard"
  role = "quantumguard-runtime"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "s3:*"
        Resource = "*"
      }
    ]
  })
}
