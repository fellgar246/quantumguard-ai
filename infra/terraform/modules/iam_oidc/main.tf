# Least-privilege temporary runtime role and optional read-only GitHub OIDC plan role.
# No long-lived IAM access keys and no automatic apply permissions.

data "aws_iam_policy_document" "runtime_assume" {
  statement {
    sid     = "AuthorizedOperatorAssume"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [var.operator_principal_arn]
    }
  }
}

resource "aws_iam_role" "runtime" {
  name                 = "quantumguard-${var.environment}-runtime"
  assume_role_policy   = data.aws_iam_policy_document.runtime_assume.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "runtime_permissions" {
  statement {
    sid    = "EvidenceBucketPrefixReadWrite"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
    ]
    resources = [
      "${var.evidence_bucket_arn}/${var.evidence_prefix}/*",
    ]
  }

  statement {
    sid    = "KmsEvidenceSignVerify"
    effect = "Allow"
    actions = [
      "kms:GetPublicKey",
      "kms:Sign",
      "kms:Verify",
    ]
    resources = [
      var.kms_key_arn,
    ]
  }

  dynamic "statement" {
    for_each = var.enable_bedrock && length(var.bedrock_model_arns) > 0 ? [1] : []
    content {
      sid    = "BedrockPinnedModelInvoke"
      effect = "Allow"
      actions = [
        "bedrock:InvokeModel",
      ]
      resources = var.bedrock_model_arns
    }
  }

  dynamic "statement" {
    for_each = var.sqs_queue_arn != null ? [1] : []
    content {
      sid    = "OptionalSqsJobIds"
      effect = "Allow"
      actions = [
        "sqs:DeleteMessage",
        "sqs:GetQueueAttributes",
        "sqs:ReceiveMessage",
        "sqs:SendMessage",
      ]
      resources = [var.sqs_queue_arn]
    }
  }
}

resource "aws_iam_role_policy" "runtime" {
  name   = "quantumguard-${var.environment}-runtime-policy"
  role   = aws_iam_role.runtime.id
  policy = data.aws_iam_policy_document.runtime_permissions.json
}

data "aws_iam_policy_document" "github_oidc_assume" {
  count = var.github_oidc_provider_arn != null ? 1 : 0

  statement {
    sid     = "GitHubActionsOidcPlanOnly"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [var.github_oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repository}:ref:refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "ci_plan_only" {
  count = var.github_oidc_provider_arn != null ? 1 : 0

  name                 = "quantumguard-${var.environment}-ci-plan-readonly"
  assume_role_policy   = data.aws_iam_policy_document.github_oidc_assume[0].json
  max_session_duration = 3600
}
