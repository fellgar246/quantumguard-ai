# Dedicated asymmetric ML-DSA-65 KMS key for B24 signed evidence manifests.
# Key deletion is intentionally governed separately via deletion_window_in_days and admin_principal_arn.

data "aws_iam_policy_document" "signing_key" {
  statement {
    sid    = "KeyAdministration"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = [var.admin_principal_arn]
    }

    actions = [
      "kms:Create*",
      "kms:Describe*",
      "kms:Enable*",
      "kms:List*",
      "kms:Put*",
      "kms:Update*",
      "kms:Revoke*",
      "kms:Disable*",
      "kms:Get*",
      "kms:Delete*",
      "kms:TagResource",
      "kms:UntagResource",
      "kms:ScheduleKeyDeletion",
      "kms:CancelKeyDeletion",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "RuntimeLeastPrivilegeSigning"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = [var.runtime_principal_arn]
    }

    actions = [
      "kms:GetPublicKey",
      "kms:Sign",
      "kms:Verify",
    ]
    resources = ["*"]
  }
}

resource "aws_kms_key" "evidence_signing" {
  description              = "QuantumGuard AI ${var.environment} ML-DSA-65 evidence signing key"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ML_DSA_65"
  deletion_window_in_days  = var.deletion_window_in_days
  policy                   = data.aws_iam_policy_document.signing_key.json
}

resource "aws_kms_alias" "evidence_signing" {
  name          = "alias/quantumguard-${var.environment}-evidence-mldsa65"
  target_key_id = aws_kms_key.evidence_signing.key_id
}
