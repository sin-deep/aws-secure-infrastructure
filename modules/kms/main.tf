locals {
  # Actions a key administrator may perform. Listed explicitly, not as kms:*.
  key_admin_actions = [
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

  account_root = "arn:aws:iam::${var.account_id}:root"
  common_tags  = merge(var.tags, { Module = "kms" })
}

# Account root keeps control of the key policy. IAM policies then grant use.
data "aws_iam_policy_document" "root_admin" {
  statement {
    sid       = "AccountRootKeyAdministration"
    actions   = local.key_admin_actions
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = [local.account_root]
    }
  }

  dynamic "statement" {
    for_each = length(var.admin_role_arns) > 0 ? [1] : []
    content {
      sid       = "NamedKeyAdministrators"
      actions   = local.key_admin_actions
      resources = ["*"]

      principals {
        type        = "AWS"
        identifiers = var.admin_role_arns
      }
    }
  }
}

# CloudWatch Logs: only log groups in this account and region.
data "aws_iam_policy_document" "logs" {
  statement {
    sid = "CloudWatchLogsUse"
    actions = [
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:DescribeKey",
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:aws:logs:${var.region}:${var.account_id}:log-group:*"]
    }
  }
}

# S3 (CloudTrail and AWS Config write through these grants). Scoped to this account.
data "aws_iam_policy_document" "s3" {
  statement {
    sid = "TrailAndConfigEncryptForLogs"
    actions = [
      "kms:GenerateDataKey*",
      "kms:Decrypt",
      "kms:DescribeKey",
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com", "config.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

# RDS and Secrets Manager, used only through those services in this region.
data "aws_iam_policy_document" "rds" {
  statement {
    sid = "RdsUseThroughService"
    actions = [
      "kms:CreateGrant",
      "kms:Decrypt",
      "kms:DescribeKey",
      "kms:GenerateDataKeyWithoutPlaintext",
      "kms:ReEncrypt*",
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["rds.amazonaws.com", "secretsmanager.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values = [
        "rds.${var.region}.amazonaws.com",
        "secretsmanager.${var.region}.amazonaws.com",
      ]
    }

    condition {
      test     = "StringEquals"
      variable = "kms:CallerAccount"
      values   = [var.account_id]
    }
  }
}

# EBS volumes launched by Auto Scaling. Only EC2 in this region, only this account.
data "aws_iam_policy_document" "ebs" {
  statement {
    sid = "EbsUseThroughEc2"
    actions = [
      "kms:CreateGrant",
      "kms:Decrypt",
      "kms:DescribeKey",
      "kms:GenerateDataKeyWithoutPlaintext",
      "kms:ReEncrypt*",
    ]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = [local.account_root]
    }

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["ec2.${var.region}.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "kms:CallerAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_kms_key" "logs" {
  description             = "${var.name_prefix} CloudWatch Logs"
  enable_key_rotation     = true
  deletion_window_in_days = var.deletion_window_days
  policy                  = data.aws_iam_policy_document.logs_combined.json
  tags                    = merge(local.common_tags, { Purpose = "logs" })
}

data "aws_iam_policy_document" "logs_combined" {
  source_policy_documents = [data.aws_iam_policy_document.root_admin.json, data.aws_iam_policy_document.logs.json]
}

resource "aws_kms_key" "s3" {
  description             = "${var.name_prefix} S3 log buckets"
  enable_key_rotation     = true
  deletion_window_in_days = var.deletion_window_days
  policy                  = data.aws_iam_policy_document.s3_combined.json
  tags                    = merge(local.common_tags, { Purpose = "s3" })
}

data "aws_iam_policy_document" "s3_combined" {
  source_policy_documents = [data.aws_iam_policy_document.root_admin.json, data.aws_iam_policy_document.s3.json]
}

resource "aws_kms_key" "rds" {
  description             = "${var.name_prefix} RDS and Secrets Manager"
  enable_key_rotation     = true
  deletion_window_in_days = var.deletion_window_days
  policy                  = data.aws_iam_policy_document.rds_combined.json
  tags                    = merge(local.common_tags, { Purpose = "rds" })
}

data "aws_iam_policy_document" "rds_combined" {
  source_policy_documents = [data.aws_iam_policy_document.root_admin.json, data.aws_iam_policy_document.rds.json]
}

resource "aws_kms_key" "ebs" {
  description             = "${var.name_prefix} EBS volumes"
  enable_key_rotation     = true
  deletion_window_in_days = var.deletion_window_days
  policy                  = data.aws_iam_policy_document.ebs_combined.json
  tags                    = merge(local.common_tags, { Purpose = "ebs" })
}

data "aws_iam_policy_document" "ebs_combined" {
  source_policy_documents = [data.aws_iam_policy_document.root_admin.json, data.aws_iam_policy_document.ebs.json]
}

resource "aws_kms_alias" "logs" {
  name          = "alias/${var.name_prefix}-logs"
  target_key_id = aws_kms_key.logs.key_id
}

resource "aws_kms_alias" "s3" {
  name          = "alias/${var.name_prefix}-s3"
  target_key_id = aws_kms_key.s3.key_id
}

resource "aws_kms_alias" "rds" {
  name          = "alias/${var.name_prefix}-rds"
  target_key_id = aws_kms_key.rds.key_id
}

resource "aws_kms_alias" "ebs" {
  name          = "alias/${var.name_prefix}-ebs"
  target_key_id = aws_kms_key.ebs.key_id
}
