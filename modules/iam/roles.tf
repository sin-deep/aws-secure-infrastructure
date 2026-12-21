# Break-glass role. Requires MFA used within the last hour, and a session of at most one hour.
data "aws_iam_policy_document" "break_glass_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = var.break_glass_principal_arns
    }

    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }

    condition {
      test     = "NumericLessThan"
      variable = "aws:MultiFactorAuthAge"
      values   = ["3600"]
    }
  }
}

resource "aws_iam_role" "break_glass" {
  name                 = "${var.name_prefix}-break-glass"
  description          = "Emergency recovery role. MFA required, one hour maximum session."
  assume_role_policy   = data.aws_iam_policy_document.break_glass_assume.json
  max_session_duration = 3600
  permissions_boundary = aws_iam_policy.permissions_boundary.arn

  tags = local.common_tags
}

data "aws_iam_policy_document" "break_glass_recovery" {
  statement {
    sid = "RecoveryActions"
    actions = [
      "ec2:StartInstances",
      "ec2:StopInstances",
      "ec2:RebootInstances",
      "rds:RebootDBInstance",
      "autoscaling:SetDesiredCapacity",
      "logs:GetLogEvents",
      "cloudtrail:LookupEvents",
      "iam:GetAccountSummary",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "ReadTheAppSecretOnly"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [var.app_secret_arn]
  }
}

resource "aws_iam_role_policy" "break_glass" {
  name   = "recovery"
  role   = aws_iam_role.break_glass.id
  policy = data.aws_iam_policy_document.break_glass_recovery.json
}

# Read-only auditor role. Uses AWS managed read-only policies only.
data "aws_iam_policy_document" "auditor_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = var.auditor_principal_arns
    }
  }
}

resource "aws_iam_role" "auditor" {
  name                 = "${var.name_prefix}-auditor"
  description          = "Read-only access for security audits."
  assume_role_policy   = data.aws_iam_policy_document.auditor_assume.json
  max_session_duration = 3600
  permissions_boundary = aws_iam_policy.permissions_boundary.arn

  tags = local.common_tags
}

resource "aws_iam_role_policy_attachment" "auditor_security_audit" {
  role       = aws_iam_role.auditor.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

resource "aws_iam_role_policy_attachment" "auditor_view_only" {
  role       = aws_iam_role.auditor.name
  policy_arn = "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"
}

# Least-privilege example for the application instances. Each statement names one resource.
data "aws_iam_policy_document" "app_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "app_task" {
  name                 = "${var.name_prefix}-app-task"
  description          = "Least-privilege role for the application instances."
  assume_role_policy   = data.aws_iam_policy_document.app_assume.json
  permissions_boundary = aws_iam_policy.permissions_boundary.arn

  tags = local.common_tags
}

data "aws_iam_policy_document" "app_task" {
  statement {
    sid       = "ReadOneAppSecret"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [var.app_secret_arn]
  }

  statement {
    sid       = "DecryptThroughSecretsManagerOnly"
    actions   = ["kms:Decrypt"]
    resources = [var.app_kms_key_arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${var.region}.amazonaws.com"]
    }
  }

  statement {
    sid       = "WriteOwnLogGroupOnly"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${var.app_log_group_arn}:*"]
  }
}

resource "aws_iam_role_policy" "app_task" {
  name   = "app-task-scoped"
  role   = aws_iam_role.app_task.id
  policy = data.aws_iam_policy_document.app_task.json
}

resource "aws_iam_instance_profile" "app" {
  name = "${var.name_prefix}-app"
  role = aws_iam_role.app_task.name

  tags = local.common_tags
}
