resource "aws_guardduty_detector" "this" {
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"

  tags = merge(local.common_tags, { Name = "${var.name_prefix}-guardduty" })
}

data "aws_iam_policy_document" "config_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "config" {
  name                 = "${var.name_prefix}-config-recorder"
  assume_role_policy   = data.aws_iam_policy_document.config_assume.json
  permissions_boundary = var.permissions_boundary_arn

  tags = local.common_tags
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_config_configuration_recorder" "this" {
  name     = "${var.name_prefix}-recorder"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "this" {
  name           = "${var.name_prefix}-channel"
  s3_bucket_name = aws_s3_bucket.trail.id
  s3_key_prefix  = "config"

  depends_on = [aws_config_configuration_recorder.this, aws_s3_bucket_policy.trail]
}

resource "aws_config_configuration_recorder_status" "this" {
  name       = aws_config_configuration_recorder.this.name
  is_enabled = true

  depends_on = [aws_config_delivery_channel.this]
}

locals {
  # Ten AWS managed Config rules. Keys become part of each rule name.
  config_managed_rules = {
    s3-public-read-prohibited  = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
    s3-public-write-prohibited = "S3_BUCKET_PUBLIC_WRITE_PROHIBITED"
    ebs-encrypted-volumes      = "ENCRYPTED_VOLUMES"
    rds-storage-encrypted      = "RDS_STORAGE_ENCRYPTED"
    rds-instance-public-access = "RDS_INSTANCE_PUBLIC_ACCESS_CHECK"
    vpc-flow-logs-enabled      = "VPC_FLOW_LOGS_ENABLED"
    iam-password-policy        = "IAM_PASSWORD_POLICY"
    cloudtrail-enabled         = "CLOUD_TRAIL_ENABLED"
    root-account-mfa-enabled   = "ROOT_ACCOUNT_MFA_ENABLED"
    restricted-ssh             = "INCOMING_SSH_DISABLED"
  }
}

resource "aws_config_config_rule" "managed" {
  for_each = local.config_managed_rules

  name = "${var.name_prefix}-${each.key}"

  source {
    owner             = "AWS"
    source_identifier = each.value
  }

  depends_on = [aws_config_configuration_recorder_status.this]

  tags = local.common_tags
}
