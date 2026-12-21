# WAF request logs go to CloudWatch Logs. AWS requires the log group name to start with aws-waf-logs-.
# The group is encrypted with the CloudWatch Logs KMS key from the kms module.
resource "aws_cloudwatch_log_group" "waf" {
  name              = "aws-waf-logs-${var.name_prefix}"
  retention_in_days = 365
  kms_key_id        = var.logs_kms_key_arn

  tags = local.common_tags
}

resource "aws_wafv2_web_acl_logging_configuration" "this" {
  resource_arn            = aws_wafv2_web_acl.this.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]
}
