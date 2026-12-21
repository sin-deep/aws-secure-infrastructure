output "trail_bucket_name" {
  description = "Bucket that receives CloudTrail and AWS Config logs."
  value       = aws_s3_bucket.trail.id
}

output "trail_bucket_arn" {
  description = "ARN of the CloudTrail and Config log bucket."
  value       = aws_s3_bucket.trail.arn
}

output "cloudtrail_arn" {
  description = "ARN of the multi-region CloudTrail trail."
  value       = aws_cloudtrail.this.arn
}

output "guardduty_detector_id" {
  description = "GuardDuty detector ID."
  value       = aws_guardduty_detector.this.id
}

output "config_recorder_name" {
  description = "AWS Config configuration recorder name."
  value       = aws_config_configuration_recorder.this.name
}

output "config_rule_names" {
  description = "Names of the AWS managed Config rules."
  value       = [for r in aws_config_config_rule.managed : r.name]
}
