output "logs_key_arn" {
  description = "ARN of the CloudWatch Logs key."
  value       = aws_kms_key.logs.arn
}

output "s3_key_arn" {
  description = "ARN of the S3 log bucket key."
  value       = aws_kms_key.s3.arn
}

output "rds_key_arn" {
  description = "ARN of the RDS and Secrets Manager key."
  value       = aws_kms_key.rds.arn
}

output "ebs_key_arn" {
  description = "ARN of the EBS volume key."
  value       = aws_kms_key.ebs.arn
}
