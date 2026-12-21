output "vpc_id" {
  description = "VPC ID."
  value       = module.network.vpc_id
}

output "alb_dns_name" {
  description = "Public DNS name of the ALB (HTTPS only)."
  value       = module.app_platform.alb_dns_name
}

output "trail_bucket_name" {
  description = "Bucket that stores CloudTrail and Config logs."
  value       = module.security_baseline.trail_bucket_name
}

output "break_glass_role_arn" {
  description = "Break-glass role ARN (MFA required)."
  value       = module.iam.break_glass_role_arn
}

output "auditor_role_arn" {
  description = "Read-only auditor role ARN."
  value       = module.iam.auditor_role_arn
}

output "db_master_secret_arn" {
  description = "Secrets Manager ARN of the database master password (value is never output)."
  value       = module.app_platform.db_master_secret_arn
  sensitive   = false
}
