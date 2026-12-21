output "alb_dns_name" {
  description = "DNS name of the public ALB."
  value       = aws_lb.this.dns_name
}

output "alb_arn" {
  description = "ARN of the public ALB."
  value       = aws_lb.this.arn
}

output "alb_log_bucket_name" {
  description = "Bucket that stores ALB access logs."
  value       = aws_s3_bucket.alb_logs.id
}

output "web_acl_arn" {
  description = "ARN of the WAFv2 web ACL attached to the ALB."
  value       = aws_wafv2_web_acl.this.arn
}

output "app_security_group_id" {
  description = "Security group of the application instances."
  value       = aws_security_group.app.id
}

output "db_security_group_id" {
  description = "Security group of the database."
  value       = aws_security_group.db.id
}

output "db_endpoint" {
  description = "Database endpoint address (private)."
  value       = aws_db_instance.this.address
}

output "db_master_secret_arn" {
  description = "Secrets Manager ARN of the RDS-managed master password."
  value       = aws_db_instance.this.master_user_secret[0].secret_arn
}

output "asg_name" {
  description = "Name of the application Auto Scaling group."
  value       = aws_autoscaling_group.app.name
}
