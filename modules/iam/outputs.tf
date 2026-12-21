output "permissions_boundary_arn" {
  description = "ARN of the permissions boundary policy. Pass it to every module that creates a role."
  value       = aws_iam_policy.permissions_boundary.arn
}

output "break_glass_role_arn" {
  description = "ARN of the break-glass role."
  value       = aws_iam_role.break_glass.arn
}

output "auditor_role_arn" {
  description = "ARN of the read-only auditor role."
  value       = aws_iam_role.auditor.arn
}

output "app_task_role_arn" {
  description = "ARN of the least-privilege application role."
  value       = aws_iam_role.app_task.arn
}

output "app_instance_profile_name" {
  description = "Instance profile name for the application Auto Scaling group."
  value       = aws_iam_instance_profile.app.name
}
