output "vpc_id" {
  description = "VPC ID."
  value       = aws_vpc.this.id
}

output "public_subnet_ids" {
  description = "Public subnet IDs, one per AZ. Hosts the ALB and NAT gateways only."
  value       = aws_subnet.public[*].id
}

output "app_subnet_ids" {
  description = "Private application subnet IDs, one per AZ."
  value       = aws_subnet.app[*].id
}

output "data_subnet_ids" {
  description = "Isolated data subnet IDs, one per AZ. No route to the internet."
  value       = aws_subnet.data[*].id
}

output "app_cidrs" {
  description = "CIDR blocks of the application subnets."
  value       = local.app_cidrs
}

output "data_cidrs" {
  description = "CIDR blocks of the data subnets."
  value       = local.data_cidrs
}

output "default_security_group_id" {
  description = "ID of the VPC default security group, which has zero rules."
  value       = aws_default_security_group.locked.id
}

output "data_nacl_id" {
  description = "Network ACL attached to the data subnets."
  value       = aws_network_acl.data.id
}

output "flow_log_group_name" {
  description = "CloudWatch log group that receives VPC flow logs."
  value       = aws_cloudwatch_log_group.flow.name
}
