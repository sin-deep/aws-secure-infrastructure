variable "environment" {
  description = "Environment name. Used in resource names and tags."
  type        = string
  default     = "prod"

  validation {
    condition     = contains(["dev", "prod"], var.environment)
    error_message = "environment must be dev or prod."
  }
}

variable "region" {
  description = "AWS region for this environment."
  type        = string
  default     = "eu-west-1"
}

variable "account_id" {
  description = "Target AWS account ID. The provider refuses to act on any other account."
  type        = string
}

variable "vpc_cidr" {
  description = "VPC CIDR block (/16)."
  type        = string
  default     = "10.50.0.0/16"
}

variable "nat_strategy" {
  description = "per_az or shared. Prod uses per_az so one AZ failure does not cut egress."
  type        = string
  default     = "per_az"
}

variable "flow_log_retention_days" {
  description = "Retention for VPC flow logs."
  type        = number
  default     = 365
}

variable "certificate_arn" {
  description = "ACM certificate ARN for the ALB HTTPS listener."
  type        = string
}

variable "ami_id" {
  description = "Hardened AMI ID for the application instances."
  type        = string
}

variable "instance_type" {
  description = "Instance type for the application Auto Scaling group."
  type        = string
  default     = "t3.micro"
}

variable "min_size" {
  description = "Minimum application instances."
  type        = number
  default     = 2
}

variable "desired_capacity" {
  description = "Desired application instances."
  type        = number
  default     = 2
}

variable "max_size" {
  description = "Maximum application instances."
  type        = number
  default     = 4
}

variable "multi_az" {
  description = "Database Multi-AZ. On in prod."
  type        = bool
  default     = true
}

variable "deletion_protection" {
  description = "Deletion protection for the database and the ALB. On in prod."
  type        = bool
  default     = true
}

variable "break_glass_principal_arns" {
  description = "Principals allowed to assume the MFA-protected break-glass role."
  type        = list(string)
}

variable "auditor_principal_arns" {
  description = "Principals allowed to assume the read-only auditor role."
  type        = list(string)
}

variable "kms_admin_role_arns" {
  description = "Roles allowed to administer the KMS keys (not to use them)."
  type        = list(string)
  default     = []
}

variable "kms_deletion_window_days" {
  description = "KMS key deletion waiting period."
  type        = number
  default     = 30
}

variable "tags" {
  description = "Extra tags merged into every resource."
  type        = map(string)
  default     = {}
}
