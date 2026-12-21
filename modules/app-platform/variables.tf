variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
}

variable "account_id" {
  description = "AWS account ID. Used in the ALB log bucket policy."
  type        = string
}

variable "vpc_id" {
  description = "VPC ID from the network module."
  type        = string
}

variable "public_subnet_ids" {
  description = "Public subnets for the ALB."
  type        = list(string)
}

variable "app_subnet_ids" {
  description = "Private application subnets for the Auto Scaling group."
  type        = list(string)
}

variable "data_subnet_ids" {
  description = "Isolated data subnets for the RDS subnet group."
  type        = list(string)
}

variable "certificate_arn" {
  description = "ACM certificate ARN for the HTTPS listener."
  type        = string
}

variable "ami_id" {
  description = "AMI ID for the application instances."
  type        = string
}

variable "instance_type" {
  description = "Instance type for the application instances."
  type        = string
  default     = "t3.micro"
}

variable "instance_profile_name" {
  description = "Instance profile from the IAM module."
  type        = string
}

variable "ebs_kms_key_arn" {
  description = "KMS key for the root volumes of the application instances."
  type        = string
}

variable "logs_kms_key_arn" {
  description = "KMS key for the WAF CloudWatch log group."
  type        = string
}

variable "rds_kms_key_arn" {
  description = "KMS key for the database storage, Performance Insights and the master secret."
  type        = string
}

variable "app_port" {
  description = "Port the application listens on. The target group and security groups use it."
  type        = number
  default     = 8080
}

variable "health_check_path" {
  description = "Path the ALB uses for health checks."
  type        = string
  default     = "/healthz"
}

variable "min_size" {
  description = "Minimum number of application instances."
  type        = number
  default     = 2
}

variable "desired_capacity" {
  description = "Desired number of application instances."
  type        = number
  default     = 2
}

variable "max_size" {
  description = "Maximum number of application instances."
  type        = number
  default     = 4
}

variable "db_engine_version" {
  description = "PostgreSQL engine version."
  type        = string
  default     = "16.4"
}

variable "db_instance_class" {
  description = "RDS instance class."
  type        = string
  default     = "db.t4g.micro"
}

variable "db_master_username" {
  description = "Master username. The password is generated and stored by RDS in Secrets Manager."
  type        = string
  default     = "aegis_admin"
}

variable "multi_az" {
  description = "Run the database Multi-AZ. Dev sets this to false to save cost."
  type        = bool
  default     = true
}

variable "deletion_protection" {
  description = "Block deletion of the database. Set true in prod."
  type        = bool
  default     = true
}

variable "alb_deletion_protection" {
  description = "Block deletion of the load balancer."
  type        = bool
  default     = true
}

variable "alb_log_bucket_name" {
  description = "Optional explicit name for the ALB access log bucket."
  type        = string
  default     = null
}

variable "alb_log_prefix" {
  description = "Key prefix for ALB access logs."
  type        = string
  default     = "alb"
}

variable "access_log_expiration_days" {
  description = "Days before ALB access logs expire."
  type        = number
  default     = 365
}

variable "tags" {
  description = "Tags applied to every resource in the module."
  type        = map(string)
  default     = {}
}
