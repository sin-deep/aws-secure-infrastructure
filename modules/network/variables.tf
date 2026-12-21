variable "name" {
  description = "Prefix used for resource names and the Name tag."
  type        = string
}

variable "vpc_cidr" {
  description = "IPv4 CIDR block for the VPC. Must be a /16 so the subnet layout below fits."
  type        = string
  default     = "10.40.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0)) && endswith(var.vpc_cidr, "/16")
    error_message = "vpc_cidr must be an IPv4 /16 block."
  }
}

variable "nat_strategy" {
  description = "per_az creates one NAT gateway per availability zone (use in prod). shared creates a single NAT gateway (use in dev)."
  type        = string
  default     = "shared"

  validation {
    condition     = contains(["per_az", "shared"], var.nat_strategy)
    error_message = "nat_strategy must be per_az or shared."
  }
}

variable "flow_log_kms_key_arn" {
  description = "KMS key ARN that encrypts the VPC flow log group."
  type        = string
}

variable "flow_log_retention_days" {
  description = "Retention in days for the VPC flow log group."
  type        = number
  default     = 365
}

variable "permissions_boundary_arn" {
  description = "Permissions boundary attached to the flow log delivery role."
  type        = string
}

variable "tags" {
  description = "Tags applied to every resource in the module."
  type        = map(string)
  default     = {}
}
