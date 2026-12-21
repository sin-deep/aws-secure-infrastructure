variable "name_prefix" {
  description = "Prefix for role and policy names."
  type        = string
}

variable "region" {
  description = "Region used in service conditions."
  type        = string
}

variable "break_glass_principal_arns" {
  description = "IAM principals allowed to assume the break-glass role. They still need MFA."
  type        = list(string)

  validation {
    condition     = length(var.break_glass_principal_arns) > 0
    error_message = "At least one break-glass principal ARN is required."
  }
}

variable "auditor_principal_arns" {
  description = "IAM principals allowed to assume the read-only auditor role."
  type        = list(string)
}

variable "app_secret_arn" {
  description = "ARN of the Secrets Manager secret the application reads, such as the database credentials."
  type        = string
}

variable "app_kms_key_arn" {
  description = "ARN of the KMS key that encrypts the application secret."
  type        = string
}

variable "app_log_group_arn" {
  description = "ARN of the application log group."
  type        = string
}

variable "tags" {
  description = "Tags applied to every role and policy."
  type        = map(string)
  default     = {}
}
