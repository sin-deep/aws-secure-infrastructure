variable "name_prefix" {
  description = "Prefix for trail, recorder and detector names."
  type        = string
}

variable "account_id" {
  description = "AWS account ID. Used in bucket policies and trail ARNs."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account ID."
  }
}

variable "region" {
  description = "Home region of the account. The CloudTrail trail is multi-region."
  type        = string
}

variable "kms_s3_key_arn" {
  description = "KMS key ARN for the CloudTrail and Config log bucket and the trail."
  type        = string
}

variable "kms_ebs_key_arn" {
  description = "KMS key ARN set as the default for new EBS volumes."
  type        = string
}

variable "permissions_boundary_arn" {
  description = "Permissions boundary attached to the AWS Config recorder role."
  type        = string
}

variable "trail_bucket_name" {
  description = "Optional explicit bucket name for trail and Config logs. Defaults to a name built from the prefix and account ID."
  type        = string
  default     = null
}

variable "glacier_transition_days" {
  description = "Days before log objects move to the GLACIER storage class."
  type        = number
  default     = 90
}

variable "log_expiration_days" {
  description = "Days before current log objects expire. Seven years by default."
  type        = number
  default     = 2555
}

variable "tags" {
  description = "Tags applied to every resource in the module."
  type        = map(string)
  default     = {}
}
