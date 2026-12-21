variable "name_prefix" {
  description = "Prefix for key descriptions and alias names."
  type        = string
}

variable "account_id" {
  description = "AWS account ID. Key policies are scoped to this account."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account ID."
  }
}

variable "region" {
  description = "Region where the keys live. Service principals are scoped to it."
  type        = string
}

variable "admin_role_arns" {
  description = "Optional IAM role ARNs allowed to administer the keys (not to use them)."
  type        = list(string)
  default     = []
}

variable "deletion_window_days" {
  description = "Waiting period before a scheduled key deletion takes effect."
  type        = number
  default     = 30

  validation {
    condition     = var.deletion_window_days >= 7 && var.deletion_window_days <= 30
    error_message = "deletion_window_days must be between 7 and 30."
  }
}

variable "tags" {
  description = "Tags applied to every key."
  type        = map(string)
  default     = {}
}
