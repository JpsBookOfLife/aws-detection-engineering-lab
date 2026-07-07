variable "aws_region" {
  description = "AWS region to deploy the detection pipeline into."
  type        = string
  default     = "us-east-1"
}

variable "name_prefix" {
  description = "Prefix applied to all resource names for easy identification and cleanup."
  type        = string
  default     = "detlab"
}

variable "alert_email" {
  description = "Email address that receives SNS security alerts. You must confirm the subscription email AWS sends after apply."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be a valid email address."
  }
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for the CloudTrail log group."
  type        = number
  default     = 90
}

variable "enable_guardduty" {
  description = "Enable Amazon GuardDuty for managed threat detection alongside the custom detections."
  type        = bool
  default     = true
}

variable "object_lock_retention_days" {
  description = "S3 Object Lock retention (in days) for the immutable CloudTrail log archive."
  type        = number
  default     = 7
}
