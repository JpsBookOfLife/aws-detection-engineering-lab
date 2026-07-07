# Copy to terraform.tfvars and fill in, or pass with -var on the CLI.
aws_region  = "us-east-1"
name_prefix = "detlab"
alert_email = "you@example.com"

log_retention_days         = 90
enable_guardduty           = true
object_lock_retention_days = 7
