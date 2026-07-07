output "sns_topic_arn" {
  description = "ARN of the SNS topic detections publish alerts to. Consumed by tooling/deploy_detections.py."
  value       = aws_sns_topic.alerts.arn
}

output "cloudwatch_log_group" {
  description = "CloudWatch Logs group that CloudTrail events land in; metric-filter detections target this."
  value       = aws_cloudwatch_log_group.trail.name
}

output "cloudtrail_bucket" {
  description = "Immutable S3 archive bucket for CloudTrail logs."
  value       = aws_s3_bucket.trail.bucket
}

output "athena_workgroup" {
  description = "Athena workgroup for running the hunts/ SQL runbooks."
  value       = aws_athena_workgroup.hunting.name
}

output "athena_database" {
  description = "Athena database name for CloudTrail hunting."
  value       = aws_athena_database.hunting.name
}

output "guardduty_detector_id" {
  description = "GuardDuty detector ID (empty if disabled)."
  value       = try(aws_guardduty_detector.this[0].id, "disabled")
}

# Written to a file the Python tooling reads, so deploy_detections.py doesn't need
# to be told the ARNs on the command line.
resource "local_file" "pipeline_outputs" {
  filename = "${path.module}/../tooling/.pipeline.json"
  content = jsonencode({
    sns_topic_arn        = aws_sns_topic.alerts.arn
    cloudwatch_log_group = aws_cloudwatch_log_group.trail.name
    region               = var.aws_region
  })
}
