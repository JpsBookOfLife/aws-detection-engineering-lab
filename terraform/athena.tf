########################################
# Athena — retrospective threat hunting over the CloudTrail archive.
# Lets an analyst run SQL across historical logs (the hunts/ runbooks) without
# streaming everything through the live SIEM.
########################################

resource "aws_s3_bucket" "athena_results" {
  bucket        = "${var.name_prefix}-athena-results-${local.account_id}-${random_id.suffix.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "athena_results" {
  bucket                  = aws_s3_bucket.athena_results.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_athena_workgroup" "hunting" {
  name = "${var.name_prefix}-hunting"

  configuration {
    enforce_workgroup_configuration    = true
    publish_cloudwatch_metrics_enabled = true
    result_configuration {
      output_location = "s3://${aws_s3_bucket.athena_results.bucket}/results/"
      encryption_configuration {
        encryption_option = "SSE_KMS"
        kms_key_arn       = aws_kms_key.logs.arn
      }
    }
  }
}

resource "aws_athena_database" "hunting" {
  name   = replace("${var.name_prefix}_hunting", "-", "_")
  bucket = aws_s3_bucket.athena_results.bucket
}

# The CloudTrail-partitioned table DDL lives in hunts/00-create-table.sql so it can be
# version-controlled and reviewed alongside the hunt queries. Apply it once via:
#   aws athena start-query-execution --query-string "$(cat hunts/00-create-table.sql)" \
#     --work-group detlab-hunting
