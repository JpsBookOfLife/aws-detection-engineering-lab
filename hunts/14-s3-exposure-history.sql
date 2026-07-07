-- Hunt: s3-exposure-history
-- Hypothesis: before responding to a live S3 exposure (DET-005), an analyst wants the full
-- history of who has changed bucket exposure settings and when — to spot repeat offenders,
-- automation gone wrong, or a pattern of an attacker probing multiple buckets.
--
-- Lists every bucket-exposure-relevant configuration change in the last {{DAYS}} days.

SELECT
    from_iso8601_timestamp(eventtime)                          AS ts,
    eventname,
    json_extract_scalar(requestparameters, '$.bucketName')     AS bucket,
    useridentity.arn                                           AS principal_arn,
    sourceipaddress,
    errorcode,
    useragent
FROM cloudtrail_logs
WHERE eventsource = 's3.amazonaws.com'
  AND eventname IN (
        'PutBucketPolicy', 'PutBucketAcl',
        'DeleteBucketPublicAccessBlock', 'DeleteAccountPublicAccessBlock',
        'PutBucketPublicAccessBlock'
      )
  AND from_iso8601_timestamp(eventtime) > current_timestamp - interval '{{DAYS}}' day
ORDER BY ts DESC;
