-- Hunt: new-region-activity
-- Hypothesis: attackers pivot into regions the org doesn't normally use (T1535) to operate
-- unnoticed or to spin up resources (e.g. crypto-mining). DET-008 alerts in real time; this
-- retro hunt summarizes ALL mutating activity in non-approved regions over {{DAYS}} days so an
-- analyst can spot slow, low-and-slow region abuse the point-in-time alert might miss.
--
-- Edit the approved-region list to match your org.

SELECT
    awsregion,
    useridentity.arn                       AS principal_arn,
    count(*)                               AS mutating_calls,
    count(distinct eventname)              AS distinct_actions,
    array_join(array_agg(distinct eventname), ', ') AS actions,
    min(from_iso8601_timestamp(eventtime)) AS first_seen,
    max(from_iso8601_timestamp(eventtime)) AS last_seen
FROM cloudtrail_logs
WHERE awsregion NOT IN ('us-east-1', 'us-west-2')     -- <-- approved regions
  AND readonly = 'false'
  AND eventtype = 'AwsApiCall'
  AND from_iso8601_timestamp(eventtime) > current_timestamp - interval '{{DAYS}}' day
GROUP BY awsregion, useridentity.arn
ORDER BY mutating_calls DESC;
