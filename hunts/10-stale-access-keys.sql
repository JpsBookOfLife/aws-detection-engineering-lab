-- Hunt: stale-access-keys
-- Hypothesis: long-lived IAM access keys that are still enabled but haven't been used recently
-- are prime targets — an attacker who steals one can use it without generating "new key"
-- noise, and nobody notices because the legitimate owner isn't using it either.
--
-- This surfaces access keys that HAVE been used historically but have gone quiet in the last
-- {{DAYS}} days. Cross-reference the output against `aws iam list-access-keys` to find keys
-- that are quiet AND still Active — those should be rotated or deactivated.

SELECT
    useridentity.accesskeyid                       AS access_key_id,
    useridentity.arn                               AS principal_arn,
    max(from_iso8601_timestamp(eventtime))         AS last_used,
    date_diff('day', max(from_iso8601_timestamp(eventtime)), current_timestamp) AS days_since_last_use,
    count(*)                                        AS total_calls,
    count(distinct sourceipaddress)                AS distinct_source_ips
FROM cloudtrail_logs
WHERE useridentity.accesskeyid LIKE 'AKIA%'            -- long-lived keys (not ASIA STS tokens)
  AND from_iso8601_timestamp(eventtime) > current_timestamp - interval '365' day
GROUP BY useridentity.accesskeyid, useridentity.arn
HAVING date_diff('day', max(from_iso8601_timestamp(eventtime)), current_timestamp) >= {{DAYS}}
ORDER BY days_since_last_use DESC;
