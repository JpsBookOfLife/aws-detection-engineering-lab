-- Hunt: role-assumption-anomaly
-- Hypothesis: an attacker who compromises credentials will assume roles to move around. A
-- role being assumed from a source IP that has never assumed it before (over the baseline
-- window) is a strong pivot signal.
--
-- Strategy: build a per-role baseline of source IPs seen before the recent window, then list
-- AssumeRole events in the last {{DAYS}} days whose source IP is NOT in that baseline.

WITH assume AS (
    SELECT
        eventtime,
        sourceipaddress,
        json_extract_scalar(requestparameters, '$.roleArn') AS role_arn,
        useridentity.arn AS caller_arn
    FROM cloudtrail_logs
    WHERE eventsource = 'sts.amazonaws.com'
      AND eventname = 'AssumeRole'
      AND errorcode IS NULL
),
baseline AS (   -- IPs seen for each role BEFORE the recent window
    SELECT DISTINCT role_arn, sourceipaddress
    FROM assume
    WHERE from_iso8601_timestamp(eventtime) <= current_timestamp - interval '{{DAYS}}' day
),
recent AS (     -- assumptions within the recent window
    SELECT *
    FROM assume
    WHERE from_iso8601_timestamp(eventtime) > current_timestamp - interval '{{DAYS}}' day
)
SELECT
    r.eventtime,
    r.role_arn,
    r.sourceipaddress AS new_source_ip,
    r.caller_arn
FROM recent r
LEFT JOIN baseline b
  ON r.role_arn = b.role_arn AND r.sourceipaddress = b.sourceipaddress
WHERE b.sourceipaddress IS NULL          -- IP never seen for this role in the baseline
ORDER BY r.eventtime DESC;
