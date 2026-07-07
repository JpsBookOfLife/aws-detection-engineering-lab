-- Hunt: failed-then-success
-- Hypothesis: a brute-force / password-spray that eventually SUCCEEDS is more dangerous than
-- one that only fails. DET-004 alerts on the failures in real time; this retro hunt finds the
-- cases where a burst of failures was followed by a successful login for the same user —
-- i.e. the brute force likely worked.
--
-- Looks back {{DAYS}} days.

WITH logins AS (
    SELECT
        from_iso8601_timestamp(eventtime)                              AS ts,
        coalesce(useridentity.username, useridentity.arn)              AS who,
        sourceipaddress,
        json_extract_scalar(responseelements, '$.ConsoleLogin')        AS result,
        errormessage
    FROM cloudtrail_logs
    WHERE eventname = 'ConsoleLogin'
      AND from_iso8601_timestamp(eventtime) > current_timestamp - interval '{{DAYS}}' day
),
agg AS (
    SELECT
        who,
        sourceipaddress,
        sum(CASE WHEN errormessage = 'Failed authentication' THEN 1 ELSE 0 END) AS failures,
        sum(CASE WHEN result = 'Success' THEN 1 ELSE 0 END)                     AS successes,
        min(ts) AS first_seen,
        max(ts) AS last_seen
    FROM logins
    GROUP BY who, sourceipaddress
)
SELECT who, sourceipaddress, failures, successes, first_seen, last_seen
FROM agg
WHERE failures >= 5 AND successes >= 1     -- many failures then at least one success
ORDER BY failures DESC;
