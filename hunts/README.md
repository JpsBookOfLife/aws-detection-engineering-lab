# Threat-hunting runbooks

Hypothesis-driven hunts over the CloudTrail archive via Amazon Athena. Where the detections in
[`../detections/`](../detections/) alert on known-bad behavior in real time, these hunts go
*looking* for the badness a point-in-time alert can miss — slow, low-and-slow, or
retrospective patterns.

Each hunt is a reviewable SQL file plus a one-line hypothesis. Run them via the CLI, which
parameterizes the look-back window and pretty-prints results:

```bash
python ../tooling/hunt.py --list
python ../tooling/hunt.py --hunt stale-access-keys --days 30
python ../tooling/hunt.py --hunt role-assumption-anomaly --days 7 --dry-run   # just print SQL
```

## Setup (once)

After `terraform apply`, create the Athena table over the log archive:

```bash
# fill in the bucket + account id from `terraform output`
aws athena start-query-execution \
  --query-string "$(sed 's/<CLOUDTRAIL_BUCKET>/detlab-cloudtrail-.../; s/<ACCOUNT_ID>/123456789012/' 00-create-table.sql)" \
  --work-group detlab-hunting \
  --query-execution-context Database=detlab_hunting
```

## The hunts

| Name | Hypothesis | File |
|------|-----------|------|
| `stale-access-keys` | Enabled-but-unused long-lived keys are quiet compromise targets | [10](10-stale-access-keys.sql) |
| `role-assumption-anomaly` | A role assumed from a never-before-seen IP is a pivot signal | [11](11-role-assumption-anomaly.sql) |
| `failed-then-success` | Many failed logins followed by a success = brute force that worked | [12](12-failed-then-success-login.sql) |
| `new-region-activity` | Mutating calls in unused regions = attacker operating out of sight (T1535) | [13](13-new-region-activity.sql) |
| `s3-exposure-history` | Who has changed bucket exposure, and when — context for a live DET-005 | [14](14-s3-exposure-history.sql) |

## Hunting loop

Each hunt follows the same cycle: **hypothesis → query → triage results → tune a detection**.
When a hunt repeatedly finds real badness, that's a signal to promote it into a real-time
detection in [`../detections/`](../detections/). When it finds only benign noise, refine the
hypothesis. This is how hunting and detection engineering feed each other.
