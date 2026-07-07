# Playbook: S3 Bucket Public Exposure

**Trigger:** DET-005 (S3 bucket exposed to public) — a `PutBucketPolicy`, `PutBucketAcl`, or
removal of a public-access block.
**Severity:** High
**Framework:** SANS PICERL.

Public S3 buckets are a top cause of large-scale cloud data breaches. A configuration change
that exposes a bucket may be a mistake, or the exfiltration-setup step of an active intrusion.

---

## 1. Identification
- [ ] Pull the triggering event and extract: `requestParameters.bucketName`, the acting
      `userIdentity`, `sourceIPAddress`, `eventTime`.
- [ ] Determine the **effective** public status (the event fires on the change, which may or
      may not actually be public):
  ```bash
  aws s3api get-bucket-policy-status --bucket <BUCKET>          # IsPublic true/false
  aws s3api get-public-access-block --bucket <BUCKET>
  aws s3api get-bucket-acl --bucket <BUCKET>
  ```
- [ ] Check the allow-list of intentionally-public buckets. If listed → benign, close with a note.
- [ ] Assess sensitivity: what data is in the bucket? Any PII/secrets/backups?

## 2. Containment
- [ ] If genuinely public and not intended, **re-enable the public-access block immediately**:
  ```bash
  aws s3api put-public-access-block --bucket <BUCKET> \
    --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  ```
- [ ] Revert the offending bucket policy / ACL to its prior state.
- [ ] If the acting principal is unexpected, disable its credentials and treat as a possible
      compromise → [credential abuse playbook](credential-abuse.md).

## 3. Eradication
- [ ] Confirm the bucket is no longer public (`get-bucket-policy-status` → `IsPublic false`).
- [ ] Look for other buckets changed by the same principal in the same window (they may have
      exposed several).

## 4. Recovery — did anyone access the data while it was exposed?
- [ ] If S3 server access logging or CloudTrail data events were enabled, enumerate object-level
      access during the exposure window:
  ```sql
  SELECT eventtime, sourceipaddress, useragent, requestparameters
  FROM cloudtrail_logs
  WHERE eventsource = 's3.amazonaws.com'
    AND eventname IN ('GetObject','ListObjects')
    AND json_extract_scalar(requestparameters, '$.bucketName') = '<BUCKET>'
    AND from_iso8601_timestamp(eventtime) BETWEEN <exposed_start> AND <exposed_end>;
  ```
- [ ] If external IPs accessed objects during exposure, escalate to a **data-breach** process
      (legal/comms/notification obligations may apply).

## 5. Lessons Learned
- [ ] Was this human error or malicious? If error, why did the guardrail (account-level public
      access block) not prevent it?
- [ ] Recommend an **account-level** S3 Block Public Access and an SCP denying `s3:PutBucketPolicy`
      that grants `Principal:*`, so this can't recur.

---

### Evidence to preserve
- Raw CloudTrail event for the exposing change.
- `get-bucket-policy-status` / `get-bucket-acl` output at time of response.
- Any object-access query results during the exposure window.
