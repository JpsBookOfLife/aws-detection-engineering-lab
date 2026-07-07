# Playbook: Root Account Compromise

**Trigger:** DET-001 (Root account usage) fires, or root activity is observed outside an
authorized break-glass window.
**Severity:** Critical
**Framework:** NIST SP 800-61 / SANS PICERL (Preparation, Identification, Containment,
Eradication, Recovery, Lessons Learned).

The AWS root user is unconstrained by IAM and can undo almost any control. Treat any
unexplained root activity as a potential full-account compromise.

---

## 1. Preparation (before an incident)
- Root MFA is enabled and the device is stored securely offline.
- Root has **no** access keys (`aws iam get-account-summary` → `AccountAccessKeysPresent = 0`).
- Break-glass procedure is documented, and legitimate root use is announced in advance in the
  SOC channel so DET-001 alerts can be correlated to a change ticket.

## 2. Identification
- [ ] Pull the triggering CloudTrail event(s). Capture: `eventTime`, `eventName`,
      `sourceIPAddress`, `userAgent`, `awsRegion`.
- [ ] Is the `sourceIPAddress` a known/expected address? Is there a matching approved
      break-glass ticket for this window?
- [ ] Enumerate **all** root activity around the event:
  ```sql
  -- Athena, over the CloudTrail table
  SELECT eventtime, eventname, sourceipaddress, useragent, awsregion, errorcode
  FROM cloudtrail_logs
  WHERE useridentity.type = 'Root'
    AND from_iso8601_timestamp(eventtime) > current_timestamp - interval '24' hour
  ORDER BY eventtime;
  ```
- [ ] Decision: **authorized break-glass** → document and close. **Unexplained** → declare an
      incident and proceed to Containment.

## 3. Containment
- [ ] **Rotate the root password** immediately (root console → change password).
- [ ] **Deactivate/rotate root access keys** if any exist — there should be none.
- [ ] **Reset root MFA** if there is any suspicion the MFA device is attacker-controlled;
      re-enroll a new device.
- [ ] Identify what the root session did (see Identification query) and contain those actions:
      newly created IAM users/keys, changed policies, new resources.
- [ ] If IAM changes were made, jump to the [credential abuse playbook](credential-abuse.md)
      for the affected principals in parallel.

## 4. Eradication
- [ ] Delete/disable any IAM users, roles, or access keys the attacker created.
- [ ] Revert any policy or trust-relationship changes made during the session.
- [ ] Terminate any unexpected resources the session created (instances, buckets).
- [ ] Confirm CloudTrail is still logging and the S3 archive is intact (Object Lock should have
      prevented tampering — verify via DET-002's logic).

## 5. Recovery
- [ ] Restore normal operations only after confirming no attacker-controlled credentials remain.
- [ ] Re-baseline: `aws iam get-account-authorization-details` and diff against the known-good
      IAM inventory.
- [ ] Increase monitoring sensitivity on the account for a defined watch period.

## 6. Lessons Learned
- [ ] How were root credentials obtained/used? Was MFA bypassed or absent?
- [ ] Timeline from first root event to containment — where was time lost?
- [ ] Control improvements: SCP to deny root actions org-wide, tighter break-glass process,
      alert enrichment.

---

### Evidence to preserve
- The CloudTrail events (export the raw JSON, not just the console view).
- The 24-hour root-activity query output.
- Screenshots/records of every containment action with timestamps.
- Hashes of any host triage packages ([forensics/](../forensics/)) if a host was involved.
