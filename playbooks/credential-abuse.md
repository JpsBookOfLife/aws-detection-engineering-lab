# Playbook: Credential Abuse / Compromised IAM Principal

**Trigger:** DET-002 (CloudTrail tampering), DET-003 (login without MFA), DET-004 (brute
force), DET-006 (IAM privilege escalation), DET-007 (firewall opened), DET-008 (unused-region
activity) — any signal that an IAM user or role is acting maliciously.
**Severity:** High → Critical (escalate if the principal has admin or the actions succeeded).
**Framework:** SANS PICERL.

This is the general playbook for "a set of AWS credentials appears to be in the wrong hands."
Most cloud intrusions are credential-based, so this is the workhorse runbook.

---

## 1. Identification
- [ ] Identify the principal: `userIdentity.arn`, `accessKeyId`, `type` (IAMUser / AssumedRole),
      and `sessionContext` if a role.
- [ ] Build the activity timeline for the principal:
  ```sql
  SELECT eventtime, eventname, eventsource, sourceipaddress, awsregion, errorcode
  FROM cloudtrail_logs
  WHERE useridentity.arn = '<PRINCIPAL_ARN>'
    AND from_iso8601_timestamp(eventtime) > current_timestamp - interval '7' day
  ORDER BY eventtime;
  ```
- [ ] Establish **normal vs. anomalous**: is the `sourceIPAddress` / region / user-agent
      consistent with this principal's history? First-seen values are strong compromise signals.
- [ ] Determine blast radius: what permissions does the principal have? Did any malicious calls
      **succeed** (`errorCode` absent) vs. fail (AccessDenied)?

## 2. Containment
Order matters — contain without tipping off the attacker if collection is ongoing, but prefer
speed when active damage is possible.
- [ ] **Deactivate the access key(s):**
  ```bash
  aws iam update-access-key --access-key-id <AKID> --status Inactive --user-name <USER>
  ```
- [ ] **Disable console access:** `aws iam delete-login-profile --user-name <USER>` (or reset).
- [ ] **For a compromised role/session, revoke active sessions** by attaching an
      `AWSRevokeOlderSessions`-style inline policy with a `DateLessThan aws:TokenIssueTime` deny,
      which invalidates issued STS tokens without deleting the role.
- [ ] If the principal changed IAM (DET-006), **detach the added policies** and revert trust
      policy edits.
- [ ] If the principal opened a security group (DET-007), **revoke the ingress rule**.
- [ ] If the principal touched CloudTrail (DET-002), **verify logging is still on** and the
      archive intact.

## 3. Eradication
- [ ] Remove any persistence the attacker established: new IAM users/keys, new roles with wide
      trust, new access keys on existing users, Lambda/EventBridge backdoors.
- [ ] Rotate any secrets the principal could read (Secrets Manager / SSM Parameter Store) during
      the compromise window.
- [ ] Search for the attacker's `sourceIPAddress` across **all** principals — they may have
      pivoted to multiple identities.

## 4. Recovery
- [ ] Re-enable the user only after full credential rotation and MFA enrollment, or replace the
      identity entirely.
- [ ] Delete resources the attacker created (instances, buckets, roles).
- [ ] Confirm no residual malicious access with a fresh IAM authorization-details baseline diff.

## 5. Lessons Learned
- [ ] Root cause of credential exposure (phish, leaked key in git, CI token, no MFA)?
- [ ] Was MFA missing (DET-003)? Was the key long-lived and unrotated (see the
      `stale-access-keys` hunt)?
- [ ] Preventive controls: enforce MFA, short-lived credentials via IAM Identity Center,
      access-key rotation, SCP guardrails, GuardDuty on.

---

### Evidence to preserve
- The 7-day principal-activity timeline (raw JSON export).
- The specific triggering events for each detection that fired.
- Record of every containment action with timestamps and the operator who performed it.
