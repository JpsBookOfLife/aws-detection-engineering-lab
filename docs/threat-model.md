# Threat Model

A lightweight threat model for the assets this lab protects and the adversary behaviors it
is built to detect. Scoped to the control plane of a single AWS account, which is where most
real cloud intrusions play out.

## Assets

| Asset | Why an attacker wants it | Primary detection |
|-------|--------------------------|-------------------|
| Root account credentials | Unrestricted, un-scoped access; bypasses IAM guardrails | DET-001 |
| IAM users / access keys | Durable, reusable credentials for re-entry | DET-003, DET-004, DET-008 |
| CloudTrail audit log | Disabling it blinds the defender | DET-002 |
| S3 data | The crown-jewel data itself | DET-005 |
| IAM policies / trust relationships | The path from a foothold to full control | DET-006 |
| Network exposure (security groups) | Reachability to workloads for lateral movement | DET-007 |

## Adversary profile

The lab assumes a **credential-based cloud intrusion**, the most common real-world pattern:

1. **Initial access** — a valid credential is obtained (phished IAM user, leaked access key
   in a public git repo, compromised CI token). *Detected at:* DET-003 (login without MFA),
   DET-004 (brute force), DET-008 (key used from a new region).
2. **Defense evasion** — the attacker tries to blind the defender by disabling CloudTrail or
   loosening the firewall. *Detected at:* DET-002, DET-007.
3. **Privilege escalation** — the attacker widens access by attaching admin policies or
   assuming the root account. *Detected at:* DET-001, DET-006.
4. **Collection / exfiltration** — the attacker makes an S3 bucket public and pulls data.
   *Detected at:* DET-005.

This chain is the "kill chain" the detection catalog is built around — each detection covers
a link, so an intrusion has to evade several independent alerts to succeed silently.

## Trust boundaries

- **AWS API (control plane)** — every mutating call is logged to CloudTrail. This is the
  primary sensor.
- **The log pipeline itself** — protected by S3 Object Lock so log tampering (T1562.008)
  fails and, failing, generates DET-002.
- **The alerting path** — SNS delivery is the last mile; if it breaks the SOC goes blind, so
  the pipeline is Terraform-managed and its health is itself worth monitoring (roadmap).

## Assumptions & limitations

- CloudTrail management events are enabled and delivering (Terraform guarantees this).
- Data-plane events (S3 object GET/PUT) are **not** enabled by default (cost); DET-005
  detects the *configuration change* that exposes data, which is the higher-signal event.
- This is a single-account lab; multi-account org-trail aggregation is on the roadmap.
