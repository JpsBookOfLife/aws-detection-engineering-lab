# MITRE ATT&CK Coverage

This lab maps every custom detection to the [ATT&CK for Cloud (IaaS)](https://attack.mitre.org/matrices/enterprise/cloud/iaas/)
matrix. Coverage is intentionally **narrow and deep** — a small number of high-signal
detections that a real SOC would actually keep enabled, rather than a large number of noisy ones.

## Coverage by tactic

| Tactic | Techniques covered | Detections |
|--------|-------------------|------------|
| Initial Access | T1078.004 Valid Accounts: Cloud | DET-003 |
| Credential Access | T1110 Brute Force | DET-004 |
| Privilege Escalation | T1078.004 Valid Accounts, T1098 Account Manipulation | DET-001, DET-006 |
| Defense Evasion | T1562.008 Disable Cloud Logs, T1562.007 Disable Cloud Firewall, T1535 Unused Regions | DET-002, DET-007, DET-008 |
| Exfiltration | T1530 Data from Cloud Storage Object | DET-005 |

## Detection ↔ technique matrix

| Technique | DET-001 | DET-002 | DET-003 | DET-004 | DET-005 | DET-006 | DET-007 | DET-008 |
|-----------|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| T1078.004 Valid Accounts: Cloud | ● | | ● | | | | | |
| T1110 Brute Force | | | | ● | | | | |
| T1098 Account Manipulation | | | | | | ● | | |
| T1530 Data from Cloud Storage | | | | | ● | | | |
| T1562.007 Disable Cloud Firewall | | | | | | | ● | |
| T1562.008 Disable Cloud Logs | | ● | | | | | | |
| T1535 Unused Cloud Regions | | | | | | | | ● |

## Generating an ATT&CK Navigator layer

The detection YAML carries the ATT&CK IDs, so a Navigator layer can be generated directly
from source:

```bash
python tooling/deploy_detections.py --detections-dir detections/ --emit-navigator > docs/navigator-layer.json
```

Import `docs/navigator-layer.json` into the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
to see the colored coverage map.

## Deliberate gaps (honest scoping)

A lab should be honest about what it does *not* cover:

- **Impact / ransomware (T1486, T1490)** — out of scope; would require workload-level telemetry
  beyond CloudTrail.
- **Discovery (T1526, T1580)** — enumeration calls are extremely noisy in CloudTrail; better
  handled by GuardDuty's `Recon:*` findings, which this lab enables rather than re-implements.
- **Data staging inside the account** — needs S3 data events + VPC flow logs, listed on the roadmap.

The point is not 100% matrix coverage — it's demonstrating the *engineering process* of taking
a technique, writing a high-signal detection for it, and proving the detection fires.
