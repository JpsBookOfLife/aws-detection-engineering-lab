# AWS Detection Engineering & Incident Response Lab

A hands-on, **detection-as-code** lab that stands up a cloud SOC pipeline on AWS, ships
version-controlled detections mapped to **MITRE ATT&CK**, safely simulates the attacks
those detections are meant to catch, and closes the loop with **incident-response
playbooks**, **threat-hunting** runbooks, and cross-platform **forensic triage** tooling.

Built to mirror the day-to-day of a **Defensive Security Analyst / SOC Detection Engineer**:
> *Build, run, and own the infrastructure and automation to detect, contain, and eradicate
> security threats — and develop the alerting and detection strategies that identify
> malicious or anomalous behavior.*

---

## Why this repo exists

Most cloud-security labs stop at "click around the console and take screenshots." Real
SOC work is **engineering**: detections live in source control, deploy through automation,
get tested against simulated adversary behavior, and come with a runbook the on-call analyst
can actually follow at 3 a.m. This repo is built that way end to end.

| Capability | How it's demonstrated here |
|---|---|
| **Detection engineering** | 8 detections as versioned YAML, schema-validated in CI, mapped to ATT&CK |
| **Security automation / IaC** | Terraform stands up the whole telemetry pipeline; Python deploys rules from YAML |
| **SIEM operations** | CloudWatch Logs + metric filters + alarms act as the SIEM; Athena for retro hunting |
| **Adversary emulation** | `simulate.py` generates benign, tagged versions of each attack to prove detections fire |
| **Threat hunting** | Hypothesis-driven Athena/SQL runbooks over CloudTrail; `hunt.py` CLI |
| **Incident response** | Three PICERL playbooks (root compromise, S3 exposure, credential abuse) |
| **Digital forensics** | Bash + PowerShell live-response collectors with integrity-hashed evidence manifests |
| **Scripting breadth** | Python, Bash, and PowerShell — the three languages named in the role |

---

## Architecture

```
                          ┌──────────────────────────────────────────────┐
                          │                  AWS Account                  │
                          │                                               │
   API activity  ┌────────┴────────┐   logs    ┌──────────────────┐       │
   (any service) │   CloudTrail    │──────────▶│  CloudWatch Logs │       │
                 │ (multi-region)  │           │   (trail group)  │       │
                 └────────┬────────┘           └────────┬─────────┘       │
                          │ delivers                     │ metric filters │
                          ▼                              ▼                │
                 ┌─────────────────┐            ┌──────────────────┐      │
                 │   S3 (immutable │            │  CloudWatch      │      │
                 │   log archive,  │            │  Alarms          │      │
                 │   Object Lock)  │            └────────┬─────────┘      │
                 └────────┬────────┘                     │ breach         │
                          │ query                        ▼                │
                 ┌────────┴────────┐            ┌──────────────────┐      │
                 │     Athena      │            │   SNS  topic     │──────┼──▶ Email / Slack / PagerDuty
                 │ (retro hunting) │            │  (alert fan-out) │      │
                 └─────────────────┘            └──────────────────┘      │
                          ▲                                               │
                          │                     ┌──────────────────┐      │
                          │                     │    GuardDuty     │──────┼──▶ SNS (managed findings)
                          └─────────────────────┤ (managed detect) │      │
                                                └──────────────────┘      │
                          └──────────────────────────────────────────────┘

  detections/*.yml  ──►  tooling/deploy_detections.py  ──►  CloudWatch metric filters + alarms
  simulate.py       ──►  generates benign, tagged attack telemetry  ──►  detections fire  ──►  SNS
```

**Design choices that matter in a real SOC**

- **Immutable log archive.** The S3 trail bucket uses versioning + Object Lock so an
  attacker who gains write access still can't quietly delete audit history (ATT&CK
  *T1562.008 – Disable/Modify Cloud Logs*).
- **Detections as code.** Every alert is a reviewable YAML file, not a hand-clicked console
  rule. Changes go through pull request, get schema-validated in CI, and deploy reproducibly.
- **Detections come with a test.** For each rule there is a matching benign simulation so you
  can prove it fires *before* you rely on it — the detection-engineering equivalent of a unit test.
- **Managed + custom.** GuardDuty covers the broad, ML-driven baseline; the custom YAML
  detections cover the specific, high-signal behaviors a tuned SOC cares about.

---

## Detection catalog

All rules live in [`detections/`](detections/) as YAML and are mapped to MITRE ATT&CK.

| ID | Detection | Tactic | Technique | Severity |
|----|-----------|--------|-----------|----------|
| `DET-001` | Root account usage | Privilege Escalation | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud | Critical |
| `DET-002` | CloudTrail disabled / deleted | Defense Evasion | [T1562.008](https://attack.mitre.org/techniques/T1562/008/) Disable Cloud Logs | Critical |
| `DET-003` | Console login without MFA | Initial Access | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Valid Accounts: Cloud | High |
| `DET-004` | Brute-force console login | Credential Access | [T1110](https://attack.mitre.org/techniques/T1110/) Brute Force | High |
| `DET-005` | S3 bucket made public | Exfiltration | [T1530](https://attack.mitre.org/techniques/T1530/) Data from Cloud Storage | High |
| `DET-006` | IAM privilege escalation (policy attach) | Privilege Escalation | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation | High |
| `DET-007` | Security group opened to 0.0.0.0/0 | Persistence / Lateral Movement | [T1562.007](https://attack.mitre.org/techniques/T1562/007/) Disable Cloud Firewall | Medium |
| `DET-008` | Access-key activity from new region | Defense Evasion | [T1535](https://attack.mitre.org/techniques/T1535/) Unused/Unsupported Cloud Regions | Medium |

Coverage visualized against the ATT&CK Cloud matrix: [`docs/attack-coverage.md`](docs/attack-coverage.md).

---

## Repository layout

```
aws-detection-engineering-lab/
├── terraform/            # IaC: CloudTrail, S3 (Object Lock), CloudWatch, SNS, GuardDuty, Athena
├── detections/           # Detection-as-code: one ATT&CK-mapped YAML rule per file
│   └── schema/           # JSON Schema the rules are validated against
├── tooling/              # Python: deploy detections, simulate attacks, hunt CLI
├── forensics/            # Live-response triage collectors (Bash + PowerShell)
├── playbooks/            # Incident-response runbooks (PICERL)
├── hunts/                # Hypothesis-driven threat-hunting runbooks (Athena SQL)
├── tests/                # pytest: rule schema + ATT&CK mapping validation
├── docs/                 # Architecture, ATT&CK coverage, threat model, detection dev lifecycle
└── .github/workflows/    # CI: validate rules, lint scripts, run tests
```

---

## Quick start

> **Cost & safety note:** everything here fits comfortably in the AWS Free Tier for a lab
> account. The attack simulator only ever generates **benign, self-tagged** activity
> (e.g. an intentionally-failed login, a `PutBucketPolicy` on a throwaway bucket it
> creates and deletes). Nothing here attacks infrastructure you don't own. Tear down with
> `terraform destroy` when finished.

```bash
# 0. Prereqs: terraform >= 1.5, python >= 3.9, awscli configured for a LAB account
python3 -m venv .venv && source .venv/bin/activate
pip install -r tooling/requirements.txt

# 1. Stand up the telemetry pipeline
cd terraform
terraform init
terraform apply -var="alert_email=you@example.com"     # confirm the SNS subscription email

# 2. Deploy the detections from YAML into CloudWatch
cd ..
python tooling/deploy_detections.py --detections-dir detections/ --apply

# 3. Prove the detections work by simulating the attacks (benign)
python tooling/simulate.py --scenario root-usage
python tooling/simulate.py --scenario cloudtrail-tamper
python tooling/simulate.py --all           # you should receive SNS alerts for each

# 4. Hunt across historical activity
python tooling/hunt.py --hunt stale-access-keys --days 30

# 5. Tear it all down
cd terraform && terraform destroy
```

Validate the repo without any AWS account at all:

```bash
pip install -r tooling/requirements.txt
python tooling/deploy_detections.py --detections-dir detections/ --dry-run   # renders, no AWS calls
pytest -q                                                                    # schema + mapping tests
```

---

## What each piece demonstrates (for reviewers / hiring managers)

- **[`terraform/`](terraform/)** — I can *own the infrastructure*: the detection pipeline is
  reproducible, code-reviewed, and destroyable, not a pile of manual console changes.
- **[`detections/`](detections/)** — I think about alerting as a **product**: each detection
  has an owner, a severity, an ATT&CK mapping, tuning notes, and known false positives.
- **[`tooling/deploy_detections.py`](tooling/deploy_detections.py)** — detection content is
  decoupled from the platform it runs on; the same YAML could target Splunk/Sentinel with a
  different backend.
- **[`tooling/simulate.py`](tooling/simulate.py)** — I validate detections against real
  adversary behavior instead of hoping they work.
- **[`forensics/`](forensics/)** — when an alert becomes an incident, I can pull host evidence
  on **both** Linux and Windows with defensible, hashed chain-of-custody.
- **[`playbooks/`](playbooks/)** & **[`hunts/`](hunts/)** — I can respond and hunt, not just alert.

---

## Roadmap

- [ ] Sigma-rule export so detections are portable to Splunk / Elastic / Sentinel
- [ ] Terraform module for multi-account (AWS Organizations) trail aggregation
- [ ] Detection coverage report auto-generated from the YAML into the ATT&CK Navigator layer
- [ ] Add EKS/Kubernetes audit-log detections

---

## Disclaimer

This is a personal learning lab. Run it only in an AWS account you own and are authorized to
test. The simulations are deliberately non-destructive; do not repurpose this tooling against
systems you do not have written authorization to test.

**Author:** Jan Paul Sanchez Sierra — built as a portfolio project for cloud detection &
response work. Feedback and PRs welcome.
