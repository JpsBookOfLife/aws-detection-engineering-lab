# Forensic triage collectors

Cross-platform live-response collectors for the Identification/Containment phase of an
incident. Both scripts collect the same *classes* of artifact so an analyst gets consistent
triage whether the compromised host is Linux or Windows.

| Script | Platform | Language |
|--------|----------|----------|
| [`linux_triage.sh`](linux_triage.sh) | Linux (EC2, containers, on-prem) | Bash |
| [`Invoke-TriageCollection.ps1`](Invoke-TriageCollection.ps1) | Windows | PowerShell |

## What they collect

Following [RFC 3227](https://www.rfc-editor.org/rfc/rfc3227) order of volatility — most volatile first:

1. **Volatile** — running processes (with command lines + parent PIDs), logged-on users, open files, loaded modules.
2. **Network** — active/listening connections, interfaces, routes, ARP/neighbor cache, DNS, firewall rules.
3. **Accounts** — local users, privileged group membership, authorized SSH keys / RDP users, sudoers.
4. **Persistence** — cron/scheduled tasks, systemd units & timers / Run keys, startup items, WMI subscriptions, LD_PRELOAD.
5. **Logs** — recent auth/logon events, PowerShell operational log, system logs.
6. **Filesystem** — recently modified files, SUID/SGID binaries, world-writable files, temp-dir listings.

## Chain of custody

Every artifact is SHA-256 hashed into a `MANIFEST.sha256`, and the final package (`.tar.gz` /
`.zip`) is itself hashed. Record the package hash in the case notes **before** moving evidence
off the host so integrity is provable end to end.

## Usage

```bash
# Linux — run as root, write to an attached evidence volume
sudo ./linux_triage.sh -c "CASE-1234" -o /mnt/evidence
```

```powershell
# Windows — elevated PowerShell
.\Invoke-TriageCollection.ps1 -CaseId "CASE-1234" -OutputBase E:\evidence
```

## Scope & limitations

This is **triage**, not full disk/memory forensics. It captures what an analyst needs to make
a fast containment decision (is this host compromised, how, and what did the attacker touch?),
not a bit-for-bit forensic image. For deep analysis, follow up with a proper disk image
(`dd`/EBS snapshot) and memory capture (AVML / WinPmem), preserved separately.

The scripts are read-only with respect to the subject system and only write under the output
directory — but note that *running any tool on a live host alters volatile state*. Document
that the collection was performed and when.
