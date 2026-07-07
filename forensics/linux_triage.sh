#!/usr/bin/env bash
#
# linux_triage.sh — live-response forensic triage collector for Linux hosts.
#
# Collects volatile and high-value host artifacts during an incident, hashes every artifact
# for chain-of-custody, and packages the result into a single tarball. Designed to be run
# early in the "Identification/Containment" phase of the IR process on a host suspected of
# compromise (e.g. an EC2 instance flagged by GuardDuty or a custom detection).
#
# Usage:
#   sudo ./linux_triage.sh [-o /path/to/output_dir] [-c "CASE-1234"]
#
# Design notes:
#   * Read-only where possible; never modifies the subject system's state beyond writing to
#     the output directory (which should be a mounted external volume in a real IR).
#   * Every collected file is SHA-256 hashed into a manifest so integrity is provable later.
#   * Collects volatile data (network, processes, logged-in users) BEFORE disk artifacts,
#     following the RFC 3227 order-of-volatility principle.
#
# This is triage, not full disk forensics — it captures what an analyst needs to make a fast
# containment decision, not a bit-for-bit image.

set -euo pipefail

CASE_ID="UNSCOPED"
OUTPUT_BASE="./forensics-output"

while getopts ":o:c:h" opt; do
  case "${opt}" in
    o) OUTPUT_BASE="${OPTARG}" ;;
    c) CASE_ID="${OPTARG}" ;;
    h)
      grep '^#' "$0" | sed 's/^#//'
      exit 0
      ;;
    *) echo "Invalid option. Use -h for help." >&2; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "WARNING: not running as root — some artifacts (process maps, some logs) may be incomplete." >&2
fi

HOSTNAME_SAFE="$(hostname | tr -c 'A-Za-z0-9_.-' '_')"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUTDIR="${OUTPUT_BASE}/${CASE_ID}_${HOSTNAME_SAFE}_${STAMP}"
MANIFEST="${OUTDIR}/MANIFEST.sha256"
LOG="${OUTDIR}/collection.log"

mkdir -p "${OUTDIR}"/{volatile,logs,persistence,accounts,network,filesystem}

log() { echo "[$(date -u +%H:%M:%SZ)] $*" | tee -a "${LOG}"; }

# Run a command, saving stdout+stderr to a file, and continue on error (best-effort triage).
collect() {
  local outfile="$1"; shift
  log "collect: $* -> ${outfile}"
  { "$@"; } >"${OUTDIR}/${outfile}" 2>>"${LOG}" || log "  (non-fatal) command failed: $*"
}

log "=== Linux triage collection start ==="
log "Case:      ${CASE_ID}"
log "Host:      $(hostname) ($(uname -a))"
log "Collector: $(whoami)  UID=${EUID}"
log "Output:    ${OUTDIR}"

# --- 1. Volatile: order of volatility (RFC 3227) -------------------------------------------
log "--- Volatile data ---"
collect "volatile/date_utc.txt"        date -u
collect "volatile/uptime.txt"          uptime
collect "volatile/logged_in.txt"       who -a
collect "volatile/last_logins.txt"     last -Faiw
collect "volatile/processes.txt"       ps auxww
collect "volatile/process_tree.txt"    ps -e -o pid,ppid,user,stime,cmd --forest
collect "volatile/open_files.txt"      bash -c "lsof -n -P 2>/dev/null | head -n 5000"
collect "volatile/loaded_modules.txt"  lsmod

# --- 2. Network ----------------------------------------------------------------------------
log "--- Network ---"
collect "network/connections.txt"      bash -c "ss -tunap 2>/dev/null || netstat -tunap"
collect "network/listening.txt"        bash -c "ss -ltnp 2>/dev/null || netstat -ltnp"
collect "network/interfaces.txt"       bash -c "ip addr 2>/dev/null || ifconfig -a"
collect "network/routes.txt"           bash -c "ip route 2>/dev/null || route -n"
collect "network/arp.txt"              bash -c "ip neigh 2>/dev/null || arp -an"
collect "network/dns.txt"              bash -c "cat /etc/resolv.conf /etc/hosts 2>/dev/null"
collect "network/iptables.txt"         bash -c "iptables -L -n -v 2>/dev/null; nft list ruleset 2>/dev/null"

# --- 3. Accounts & credentials -------------------------------------------------------------
log "--- Accounts ---"
collect "accounts/passwd.txt"          cat /etc/passwd
collect "accounts/group.txt"           cat /etc/group
collect "accounts/sudoers.txt"         bash -c "cat /etc/sudoers 2>/dev/null; ls -la /etc/sudoers.d/ 2>/dev/null"
collect "accounts/uid0_users.txt"      bash -c "awk -F: '(\$3==0){print}' /etc/passwd"
collect "accounts/authorized_keys.txt" bash -c "for d in /root /home/*; do echo \"== \$d ==\"; cat \$d/.ssh/authorized_keys 2>/dev/null; done"
collect "accounts/recent_bash_history.txt" bash -c "for d in /root /home/*; do echo \"== \$d ==\"; tail -n 200 \$d/.bash_history 2>/dev/null; done"

# --- 4. Persistence mechanisms -------------------------------------------------------------
log "--- Persistence ---"
collect "persistence/crontab_root.txt" bash -c "crontab -l 2>/dev/null"
collect "persistence/cron_dirs.txt"    bash -c "ls -laR /etc/cron* /var/spool/cron 2>/dev/null"
collect "persistence/systemd_units.txt" bash -c "systemctl list-unit-files --type=service 2>/dev/null"
collect "persistence/systemd_timers.txt" bash -c "systemctl list-timers --all 2>/dev/null"
collect "persistence/rc_local.txt"     bash -c "cat /etc/rc.local 2>/dev/null"
collect "persistence/ld_preload.txt"   bash -c "cat /etc/ld.so.preload 2>/dev/null; env | grep -i LD_"

# --- 5. Logs -------------------------------------------------------------------------------
log "--- Logs (recent) ---"
collect "logs/auth.txt"                bash -c "tail -n 2000 /var/log/auth.log /var/log/secure 2>/dev/null"
collect "logs/syslog.txt"              bash -c "tail -n 2000 /var/log/syslog /var/log/messages 2>/dev/null"
collect "logs/journal_recent.txt"      bash -c "journalctl --since '48 hours ago' --no-pager 2>/dev/null | tail -n 5000"
collect "logs/wtmp_btmp.txt"           bash -c "last -f /var/log/wtmp 2>/dev/null | head -n 200; echo '--- failed (btmp) ---'; lastb 2>/dev/null | head -n 200"

# --- 6. Filesystem indicators --------------------------------------------------------------
log "--- Filesystem ---"
collect "filesystem/recent_modified.txt" bash -c "find / -xdev -type f -mmin -1440 2>/dev/null | grep -vE '^/(proc|sys|run)' | head -n 2000"
collect "filesystem/suid_sgid.txt"       bash -c "find / -xdev -perm /6000 -type f 2>/dev/null"
collect "filesystem/world_writable.txt"  bash -c "find / -xdev -perm -0002 -type f 2>/dev/null | grep -vE '^/(proc|sys)' | head -n 1000"
collect "filesystem/tmp_listing.txt"     bash -c "ls -laR /tmp /var/tmp /dev/shm 2>/dev/null"

# --- 7. Hash everything for chain of custody ----------------------------------------------
log "--- Hashing artifacts (SHA-256) ---"
# Write to a temp file first so we never read and write the manifest in one pipeline.
( cd "${OUTDIR}" && find . -type f ! -name "MANIFEST.sha256" -print0 \
    | xargs -0 sha256sum 2>/dev/null | sort > "MANIFEST.sha256.tmp" \
    && mv "MANIFEST.sha256.tmp" "MANIFEST.sha256" )
ARTIFACT_COUNT="$(wc -l < "${MANIFEST}" | tr -d ' ')"
log "Hashed ${ARTIFACT_COUNT} artifacts into MANIFEST.sha256"

# --- 8. Package ----------------------------------------------------------------------------
TARBALL="${OUTPUT_BASE}/${CASE_ID}_${HOSTNAME_SAFE}_${STAMP}.triage.tar.gz"
tar -czf "${TARBALL}" -C "${OUTPUT_BASE}" "$(basename "${OUTDIR}")"
TARBALL_HASH="$(sha256sum "${TARBALL}" | awk '{print $1}')"

log "=== Collection complete ==="
log "Package:      ${TARBALL}"
log "Package hash: ${TARBALL_HASH}"
echo
echo "Triage package: ${TARBALL}"
echo "SHA-256:        ${TARBALL_HASH}"
echo "Record this hash in the case notes before moving the evidence off-host."
