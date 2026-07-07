<#
.SYNOPSIS
    Live-response forensic triage collector for Windows hosts.

.DESCRIPTION
    Collects volatile and high-value host artifacts during an incident, hashes every artifact
    for chain-of-custody, and packages the result into a single ZIP. Intended for early
    Identification/Containment on a Windows host suspected of compromise.

    Mirrors linux_triage.sh so an analyst has consistent triage across both platforms — the
    role calls for PowerShell, Python, and Bash, and incident response routinely spans mixed
    Windows/Linux estates.

.PARAMETER OutputBase
    Directory to write the collection into. Defaults to .\forensics-output. In a real IR this
    should be an attached external/removable volume, not the subject disk.

.PARAMETER CaseId
    Case identifier used in the output folder and package names.

.EXAMPLE
    .\Invoke-TriageCollection.ps1 -CaseId "CASE-1234"

.NOTES
    Run from an elevated PowerShell session (Run as Administrator) for full artifact coverage.
    Read-only with respect to the subject system; only writes under the output directory.
    Follows RFC 3227 order of volatility: volatile data before disk artifacts.
#>
[CmdletBinding()]
param(
    [string]$OutputBase = ".\forensics-output",
    [string]$CaseId = "UNSCOPED"
)

$ErrorActionPreference = "Continue"

# --- Setup ---------------------------------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warning "Not running as Administrator — some artifacts may be incomplete."
}

$hostSafe = ($env:COMPUTERNAME -replace '[^A-Za-z0-9_.-]', '_')
$stamp    = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$outDir   = Join-Path $OutputBase "$($CaseId)_$($hostSafe)_$stamp"
$logPath  = Join-Path $outDir "collection.log"

foreach ($sub in @("volatile", "network", "accounts", "persistence", "logs", "filesystem")) {
    New-Item -ItemType Directory -Force -Path (Join-Path $outDir $sub) | Out-Null
}

function Write-Log {
    param([string]$Message)
    $line = "[{0}] {1}" -f (Get-Date).ToUniversalTime().ToString("HH:mm:ssZ"), $Message
    $line | Tee-Object -FilePath $logPath -Append
}

# Run a scriptblock, capture output to a file, never abort the whole collection on error.
function Collect {
    param(
        [string]$OutFile,
        [scriptblock]$Action,
        [string]$Description
    )
    Write-Log "collect: $Description -> $OutFile"
    try {
        & $Action 2>&1 | Out-File -FilePath (Join-Path $outDir $OutFile) -Encoding utf8
    } catch {
        Write-Log "  (non-fatal) failed: $Description :: $($_.Exception.Message)"
    }
}

Write-Log "=== Windows triage collection start ==="
Write-Log "Case:      $CaseId"
Write-Log "Host:      $env:COMPUTERNAME"
Write-Log "Collector: $env:USERNAME (Admin=$isAdmin)"
Write-Log "Output:    $outDir"

# --- 1. Volatile ---------------------------------------------------------------------------
Write-Log "--- Volatile data ---"
Collect "volatile\datetime.txt"      { Get-Date -Format o; "UTC: " + (Get-Date).ToUniversalTime().ToString("o") } "current time"
Collect "volatile\processes.txt"     { Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CommandLine, CreationDate | Sort-Object ProcessId | Format-Table -AutoSize } "processes with command lines"
Collect "volatile\services.txt"      { Get-CimInstance Win32_Service | Select-Object Name, State, StartMode, StartName, PathName | Format-Table -AutoSize } "services"
Collect "volatile\logged_on.txt"     { query user 2>&1; Get-CimInstance Win32_LoggedOnUser } "logged-on users"
Collect "volatile\sessions.txt"      { qwinsta 2>&1 } "sessions"

# --- 2. Network ----------------------------------------------------------------------------
Write-Log "--- Network ---"
Collect "network\connections.txt"    { Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess | Sort-Object State | Format-Table -AutoSize } "tcp connections"
Collect "network\listeners.txt"      { Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess | Format-Table -AutoSize } "listening ports"
Collect "network\ipconfig.txt"       { ipconfig /all } "ip configuration"
Collect "network\dns_cache.txt"      { Get-DnsClientCache | Format-Table -AutoSize } "dns cache"
Collect "network\arp.txt"            { Get-NetNeighbor | Format-Table -AutoSize } "arp/neighbor cache"
Collect "network\firewall.txt"       { Get-NetFirewallProfile | Format-List; Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow | Select-Object DisplayName, Profile | Format-Table -AutoSize } "firewall inbound allows"

# --- 3. Accounts ---------------------------------------------------------------------------
Write-Log "--- Accounts ---"
Collect "accounts\local_users.txt"   { Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, SID | Format-Table -AutoSize } "local users"
Collect "accounts\administrators.txt" { Get-LocalGroupMember -Group "Administrators" | Format-Table -AutoSize } "local administrators group"
Collect "accounts\rdp_users.txt"     { Get-LocalGroupMember -Group "Remote Desktop Users" 2>&1 } "rdp users"

# --- 4. Persistence ------------------------------------------------------------------------
Write-Log "--- Persistence ---"
Collect "persistence\scheduled_tasks.txt" { Get-ScheduledTask | Where-Object State -ne "Disabled" | Select-Object TaskName, TaskPath, State | Format-Table -AutoSize } "scheduled tasks"
Collect "persistence\run_keys.txt" {
    $paths = @(
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    )
    foreach ($p in $paths) {
        "== $p =="
        Get-ItemProperty -Path $p -ErrorAction SilentlyContinue | Format-List
    }
} "autorun registry keys"
Collect "persistence\startup_folder.txt" { Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup" -ErrorAction SilentlyContinue | Format-Table -AutoSize } "startup folder"
Collect "persistence\wmi_subscriptions.txt" { Get-CimInstance -Namespace root\subscription -ClassName __EventFilter -ErrorAction SilentlyContinue | Format-List } "wmi event subscriptions"

# --- 5. Logs (recent security-relevant events) ---------------------------------------------
Write-Log "--- Event logs (recent) ---"
Collect "logs\security_logons.txt" {
    Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4624, 4625, 4672; StartTime = (Get-Date).AddDays(-2) } -MaxEvents 1000 -ErrorAction SilentlyContinue |
        Select-Object TimeCreated, Id, @{n="Msg";e={ ($_.Message -split "`n")[0] }} | Format-Table -AutoSize -Wrap
} "logon events (4624/4625/4672)"
Collect "logs\powershell_ops.txt" {
    Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 500 -ErrorAction SilentlyContinue |
        Select-Object TimeCreated, Id, @{n="Msg";e={ ($_.Message -split "`n")[0] }} | Format-Table -AutoSize -Wrap
} "powershell operational log"
Collect "logs\system_recent.txt" { Get-WinEvent -LogName System -MaxEvents 500 -ErrorAction SilentlyContinue | Select-Object TimeCreated, Id, ProviderName, LevelDisplayName | Format-Table -AutoSize } "system log"

# --- 6. Filesystem indicators --------------------------------------------------------------
Write-Log "--- Filesystem ---"
Collect "filesystem\recent_exe.txt" {
    Get-ChildItem -Path C:\Users, C:\ProgramData, $env:TEMP -Recurse -Include *.exe, *.dll, *.ps1, *.bat -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-2) } |
        Select-Object FullName, LastWriteTime, Length | Format-Table -AutoSize
} "recently written executables/scripts"
Collect "filesystem\temp_listing.txt" { Get-ChildItem $env:TEMP, C:\Windows\Temp -ErrorAction SilentlyContinue | Format-Table -AutoSize } "temp directories"

# --- 7. Hash everything for chain of custody ----------------------------------------------
Write-Log "--- Hashing artifacts (SHA-256) ---"
$manifest = Join-Path $outDir "MANIFEST.sha256"
$artifacts = Get-ChildItem -Path $outDir -Recurse -File | Where-Object { $_.Name -ne "MANIFEST.sha256" }
$artifacts | ForEach-Object {
    $h = Get-FileHash -Path $_.FullName -Algorithm SHA256
    $rel = $_.FullName.Substring($outDir.Length + 1)
    "{0}  {1}" -f $h.Hash.ToLower(), $rel
} | Sort-Object | Out-File -FilePath $manifest -Encoding ascii
Write-Log "Hashed $($artifacts.Count) artifacts into MANIFEST.sha256"

# --- 8. Package ----------------------------------------------------------------------------
$zipPath = Join-Path $OutputBase "$($CaseId)_$($hostSafe)_$stamp.triage.zip"
Compress-Archive -Path $outDir -DestinationPath $zipPath -Force
$zipHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLower()

Write-Log "=== Collection complete ==="
Write-Log "Package:      $zipPath"
Write-Log "Package hash: $zipHash"

Write-Host ""
Write-Host "Triage package: $zipPath"
Write-Host "SHA-256:        $zipHash"
Write-Host "Record this hash in the case notes before moving the evidence off-host."
