#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Windows patch management simulation.
.DESCRIPTION
    Walks through a Windows Update cycle on any machine with PowerShell 7:
    check for updates, filter (security only / minimum severity), install with
    progress, handle failures, decide whether a restart is needed, and write a
    JSON report. Nothing on the machine is changed apart from the log and the
    report: the updates are mock objects, and the KB numbers are made up.

    The same steps on a real Windows server would use the PSWindowsUpdate
    module (Get-WindowsUpdate / Install-WindowsUpdate) or WSUS.
.PARAMETER SecurityOnly
    Install only updates flagged as security updates.
.PARAMETER MinimumSeverity
    Skip updates below this severity: Low, Moderate, Important or Critical.
.PARAMETER FailureRate
    Chance (0-100) that each install fails, to exercise the error handling.
.PARAMETER Seed
    Random seed, so a run can be repeated exactly. 0 = different every run.
.PARAMETER LogFile
    Default /var/log/windows-patch-sim.log; falls back to ~/.local/state/security-automation/
    when that is not writable.
.PARAMETER ReportDir
    Where the JSON report goes. Default: the folder the log is in.
.PARAMETER NoDelay
    Skip the short pauses that make the progress bar visible.
.EXAMPLE
    pwsh ./windows-patch-sim.ps1
.EXAMPLE
    pwsh ./windows-patch-sim.ps1 -SecurityOnly -MinimumSeverity Important -Seed 19
#>
[CmdletBinding()]
param(
    [switch]$SecurityOnly,
    [ValidateSet("Low", "Moderate", "Important", "Critical")]
    [string]$MinimumSeverity = "Low",
    [ValidateRange(0, 100)]
    [int]$FailureRate = 10,
    [int]$Seed = 0,
    [string]$LogFile = "/var/log/windows-patch-sim.log",
    [string]$ReportDir,
    [switch]$NoDelay
)

$ErrorActionPreference = "Continue"
$SeverityRank = @{ Low = 1; Moderate = 2; Important = 3; Critical = 4 }

function Resolve-LogFile {
    param([string]$Path)
    $dir = Split-Path -Parent $Path
    try {
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null }
        [System.IO.File]::AppendAllText($Path, "")   # throws if we cannot write here
        return $Path
    }
    catch {
        $state = if ($env:XDG_STATE_HOME) { $env:XDG_STATE_HOME } else { Join-Path $HOME ".local/state" }
        $fallbackDir = Join-Path $state "security-automation"
        New-Item -ItemType Directory -Path $fallbackDir -Force | Out-Null
        return (Join-Path $fallbackDir (Split-Path -Leaf $Path))
    }
}

function Write-LogMessage {
    param(
        [string]$Message,
        [ValidateSet("INFO", "WARN", "ERROR")]
        [string]$Level = "INFO"
    )
    $line = "[{0}] [{1}] {2}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Level, $Message
    Add-Content -Path $script:LogPath -Value $line
    switch ($Level) {
        "ERROR" { Write-Host $line -ForegroundColor Red }
        "WARN"  { Write-Host $line -ForegroundColor Yellow }
        default { Write-Host $line }
    }
}

function Test-WindowsUpdates {
    <#
    .SYNOPSIS
        Simulate a Windows Update scan and return the available updates.
    #>
    Write-LogMessage "Simulating Windows Update check..."
    # Mock catalogue. KB numbers are invented; the kinds of update are the
    # ones a real Patch Tuesday brings.
    $catalog = @(
        @{ KB = "KB5090011"; Title = "Cumulative Update for Windows Server (simulated)";            Security = $true;  SizeMB = 612; Severity = "Critical";  Restart = $true  }
        @{ KB = "KB5090023"; Title = "Security Update for .NET Framework 4.8.1 (simulated)";        Security = $true;  SizeMB = 74;  Severity = "Important"; Restart = $true  }
        @{ KB = "KB5090037"; Title = "Servicing Stack Update (simulated)";                          Security = $true;  SizeMB = 18;  Severity = "Critical";  Restart = $false }
        @{ KB = "KB5090042"; Title = "Security Update for Microsoft Edge (simulated)";              Security = $true;  SizeMB = 156; Severity = "Moderate";  Restart = $false }
        @{ KB = "KB5090058"; Title = "Security Intelligence Update for Defender (simulated)";       Security = $true;  SizeMB = 2;   Severity = "Low";       Restart = $false }
        @{ KB = "KB5090064"; Title = "Update for Windows Malicious Software Removal Tool (simulated)"; Security = $true;  SizeMB = 69;  Severity = "Important"; Restart = $false }
        @{ KB = "KB5090071"; Title = "Feature Update: Storage Spaces improvements (simulated)";     Security = $false; SizeMB = 245; Severity = "Low";       Restart = $true  }
        @{ KB = "KB5090089"; Title = "Driver Update: Network adapter (simulated)";                  Security = $false; SizeMB = 11;  Severity = "Moderate";  Restart = $false }
        @{ KB = "KB5090093"; Title = "Update for Windows Time service reliability (simulated)";     Security = $false; SizeMB = 5;   Severity = "Low";       Restart = $false }
    )
    $updates = foreach ($u in $catalog) {
        [PSCustomObject]@{
            KB               = $u.KB
            Title            = $u.Title
            IsSecurityUpdate = $u.Security
            SizeMB           = $u.SizeMB
            Severity         = $u.Severity
            RequiresRestart  = $u.Restart
            Status           = "Available"
        }
    }
    $sec = @($updates | Where-Object IsSecurityUpdate).Count
    Write-LogMessage ("Found {0} update(s): {1} security, {2} other, {3} MB in total" -f `
        $updates.Count, $sec, ($updates.Count - $sec), ($updates | Measure-Object SizeMB -Sum).Sum)
    return $updates
}

function Install-WindowsUpdates {
    <#
    .SYNOPSIS
        Simulate installing updates; returns the update objects with Status set.
    #>
    param(
        [array]$Updates,
        [switch]$SecurityOnly,
        [string]$MinimumSeverity = "Low",
        [int]$FailureRate = 10
    )
    $min = $SeverityRank[$MinimumSeverity]
    foreach ($u in $Updates) {
        if ($SecurityOnly -and -not $u.IsSecurityUpdate) { $u.Status = "Skipped (not security)" }
        elseif ($SeverityRank[$u.Severity] -lt $min)     { $u.Status = "Skipped (below $MinimumSeverity)" }
    }
    # Critical first: if the window closes half way, the worst holes are already shut.
    $queue = @($Updates | Where-Object Status -eq "Available" |
        Sort-Object @{ Expression = { $SeverityRank[$_.Severity] }; Descending = $true }, KB)
    Write-LogMessage ("Installing {0} of {1} update(s){2}" -f $queue.Count, $Updates.Count,
        $(if ($SecurityOnly) { " (security only)" } else { "" }))

    $i = 0
    foreach ($u in $queue) {
        $i++
        $pct = [int](($i - 1) / [math]::Max($queue.Count, 1) * 100)
        Write-Progress -Activity "Installing updates" -Status "$($u.KB) $($u.Title)" -PercentComplete $pct
        if (-not $NoDelay) { Start-Sleep -Milliseconds ([math]::Min(200 + $u.SizeMB, 900)) }
        if ((Get-Random -Minimum 0 -Maximum 100) -lt $FailureRate) {
            # 0x80070643 is the classic "fatal error during installation" code.
            $u.Status = "Failed (0x80070643)"
            Write-LogMessage ("[{0}/{1}] FAILED   {2} {3}" -f $i, $queue.Count, $u.KB, $u.Title) -Level ERROR
        }
        else {
            $u.Status = "Installed"
            Write-LogMessage ("[{0}/{1}] OK       {2} {3} ({4}, {5} MB)" -f $i, $queue.Count, $u.KB, $u.Title, $u.Severity, $u.SizeMB)
        }
    }
    Write-Progress -Activity "Installing updates" -Completed
    return $Updates
}

function Test-RestartRequired {
    <#
    .SYNOPSIS
        True when any update that was actually installed needs a restart.
    #>
    param([array]$Updates)
    $needs = @($Updates | Where-Object { $_.Status -eq "Installed" -and $_.RequiresRestart })
    if ($needs.Count -gt 0) {
        Write-LogMessage ("Restart required by: {0}" -f (($needs | ForEach-Object KB) -join ", ")) -Level WARN
        return $true
    }
    Write-LogMessage "No restart required"
    return $false
}

function Start-PatchManagement {
    param(
        [switch]$SecurityOnly,
        [string]$MinimumSeverity = "Low",
        [int]$FailureRate = 10
    )
    Write-LogMessage ("=== Patch management simulation started on {0} ===" -f [Environment]::MachineName)
    $updates = Test-WindowsUpdates
    $updates = Install-WindowsUpdates -Updates $updates -SecurityOnly:$SecurityOnly `
        -MinimumSeverity $MinimumSeverity -FailureRate $FailureRate
    $restart = Test-RestartRequired -Updates $updates

    $installed = @($updates | Where-Object Status -eq "Installed")
    $failed    = @($updates | Where-Object Status -like "Failed*")
    $skipped   = @($updates | Where-Object Status -like "Skipped*")
    $report = [ordered]@{
        Timestamp        = (Get-Date).ToString("s")
        Computer         = [Environment]::MachineName
        Simulated        = $true
        SecurityOnly     = [bool]$SecurityOnly
        MinimumSeverity  = $MinimumSeverity
        Available        = $updates.Count
        Installed        = $installed.Count
        Failed           = $failed.Count
        Skipped          = $skipped.Count
        RestartRequired  = $restart
        Compliant        = ($failed.Count -eq 0)
        Updates          = $updates
    }
    $dir = if ($script:ReportDir) { $script:ReportDir } else { Split-Path -Parent $script:LogPath }
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $reportFile = Join-Path $dir ("windows_patch_report_{0}.json" -f (Get-Date -Format "yyyyMMdd_HHmmss"))
    $report | ConvertTo-Json -Depth 4 | Set-Content -Path $reportFile -Encoding utf8

    Write-Host ""
    Write-Host "=== Patch summary ==="
    $updates | Format-Table KB, Severity, IsSecurityUpdate, SizeMB, Status -AutoSize | Out-String | Write-Host
    Write-LogMessage ("Installed {0}, failed {1}, skipped {2}; restart required: {3}" -f `
        $installed.Count, $failed.Count, $skipped.Count, $(if ($restart) { "yes" } else { "no" }))
    if ($failed.Count -gt 0) {
        Write-LogMessage ("Retry at the next maintenance window: {0}" -f (($failed | ForEach-Object KB) -join ", ")) -Level WARN
    }
    Write-LogMessage "Report: $reportFile"
    Write-LogMessage "=== Patch management simulation completed ==="
    return [PSCustomObject]$report
}

# ---- main -----------------------------------------------------------
$script:LogPath = Resolve-LogFile -Path $LogFile
$script:ReportDir = $ReportDir
if ($Seed -ne 0) { Get-Random -SetSeed $Seed | Out-Null }

try {
    $result = Start-PatchManagement -SecurityOnly:$SecurityOnly -MinimumSeverity $MinimumSeverity -FailureRate $FailureRate
    # Exit code: 0 everything installed, 1 something failed (so cron or a CI job notices).
    if ($result.Failed -gt 0) { exit 1 } else { exit 0 }
}
catch {
    Write-LogMessage "Patch simulation crashed: $($_.Exception.Message)" -Level ERROR
    exit 2
}
