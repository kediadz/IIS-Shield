<#
.SYNOPSIS
    IIS-Shield - Zero-Impact, Read-Only Security Assessment & Threat Hunting Tool for IIS, ASP.NET, Exchange & OOS.
.DESCRIPTION
    Inspired by Purple Knight and PingCastle, IIS-Shield evaluates Windows IIS/ASP.NET/Exchange servers
    against active exploitation campaigns (CVE-2026-142748 / NemesIIS, CVE-2026-105519 / IIS OOB,
    iis2bleed, and ARTEX agentic offensive frameworks).

    It produces a 0-100 Security Score (A-F Grade), an interactive offline HTML executive dashboard,
    a CSV findings export, and an un-truncated Raw Evidence (.txt) log file for SOC/IR handoff.

    SAFETY GUARANTEE:
      - 100% Read-Only on production services, registry, and IIS configuration.
      - Runs at BelowNormal CPU priority to protect production workloads.
      - Reads active IIS/HTTPERR logs using non-locking FileShare.ReadWrite streaming.
.PARAMETER Mode
    Execution mode: Interactive (default), Fast, LogsOnly, or Deep.
.PARAMETER LookbackDays
    Number of days to inspect in Event Logs, filesystem artifacts, and IIS/HTTPERR logs (1-90, default: 5).
.PARAMETER ExtraLogPaths
    Optional additional IIS log directories to scan alongside auto-discovered paths.
.PARAMETER FrontEndOnly
    Limits IIS log scanning to W3SVC1 (front-end) directories for faster triage on Exchange servers.
.PARAMETER OutputDir
    Directory where HTML, CSV, and Raw Evidence reports are saved (default: %TEMP%\IIS-Shield).
.PARAMETER NoReportFile
    Prints results to the console only without writing any report files to disk.
.EXAMPLE
    .\Invoke-IISShield.ps1
.EXAMPLE
    .\Invoke-IISShield.ps1 -Mode Fast -LookbackDays 5
.EXAMPLE
    .\Invoke-IISShield.ps1 -Mode LogsOnly -LookbackDays 4 -FrontEndOnly
.EXAMPLE
    .\Invoke-IISShield.ps1 -Mode Deep -LookbackDays 7 -OutputDir "C:\Reports"
.NOTES
    License : MIT
    Version : 4.0.1
    Requires: Windows PowerShell 5.1+ or PowerShell 7+ (Run as Administrator)
#>

[CmdletBinding()]
param(
    [ValidateSet('Interactive', 'Fast', 'LogsOnly', 'Deep')]
    [string]$Mode = 'Interactive',

    [ValidateRange(1, 90)]
    [int]$LookbackDays = 5,

    [string[]]$ExtraLogPaths = @(),

    [switch]$FrontEndOnly,

    [string]$OutputDir = "$env:TEMP\IIS-Shield",

    [switch]$NoReportFile
)

$ErrorActionPreference = 'SilentlyContinue'

# Drop CPU priority to BelowNormal to guarantee zero production impact
$Script:CurrentProc  = [System.Diagnostics.Process]::GetCurrentProcess()
$Script:OrigPriority = $Script:CurrentProc.PriorityClass
try { $Script:CurrentProc.PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal } catch { }

$Script:ToolVersion    = '4.0.1'
$Script:ComputerName   = $env:COMPUTERNAME
$Script:RunTime        = Get-Date
$Script:CutoffDate     = $Script:RunTime.AddDays(-$LookbackDays)
$Script:Findings       = New-Object System.Collections.Generic.List[PSObject]
$Script:RawEvidence    = New-Object System.Text.StringBuilder
$Script:AttackerMap    = @{}
$Script:CompromiseFlag = $false

# Category Scores (Purple Knight / PingCastle Style Pillars)
$Script:PillarScores = [ordered]@{
    'Patch & Reboot Posture'       = 100
    'Runtime & Process Integrity'  = 100
    'Persistence & Hardening'      = 100
    'Exploit Forensics (IIS Logs)' = 100
}

#region --- Core Helpers & Scoring Engine ---
function Test-PillarSkipped {
    param([string]$PillarName)
    if ($Mode -eq 'Fast' -and $PillarName -eq 'Exploit Forensics (IIS Logs)') { return $true }
    if ($Mode -eq 'LogsOnly' -and $PillarName -ne 'Exploit Forensics (IIS Logs)') { return $true }
    return $false
}

function Add-Deduction {
    param(
        [string]$Pillar,
        [int]$Points
    )
    if ($Script:PillarScores.Contains($Pillar) -and $Points -gt 0) {
        $Script:PillarScores[$Pillar] = [Math]::Max(0, $Script:PillarScores[$Pillar] - $Points)
    }
}

function Add-Finding {
    param(
        [ValidateSet('CRITICAL', 'HIGH', 'MEDIUM', 'INFO', 'OK')]
        [string]$Severity,
        [string]$Pillar,
        [string]$CheckId,
        [string]$Title,
        [string]$Details,
        [string]$Remediation = '',
        [string]$Source = '',
        [int]$ScorePenalty = 0,
        [switch]$FlagCompromise
    )

    if ($ScorePenalty -gt 0) { Add-Deduction -Pillar $Pillar -Points $ScorePenalty }
    if ($FlagCompromise) { $Script:CompromiseFlag = $true }

    $Script:Findings.Add([PSCustomObject]@{
        Timestamp   = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Server      = $Script:ComputerName
        Severity    = $Severity
        Pillar      = $Pillar
        CheckId     = $CheckId
        Title       = $Title
        Details     = $Details
        Remediation = $Remediation
        Source      = $Source
    })

    $color = switch ($Severity) {
        'CRITICAL' { 'Red' }
        'HIGH'     { 'Magenta' }
        'MEDIUM'   { 'Yellow' }
        'INFO'     { 'Cyan' }
        'OK'       { 'Green' }
    }
    Write-Host ("[{0,-8}] [{1}] {2}" -f $Severity, $CheckId, $Title) -ForegroundColor $color
    if ($Details) {
        Write-Host ("           -> {0}" -f $Details) -ForegroundColor Gray
    }
}

function Write-Banner {
    param([string]$Text)
    Write-Host ""
    Write-Host ("=" * 80) -ForegroundColor DarkCyan
    Write-Host ("  [{0}] {1}" -f (Get-Date).ToString('HH:mm:ss'), $Text) -ForegroundColor White
    Write-Host ("=" * 80) -ForegroundColor DarkCyan
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Expand-PathSafe {
    param([string]$Val)
    if ([string]::IsNullOrWhiteSpace($Val)) { return $null }
    return [System.Environment]::ExpandEnvironmentVariables($Val.Trim()).TrimEnd('\')
}

function Optimize-DirectoryList {
    param([System.Collections.Generic.IEnumerable[string]]$Paths)
    $sorted = @($Paths | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                ForEach-Object { $_.TrimEnd('\') } |
                Sort-Object { $_.Length }, { $_ } -Unique)
    $dedup = New-Object System.Collections.Generic.List[string]
    foreach ($p in $sorted) {
        $covered = $false
        foreach ($parent in $dedup) {
            if ($p.Equals($parent, [StringComparison]::OrdinalIgnoreCase) -or
                $p.StartsWith(($parent + '\'), [StringComparison]::OrdinalIgnoreCase)) {
                $covered = $true
                break
            }
        }
        if (-not $covered) { $dedup.Add($p) }
    }
    return $dedup
}

function Get-OverallAssessment {
    if ($Mode -eq 'LogsOnly') {
        $score = $Script:PillarScores['Exploit Forensics (IIS Logs)']
    } elseif ($Mode -eq 'Fast') {
        $score = [int][Math]::Round(
            ($Script:PillarScores['Patch & Reboot Posture'] * 0.45) +
            ($Script:PillarScores['Runtime & Process Integrity'] * 0.30) +
            ($Script:PillarScores['Persistence & Hardening'] * 0.25)
        )
    } else {
        $score = [int][Math]::Round(
            ($Script:PillarScores['Patch & Reboot Posture'] * 0.35) +
            ($Script:PillarScores['Runtime & Process Integrity'] * 0.25) +
            ($Script:PillarScores['Persistence & Hardening'] * 0.20) +
            ($Script:PillarScores['Exploit Forensics (IIS Logs)'] * 0.20)
        )
    }

    if ($Script:CompromiseFlag -and $score -gt 25) { $score = 25 }

    $grade = if ($score -ge 90) { 'A' }
             elseif ($score -ge 75) { 'B' }
             elseif ($score -ge 60) { 'C' }
             elseif ($score -ge 40) { 'D' }
             else { 'F' }

    $label = switch ($grade) {
        'A' { 'Strong Posture (No Compromise Detected)' }
        'B' { 'Good Posture (Minor Review Recommended)' }
        'C' { 'Moderate Risk (Action Required)' }
        'D' { 'High Risk (Urgent Remediation Required)' }
        'F' { 'Critical Risk (Immediate Incident Response)' }
    }

    return [PSCustomObject]@{ Score = $score; Grade = $grade; Label = $label }
}
#endregion

#region --- Discovery ---
function Get-IISDiscovery {
    $rawLogDirs  = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
    $rawSiteDirs = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
    $rawHttpErr  = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
    $iisFound    = $false

    $appHost = "$env:windir\System32\inetsrv\config\applicationHost.config"
    if (Test-Path -LiteralPath $appHost) {
        $iisFound = $true
        try {
            [xml]$xml = Get-Content -LiteralPath $appHost -Raw -ErrorAction Stop
            foreach ($node in $xml.SelectNodes('//siteDefaults/logFile[@directory] | //sites/site/logFile[@directory] | //log/centralW3CLogFile[@directory]')) {
                $d = Expand-PathSafe $node.GetAttribute('directory')
                if ($d -and (Test-Path -LiteralPath $d)) { [void]$rawLogDirs.Add($d) }
            }
            foreach ($vd in $xml.SelectNodes('//sites/site/application/virtualDirectory[@physicalPath]')) {
                $p = Expand-PathSafe $vd.GetAttribute('physicalPath')
                if ($p -and (Test-Path -LiteralPath $p)) { [void]$rawSiteDirs.Add($p) }
            }
        } catch {
            Add-Finding -Severity 'MEDIUM' -Pillar 'Persistence & Hardening' -CheckId 'DISC-001' `
                -Title 'Unable to parse applicationHost.config' -Details $_.Exception.Message -Source $appHost
        }
    }

    if (Test-Path -LiteralPath "$env:SystemDrive\inetpub\logs\LogFiles") {
        [void]$rawLogDirs.Add("$env:SystemDrive\inetpub\logs\LogFiles")
    }
    foreach ($ep in $ExtraLogPaths) {
        $ex = Expand-PathSafe $ep
        if ($ex -and (Test-Path -LiteralPath $ex)) { [void]$rawLogDirs.Add($ex) }
    }

    $httpReg = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -Name 'ErrorLoggingDir' -ErrorAction SilentlyContinue
    if ($httpReg -and $httpReg.ErrorLoggingDir) {
        $baseErr = Expand-PathSafe $httpReg.ErrorLoggingDir
        $subErr  = Join-Path $baseErr 'HTTPERR'
        if (Test-Path -LiteralPath $subErr) { [void]$rawHttpErr.Add($subErr) }
        elseif (Test-Path -LiteralPath $baseErr) { [void]$rawHttpErr.Add($baseErr) }
    }
    if (Test-Path -LiteralPath "$env:windir\System32\LogFiles\HTTPERR") {
        [void]$rawHttpErr.Add("$env:windir\System32\LogFiles\HTTPERR")
    }

    # Auto-discover Exchange Server & Office Online Server web roots (optional bonus)
    $exSetup = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' -Name 'MsiInstallPath' -ErrorAction SilentlyContinue
    if ($exSetup -and $exSetup.MsiInstallPath) {
        foreach ($sub in @('FrontEnd\HttpProxy', 'ClientAccess')) {
            $p = Join-Path $exSetup.MsiInstallPath $sub
            if (Test-Path -LiteralPath $p) { [void]$rawSiteDirs.Add($p) }
        }
    }
    foreach ($oos in @("$env:ProgramFiles\Microsoft Office Web Apps", "$env:ProgramFiles\Microsoft Office Online Server")) {
        if (Test-Path -LiteralPath $oos) { [void]$rawSiteDirs.Add($oos) }
    }

    return [PSCustomObject]@{
        IISInstalled   = $iisFound
        LogDirectories = Optimize-DirectoryList $rawLogDirs
        SitePaths      = Optimize-DirectoryList $rawSiteDirs
        HttpErrDirs    = Optimize-DirectoryList $rawHttpErr
    }
}
#endregion

#region --- Pillar 1: Patch & Reboot Posture ---
function Invoke-PatchAndRebootAssessment {
    Write-Banner "PILLAR 1: Patch Level (CVE-2026-142748 & CVE-2026-105519) & Reboot Verification"
    $pillar = 'Patch & Reboot Posture'

    $netKBs = @(
        'KB5137282',                         # Server 2025 / Win11 24H2-25H2
        'KB5137287', 'KB5137284',            # Server 2022
        'KB5137290', 'KB5137289',            # Server 2019 / Win10 1809
        'KB5134786', 'KB5137295',            # Server 2016 / Win10 1607
        'KB5137288', 'KB5137285',            # Win10 21H2-22H2
        'KB5137299', 'KB5137297', 'KB5138063', 'KB5137286'
    )
    $iisOobKBs = @(
        'KB5143580', 'KB5143588',            # Server 2025
        'KB5143584',                         # Server 2022
        'KB5143582',                         # Server 2019
        'KB5143581',                         # Server 2016
        'KB5143583', 'KB5143579', 'KB5143587', 'KB5143578'
    )

    $os       = Get-CimInstance -ClassName Win32_OperatingSystem
    $lastBoot = $os.LastBootUpTime
    $cv       = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build    = [int]$cv.CurrentBuildNumber
    $ubr      = if ($null -ne $cv.UBR) { [int]$cv.UBR } else { 0 }
    $fullBld  = "$build.$ubr"
    $isServer = ($os.Caption -match 'Server')

    Add-Finding -Severity 'INFO' -Pillar $pillar -CheckId 'PAT-001' `
        -Title "OS Version: $($os.Caption) (Build $fullBld)" `
        -Details ("Last System Boot: {0}" -f $lastBoot.ToString('yyyy-MM-dd HH:mm:ss'))

    if ($isServer -and $build -lt 14393) {
        Add-Finding -Severity 'CRITICAL' -Pillar $pillar -CheckId 'PAT-002' `
            -Title 'End-of-Life Windows Server Detected (No Security Patches Available)' `
            -Details "Build $fullBld does not receive December 2026 security updates." `
            -Remediation 'Isolate server from external exposure, apply WAF rules, and migrate to a supported OS.' `
            -ScorePenalty 75
        return
    }

    $hotfixes = @(Get-HotFix | Where-Object { $_.HotFixID })
    $netMatch = @($hotfixes | Where-Object { $netKBs -contains $_.HotFixID })
    $iisMatch = @($hotfixes | Where-Object { $iisOobKBs -contains $_.HotFixID })

    $iisFixedByUbr = $false
    if ($isServer) {
        switch ($build) {
            14393 { if ($ubr -ge 9784)  { $iisFixedByUbr = $true } }
            17763 { if ($ubr -ge 9625)  { $iisFixedByUbr = $true } }
            20348 { if ($ubr -ge 6019)  { $iisFixedByUbr = $true } }
            26100 { if ($ubr -ge 33922) { $iisFixedByUbr = $true } }
        }
    }

    if ($netMatch.Count -gt 0) {
        $kbTxt = ($netMatch | ForEach-Object { "$($_.HotFixID) ($($_.InstalledOn.ToString('yyyy-MM-dd')))" }) -join '; '
        Add-Finding -Severity 'OK' -Pillar $pillar -CheckId 'PAT-003' `
            -Title 'CVE-2026-142748 (NemesIIS / .NET Framework) Patch Installed' -Details $kbTxt
    } else {
        Add-Finding -Severity 'CRITICAL' -Pillar $pillar -CheckId 'PAT-003' `
            -Title 'Missing CVE-2026-142748 (NemesIIS / .NET Framework) Security Update' `
            -Details 'None of the December 8, 2026 .NET Framework security KBs were detected via Get-HotFix.' `
            -Remediation 'Install the December 8, 2026 .NET Framework security update immediately and perform a full server reboot.' `
            -ScorePenalty 45
    }

    if ($iisMatch.Count -gt 0 -or $iisFixedByUbr) {
        $det = if ($iisMatch.Count -gt 0) {
            ($iisMatch | ForEach-Object { "$($_.HotFixID) ($($_.InstalledOn.ToString('yyyy-MM-dd')))" }) -join '; '
        } else { "Verified via OS Build/UBR ($fullBld)" }
        Add-Finding -Severity 'OK' -Pillar $pillar -CheckId 'PAT-004' `
            -Title 'CVE-2026-105519 (IIS Out-of-Band) Patch Installed' -Details $det
    } else {
        Add-Finding -Severity 'CRITICAL' -Pillar $pillar -CheckId 'PAT-004' `
            -Title 'Missing CVE-2026-105519 (IIS Out-of-Band) Security Update' `
            -Details "December 10, 2026 OOB IIS KB not found and Build $fullBld is below remediated UBR." `
            -Remediation 'Install the December 10, 2026 Out-of-Band Windows/IIS security update and perform a full server reboot.' `
            -ScorePenalty 45
    }

    # Reboot Verification
    $pendingFlags = New-Object System.Collections.Generic.List[string]
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pendingFlags.Add('CBS\RebootPending') }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pendingFlags.Add('WU\RebootRequired') }

    $patchDates = @($netMatch + $iisMatch | Where-Object { $_.InstalledOn -is [datetime] } | ForEach-Object { $_.InstalledOn })
    $newestPatch = if ($patchDates.Count -gt 0) { ($patchDates | Sort-Object -Descending | Select-Object -First 1) } else { $null }

    if ($pendingFlags.Count -gt 0 -or ($newestPatch -and $lastBoot.Date -lt $newestPatch.Date)) {
        $reason = if ($pendingFlags.Count -gt 0) { "Pending Flags: $($pendingFlags -join ', ')" } else { "Newest patch ($($newestPatch.ToString('yyyy-MM-dd'))) is newer than LastBoot ($($lastBoot.ToString('yyyy-MM-dd HH:mm')))" }
        Add-Finding -Severity 'HIGH' -Pillar $pillar -CheckId 'PAT-005' `
            -Title 'Full Server Reboot Required to Activate Security Patches' `
            -Details $reason `
            -Remediation 'Restarting IIS or recycling AppPools is NOT sufficient. Schedule an immediate full OS reboot.' `
            -ScorePenalty 25
    } else {
        Add-Finding -Severity 'OK' -Pillar $pillar -CheckId 'PAT-005' `
            -Title 'No Pending Reboot Flags Detected' `
            -Details ("CBS/Windows Update reboot keys are clean. Last boot: {0}" -f $lastBoot.ToString('yyyy-MM-dd HH:mm:ss'))
    }
}
#endregion

#region --- Pillar 2: Runtime & Process Integrity ---
function Invoke-RuntimeAndEventAssessment {
    Write-Banner ("PILLAR 2: Runtime Processes, Network Telemetry & Event Logs (Last {0} Days)" -f $LookbackDays)
    $pillar = 'Runtime & Process Integrity'

    # 2A. Live w3wp.exe child processes and network connections
    $allProcs  = @(Get-CimInstance -ClassName Win32_Process)
    $w3wpProcs = @($allProcs | Where-Object { $_.Name -ieq 'w3wp.exe' })

    if ($w3wpProcs.Count -gt 0) {
        $w3wpPids = @($w3wpProcs | ForEach-Object { $_.ProcessId })
        $children = @($allProcs | Where-Object { $w3wpPids -contains $_.ParentProcessId })

        if ($children.Count -gt 0) {
            foreach ($c in $children) {
                $isBad = ($c.Name -match '(?i)^(cmd|powershell|pwsh|vbc|csc|srv|whoami|net|net1|nltest|certutil|bitsadmin|mshta|wscript|cscript|gp|PrintSpoofer|GodPotato)\.exe$')
                if ($isBad) {
                    Add-Finding -Severity 'CRITICAL' -Pillar $pillar -CheckId 'RUN-001' `
                        -Title ("Active Suspicious Child Process under w3wp.exe: {0} (PID: {1})" -f $c.Name, $c.ProcessId) `
                        -Details ("ParentPID: {0} | CommandLine: {1}" -f $c.ParentProcessId, $c.CommandLine) `
                        -Remediation 'Isolate host immediately, capture memory/process dump, and initiate incident response.' `
                        -ScorePenalty 60 -FlagCompromise
                } else {
                    Add-Finding -Severity 'MEDIUM' -Pillar $pillar -CheckId 'RUN-001' `
                        -Title ("Child Process under w3wp.exe: {0} (PID: {1})" -f $c.Name, $c.ProcessId) `
                        -Details ("ParentPID: {0} | CommandLine: {1}" -f $c.ParentProcessId, $c.CommandLine) `
                        -Remediation 'Verify whether this child process is expected for your hosted application.' -ScorePenalty 10
                }
            }
        } else {
            Add-Finding -Severity 'OK' -Pillar $pillar -CheckId 'RUN-001' `
                -Title ("No Suspicious Live Child Processes under w3wp.exe ({0} workers active)" -f $w3wpPids.Count) `
                -Details ("Active w3wp PIDs: {0}" -f ($w3wpPids -join ', '))
        }

        # Exclude Loopback, Unspecified, IPv6 Link-Local, APIPA (169.254.0.0/16), and RFC1918 Private ranges
        $conns = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object {
            ($w3wpPids -contains $_.OwningProcess) -and
            ($_.State -in @('Established', 'SynSent')) -and
            ($_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0|::|fe80:|169\.254\.)')
        })

        $publicConns = @($conns | Where-Object { $_.RemoteAddress -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)' })
        foreach ($pc in $publicConns) {
            Add-Finding -Severity 'HIGH' -Pillar $pillar -CheckId 'RUN-002' `
                -Title ("Outbound Public IP Connection from w3wp.exe: {0}:{1}" -f $pc.RemoteAddress, $pc.RemotePort) `
                -Details ("PID: {0} | LocalPort: {1} | State: {2}" -f $pc.OwningProcess, $pc.LocalPort, $pc.State) `
                -Remediation 'Verify destination IP reputation; w3wp.exe initiating outbound connections can indicate C2 or exfiltration.' `
                -ScorePenalty 20
        }

        $lateralConns = @($conns | Where-Object { $_.RemotePort -in @(445, 6379, 5985, 5986) })
        foreach ($lc in $lateralConns) {
            Add-Finding -Severity 'HIGH' -Pillar $pillar -CheckId 'RUN-003' `
                -Title ("Potential Lateral Movement Port from w3wp.exe: {0}:{1}" -f $lc.RemoteAddress, $lc.RemotePort) `
                -Details ("PID: {0} | State: {1} (SMB/Redis/WinRM)" -f $lc.OwningProcess, $lc.State) `
                -Remediation 'Investigate whether the web application legitimately connects to SMB (445), Redis (6379), or WinRM.' `
                -ScorePenalty 20
        }

        if ($publicConns.Count -eq 0 -and $lateralConns.Count -eq 0) {
            Add-Finding -Severity 'OK' -Pillar $pillar -CheckId 'RUN-002' `
                -Title 'No Suspicious Outbound or Lateral Connections from w3wp.exe' `
                -Details ("Internal/link-local connections excluded; active RFC1918 sessions: {0}" -f $conns.Count)
        }
    } else {
        Add-Finding -Severity 'INFO' -Pillar $pillar -CheckId 'RUN-001' -Title 'No Running w3wp.exe Worker Processes' -Details 'IIS worker processes are currently idle or stopped.'
    }

    # 2B. Fast Pre-Filtered Event Log Hunt (Security 4688 & Sysmon 1)
    $suspectChildRegex = [regex]::new('\\(vbc|cmd|powershell|pwsh|srv|whoami|hostname|ipconfig|tasklist|netstat|net|net1|route|nltest|certutil|bitsadmin|mshta|wscript|cscript|curl|gp|netsvc)\.exe$', 'IgnoreCase,Compiled')
    $artexCmdRegex     = [regex]::new('(artex|printspoofer|godpotato|sweetpotato|juicypotato|x509cert|sh\.aspx|machinekey|echo\s+artex)', 'IgnoreCase,Compiled')
    $reconCmdRegex     = [regex]::new('\b(whoami|netstat\s+-ano|route\s+print|net\s+user|tasklist|ipconfig|nltest)\b', 'IgnoreCase,Compiled')
    $procHits  = 0
    $evScanned = 0

    $oldestSec = Get-WinEvent -LogName Security -Oldest -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($oldestSec -and $oldestSec.TimeCreated -gt $Script:CutoffDate) {
        Add-Finding -Severity 'INFO' -Pillar $pillar -CheckId 'RUN-004' `
            -Title 'Security Event Log Retention Shorter Than Lookback Window' `
            -Details ("Oldest Security event is {0}. Ensure events are forwarded to a SIEM or increase local log size." -f $oldestSec.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) `
            -Remediation 'Cross-check historical 4688/Sysmon telemetry in your SIEM/EDR for the full lookback window.'
    }

    Write-Host "  [*] Scanning Security Event ID 4688 (fast memory pre-filter)..." -ForegroundColor DarkGray
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Script:CutoffDate } -ErrorAction Stop | ForEach-Object {
            $evScanned++
            $candidate = $false
            foreach ($prop in $_.Properties) {
                $v = [string]$prop.Value
                if ($v.IndexOf('w3wp', [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                    $v.IndexOf('artex', [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                    $v.IndexOf('printspoofer', [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                    $v.IndexOf('godpotato', [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                    $v.IndexOf('sh.aspx', [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    $candidate = $true; break
                }
            }
            if (-not $candidate) { return }

            [xml]$evXml = $_.ToXml()
            $map = @{}
            foreach ($d in $evXml.Event.EventData.Data) { if ($d.Name) { $map[$d.Name] = $d.'#text' } }
            $parent = [string]$map['ParentProcessName']
            $child  = [string]$map['NewProcessName']
            $cmd    = [string]$map['CommandLine']

            if ($artexCmdRegex.IsMatch($cmd) -or ($child -match '(?i)(printspoofer|godpotato|gp\.exe)')) {
                $procHits++
                Add-Finding -Severity 'CRITICAL' -Pillar $pillar -CheckId 'RUN-005' `
                    -Title ("ARTEX / Post-Exploitation Tool Signature in 4688: {0}" -f (Split-Path $child -Leaf)) `
                    -Details ("Time: {0} | Parent: {1} | Cmd: {2}" -f $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $parent, $cmd) `
                    -Remediation 'High-fidelity compromise indicator. Isolate host, rotate machineKey & Exchange Auth Certs, and launch full IR.' `
                    -Source 'Security:4688' -ScorePenalty 70 -FlagCompromise
            } elseif (($parent -match '(?i)\\w3wp\.exe$') -and ($suspectChildRegex.IsMatch($child) -or $reconCmdRegex.IsMatch($cmd))) {
                $procHits++
                $isVbc = ($child -match '(?i)\\vbc\.exe$')
                $sev   = if ($isVbc) { 'HIGH' } else { 'CRITICAL' }
                $pen   = if ($isVbc) { 25 } else { 60 }
                Add-Finding -Severity $sev -Pillar $pillar -CheckId 'RUN-005' `
                    -Title ("w3wp.exe Spawned Suspicious Process: {0}" -f (Split-Path $child -Leaf)) `
                    -Details ("Time: {0} | Cmd: {1}" -f $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $cmd) `
                    -Remediation 'Correlate timestamp with IIS logs and Temporary ASP.NET Files for NemesIIS runtime compilation exploitation.' `
                    -Source 'Security:4688' -ScorePenalty $pen -FlagCompromise:(-not $isVbc)
            }
        }
    } catch { }

    $sysmonLog = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue
    if ($sysmonLog -and $sysmonLog.IsEnabled) {
        Write-Host "  [*] Scanning Sysmon Event ID 1..." -ForegroundColor DarkGray
        try {
            Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $Script:CutoffDate } -ErrorAction Stop | ForEach-Object {
                $candidate = $false
                foreach ($prop in $_.Properties) {
                    $v = [string]$prop.Value
                    if ($v.IndexOf('w3wp', [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                        $v.IndexOf('artex', [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                        $v.IndexOf('printspoofer', [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                        $v.IndexOf('godpotato', [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                        $candidate = $true; break
                    }
                }
                if (-not $candidate) { return }

                [xml]$evXml = $_.ToXml()
                $map = @{}
                foreach ($d in $evXml.Event.EventData.Data) { if ($d.Name) { $map[$d.Name] = $d.'#text' } }
                $parent = [string]$map['ParentImage']
                $child  = [string]$map['Image']
                $cmd    = [string]$map['CommandLine']

                if ($artexCmdRegex.IsMatch($cmd) -or (($parent -match '(?i)\\w3wp\.exe$') -and ($suspectChildRegex.IsMatch($child) -or $reconCmdRegex.IsMatch($cmd)))) {
                    $procHits++
                    $isCrit = $artexCmdRegex.IsMatch($cmd) -or ($child -notmatch '(?i)\\vbc\.exe$')
                    Add-Finding -Severity $(if ($isCrit) {'CRITICAL'} else {'HIGH'}) -Pillar $pillar -CheckId 'RUN-006' `
                        -Title ("Sysmon Suspicious Chain: {0} -> {1}" -f (Split-Path $parent -Leaf), (Split-Path $child -Leaf)) `
                        -Details ("Time: {0} | Cmd: {1}" -f $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $cmd) `
                        -Remediation 'Correlate with IIS logs immediately and check for webshells or stolen credentials.' `
                        -Source 'Sysmon:1' -ScorePenalty $(if ($isCrit) {60} else {25}) -FlagCompromise:$isCrit
                }
            }
        } catch { }
    }

    if ($procHits -eq 0) {
        Add-Finding -Severity 'OK' -Pillar $pillar -CheckId 'RUN-005' `
            -Title 'No w3wp.exe -> vbc.exe / Recon / ARTEX Chains Found in Process Logs' `
            -Details ("Scanned {0} Security 4688 events across the available retention window." -f $evScanned)
    }

    # 2C. Worker Process Crash Telemetry (CVE-2026-105519 / iis2bleed OOB Read Indicator)
    $appCrashCount = 0
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000; StartTime = $Script:CutoffDate } -ErrorAction Stop | ForEach-Object {
            if ($_.Message -match '(?i)w3wp\.exe') {
                $appCrashCount++
                if ($appCrashCount -le 5) {
                    $line1 = ($_.Message -split "`r?`n")[0]
                    Add-Finding -Severity 'HIGH' -Pillar $pillar -CheckId 'RUN-007' `
                        -Title 'w3wp.exe Application Crash (Event ID 1000)' `
                        -Details ("Time: {0} | {1}" -f $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $line1) `
                        -Remediation 'Correlate crash timestamp with IIS logs for CVE-2026-105519 malformed cookieless/traversal requests.' `
                        -Source 'Application:1000' -ScorePenalty 10
                }
            }
        }
    } catch { }

    $wasHits = 0
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WAS'; Id = @(5002, 5009, 5011); StartTime = $Script:CutoffDate } -ErrorAction Stop | ForEach-Object {
            $wasHits++
            if ($wasHits -le 5) {
                $msg = ($_.Message -replace '\s+', ' ').Trim()
                if ($msg.Length -gt 160) { $msg = $msg.Substring(0, 160) + '...' }
                Add-Finding -Severity 'MEDIUM' -Pillar $pillar -CheckId 'RUN-008' `
                    -Title ("WAS Worker Process Termination (Event ID {0})" -f $_.Id) `
                    -Details ("Time: {0} | {1}" -f $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $msg) `
                    -Remediation 'Normal during patching/reboots; if occurring unexpectedly, correlate with IIS logs.' `
                    -Source "System:$($_.Id)" -ScorePenalty 2
            }
        }
    } catch { }

    if ($appCrashCount -eq 0 -and $wasHits -eq 0) {
        Add-Finding -Severity 'OK' -Pillar $pillar -CheckId 'RUN-007' `
            -Title 'No w3wp.exe Crashes or WAS Fatal Worker Errors Detected' `
            -Details ("Clean across the last {0} days." -f $LookbackDays)
    }
}
#endregion

#region --- Pillar 3: Persistence & Hardening ---
function Invoke-PersistenceAndHardeningAssessment {
    param([PSCustomObject]$IISInfo)
    Write-Banner ("PILLAR 3: Persistence Artifacts, Defender Hardening & machineKey (Last {0} Days)" -f $LookbackDays)
    $pillar = 'Persistence & Hardening'

    # 3A. Defender Exclusions
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        $suspFound = $false
        $exclCount = 0
        foreach ($prop in @('ExclusionPath', 'ExclusionProcess', 'ExclusionExtension')) {
            $vals = @($mp.$prop | Where-Object { $_ })
            $exclCount += $vals.Count
            $susp = @($vals | Where-Object { $_ -match '(?i)(inetpub|temp|programdata|w3wp|vbc|aspnet|wwwroot|owa|ews|powershell|cmd|sh\.aspx|\.aspx)' })
            if ($susp.Count -gt 0) {
                $suspFound = $true
                Add-Finding -Severity 'HIGH' -Pillar $pillar -CheckId 'PER-001' `
                    -Title ("Suspicious Windows Defender Exclusion ({0})" -f $prop) `
                    -Details ($susp -join ', ') `
                    -Remediation 'Audit whether this exclusion is officially approved; attackers abuse Defender exclusions to hide webshells.' `
                    -ScorePenalty 25
            }
        }
        if (-not $suspFound) {
            Add-Finding -Severity 'OK' -Pillar $pillar -CheckId 'PER-001' `
                -Title 'No Suspicious Windows Defender Exclusions Found' `
                -Details ("Total reviewed exclusions: {0}" -f $exclCount)
        }
    } catch {
        Add-Finding -Severity 'INFO' -Pillar $pillar -CheckId 'PER-001' `
            -Title 'Windows Defender Preference Not Accessible' -Details 'Defender may be disabled or replaced by a third-party EDR/AV.'
    }

    # 3B. Known Post-Exploitation Tool Names in Temp & ProgramData
    $knownBad = '(?i)^(gp\.exe|netsvc(\.exe)?|printspoofer.*\.exe|godpotato.*\.exe|sweetpotato.*\.exe|juicypotato.*\.exe|sh\.aspx|artex.*)$'
    $badHits  = 0
    foreach ($d in @("$env:windir\Temp", $env:ProgramData)) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $knownBad } | ForEach-Object {
            $badHits++
            Add-Finding -Severity 'CRITICAL' -Pillar $pillar -CheckId 'PER-002' `
                -Title ("Known Post-Exploitation Artifact Found: {0}" -f $_.Name) `
                -Details ("Path: {0} | Modified: {1}" -f $_.FullName, $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')) `
                -Remediation 'Quarantine file hash, preserve forensic timeline, and initiate incident response.' `
                -Source $_.FullName -ScorePenalty 70 -FlagCompromise
        }
    }
    if ($badHits -eq 0) {
        Add-Finding -Severity 'OK' -Pillar $pillar -CheckId 'PER-002' `
            -Title 'No Known Exploit Tools in Temp or ProgramData' -Details 'No matches for gp.exe, netsvc, PrintSpoofer, GodPotato, or ARTEX files.'
    }

    # 3C. Temporary ASP.NET Files (App_Web_*.dll)
    $tempAspDirs = @(
        "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
        "$env:windir\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
        "$env:windir\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files"
    )
    $recentDlls = New-Object System.Collections.Generic.List[PSObject]
    foreach ($td in $tempAspDirs) {
        if (-not (Test-Path -LiteralPath $td)) { continue }
        Get-ChildItem -LiteralPath $td -Filter 'App_Web_*.dll' -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $Script:CutoffDate } | ForEach-Object { $recentDlls.Add($_) }
    }
    if ($recentDlls.Count -gt 0) {
        $prio = @($recentDlls | Where-Object { $_.Name -match '(?i)(default\.aspx|sh\.aspx|error|ews|owa)' } | Sort-Object LastWriteTime -Descending | Select-Object -First 10)
        if ($prio.Count -gt 0) {
            foreach ($dll in $prio) {
                Add-Finding -Severity 'MEDIUM' -Pillar $pillar -CheckId 'PER-003' `
                    -Title ("Recent Target-Named ASP.NET Compilation: {0}" -f $dll.Name) `
                    -Details ("Compiled: {0} | Dir: {1}" -f $dll.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'), $dll.DirectoryName) `
                    -Remediation 'Normal after patching/reboot; verify compilation time does not align with unpatched exploit logs.' `
                    -Source $dll.FullName -ScorePenalty 5
            }
        } else {
            Add-Finding -Severity 'INFO' -Pillar $pillar -CheckId 'PER-003' `
                -Title ("{0} App_Web_*.dll Assemblies Compiled in Last {1} Days" -f $recentDlls.Count, $LookbackDays) `
                -Details 'Expected after Windows/.NET updates or AppPool rebuilds.'
        }
    } else {
        Add-Finding -Severity 'OK' -Pillar $pillar -CheckId 'PER-003' `
            -Title ("No New App_Web_*.dll Compilations in Last {0} Days" -f $LookbackDays) -Details 'Temporary ASP.NET Files clean.'
    }

    # 3D. Web Root WebShell Hunt (Strictly .aspx / .ashx / .asmx)
    $webshellRegex = [regex]::new('(HttpContext\.Current\.Response|System\.Diagnostics\.Process|ProcessStartInfo|cmd\.exe|x509cert|artex|FromBase64String|eval\s*\(|JScript|WScript\.Shell)', 'IgnoreCase,Compiled')
    $validExts     = @('.aspx', '.ashx', '.asmx')
    $webHits       = 0

    foreach ($sp in $IISInfo.SitePaths) {
        Get-ChildItem -LiteralPath $sp -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $validExts -contains $_.Extension.ToLowerInvariant() } | ForEach-Object {
                $isSh  = ($_.Name -ieq 'sh.aspx')
                $isRec = ($_.LastWriteTime -ge $Script:CutoffDate -or $_.CreationTime -ge $Script:CutoffDate)

                if ($isSh) {
                    $webHits++
                    Add-Finding -Severity 'CRITICAL' -Pillar $pillar -CheckId 'PER-004' `
                        -Title 'ARTEX-Associated WebShell Filename Detected: sh.aspx' `
                        -Details ("Path: {0} | Modified: {1}" -f $_.FullName, $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')) `
                        -Remediation 'Inspect file immediately, remove after forensic capture, and rotate all server secrets.' `
                        -Source $_.FullName -ScorePenalty 75 -FlagCompromise
                } elseif ($isRec) {
                    $sigHit = $false
                    if ($_.Length -lt 2MB) {
                        try {
                            $txt = Get-Content -LiteralPath $_.FullName -Raw -ErrorAction Stop
                            if ($webshellRegex.IsMatch($txt)) { $sigHit = $true }
                        } catch { }
                    }
                    $webHits++
                    if ($sigHit) {
                        Add-Finding -Severity 'CRITICAL' -Pillar $pillar -CheckId 'PER-004' `
                            -Title ("Suspicious WebShell Signature in Recent Web File: {0}" -f $_.Name) `
                            -Details ("Path: {0} | Modified: {1}" -f $_.FullName, $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')) `
                            -Remediation 'Verify file integrity against known-good deployment or Exchange CU media immediately.' `
                            -Source $_.FullName -ScorePenalty 60 -FlagCompromise
                    } else {
                        Add-Finding -Severity 'MEDIUM' -Pillar $pillar -CheckId 'PER-004' `
                            -Title ("Recently Modified ASP.NET File: {0}" -f $_.Name) `
                            -Details ("Path: {0} | Modified: {1}" -f $_.FullName, $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')) `
                            -Remediation 'Confirm this change corresponds to an authorized application deployment or security patch.' `
                            -Source $_.FullName -ScorePenalty 5
                    }
                }
            }
    }
    if ($webHits -eq 0) {
        Add-Finding -Severity 'OK' -Pillar $pillar -CheckId 'PER-004' `
            -Title 'No WebShells or Unexpected Recent ASP.NET Files in Web Roots' `
            -Details ("Scanned {0} web root directories (.aspx, .ashx, .asmx)." -f $IISInfo.SitePaths.Count)
    }

    # 3E. Masked ASP.NET machineKey Inventory
    $cfgs = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
    foreach ($gc in @(
        "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Config\web.config",
        "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config",
        "$env:windir\Microsoft.NET\Framework\v4.0.30319\Config\web.config"
    )) { if (Test-Path -LiteralPath $gc) { [void]$cfgs.Add($gc) } }
    foreach ($sp in $IISInfo.SitePaths) {
        $wc = Join-Path $sp 'web.config'
        if (Test-Path -LiteralPath $wc) { [void]$cfgs.Add($wc) }
    }

    $staticMk = 0
    foreach ($cfg in $cfgs) {
        try {
            [xml]$x = Get-Content -LiteralPath $cfg -Raw -ErrorAction Stop
            $mk = $x.SelectSingleNode('//system.web/machineKey')
            if ($mk) {
                $vk = [string]$mk.GetAttribute('validationKey')
                $dk = [string]$mk.GetAttribute('decryptionKey')
                if (($vk -and $vk -notmatch '(?i)AutoGenerate') -or ($dk -and $dk -notmatch '(?i)AutoGenerate')) {
                    $staticMk++
                    $masked = if ($vk.Length -ge 8) { "{0}...{1} (len:{2})" -f $vk.Substring(0,4), $vk.Substring($vk.Length-4), $vk.Length } else { 'Configured' }
                    Add-Finding -Severity 'INFO' -Pillar $pillar -CheckId 'PER-005' `
                        -Title 'Static ASP.NET machineKey Configured (Rotate if Compromise Suspected)' `
                        -Details ("Config: {0} | ValidationKey: {1}" -f $cfg, $masked) `
                        -Remediation 'Patching alone does not revoke access gained via stolen machineKeys. Rotate keys if exploitation occurred.' `
                        -Source $cfg
                }
            }
        } catch { }
    }
    if ($staticMk -eq 0) {
        Add-Finding -Severity 'OK' -Pillar $pillar -CheckId 'PER-005' `
            -Title 'No Static machineKey Found (AutoGenerate / Default)' `
            -Details ("Reviewed {0} configuration files." -f $cfgs.Count)
    }
}
#endregion

#region --- Pillar 4: Exploit Forensics (IIS & HTTPERR Streaming + Right-Anchored Field Parser) ---
function Register-AttackerIP {
    param(
        [string]$IP,
        [string]$StatusCode,
        [string]$Timestamp,
        [string]$Tag
    )
    if ([string]::IsNullOrWhiteSpace($IP) -or $IP -eq '-') { return }
    if (-not $Script:AttackerMap.ContainsKey($IP)) {
        $Script:AttackerMap[$IP] = [PSCustomObject]@{
            IP        = $IP
            Hits      = 0
            Statuses  = New-Object System.Collections.Generic.HashSet[string]
            Tags      = New-Object System.Collections.Generic.HashSet[string]
            FirstSeen = $Timestamp
            LastSeen  = $Timestamp
        }
    }
    $entry = $Script:AttackerMap[$IP]
    $entry.Hits++
    [void]$entry.Statuses.Add($StatusCode)
    [void]$entry.Tags.Add($Tag)
    if ($Timestamp -lt $entry.FirstSeen) { $entry.FirstSeen = $Timestamp }
    if ($Timestamp -gt $entry.LastSeen)  { $entry.LastSeen  = $Timestamp }
}

function Invoke-LogForensicsAssessment {
    param([PSCustomObject]$IISInfo)
    Write-Banner ("PILLAR 4: IIS & HTTPERR Exploit Forensics (Last {0} Days - Streaming)" -f $LookbackDays)
    $pillar = 'Exploit Forensics (IIS Logs)'

    $iisRegex   = [regex]::new('(#If\+P=0|WScript\.Shell|NEMESIIS|X-Marker|x509cert|artex|sh\.aspx|\(X\(|/\.\.\?|%2e%2e|WinSxS|HttpContext\.Current)', 'IgnoreCase,Compiled')
    $bleedRegex = [regex]::new('\s206\s\d+\s998(\s|$)', 'Compiled')

    $allIISFiles = New-Object System.Collections.Generic.List[System.IO.FileInfo]
    foreach ($lr in $IISInfo.LogDirectories) {
        Get-ChildItem -LiteralPath $lr -Filter '*.log' -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object {
                $_.LastWriteTime -ge $Script:CutoffDate -and
                (-not $FrontEndOnly -or $_.DirectoryName -match '(?i)W3SVC1(\\|$)')
            } | ForEach-Object { $allIISFiles.Add($_) }
    }

    $totalMB = [Math]::Round((($allIISFiles | Measure-Object Length -Sum).Sum / 1MB), 1)
    Write-Host ("  [*] IIS logs queued: {0} files ({1} MB)" -f $allIISFiles.Count, $totalMB) -ForegroundColor Cyan

    [void]$Script:RawEvidence.AppendLine("IIS-SHIELD RAW FORENSIC EVIDENCE | SERVER: $($Script:ComputerName) | GENERATED: $($Script:RunTime.ToString('yyyy-MM-dd HH:mm:ss'))")
    [void]$Script:RawEvidence.AppendLine("SCOPE: Last $LookbackDays days | LOG ROOTS: $($IISInfo.LogDirectories -join '; ')")

    $totalHits   = 0
    $successHits = 0
    $blockedHits = 0
    $idx         = 0

    foreach ($f in ($allIISFiles | Sort-Object FullName -Unique)) {
        $idx++
        Write-Host ("  [{0}/{1}] Scanning: {2} ({3} MB)..." -f $idx, $allIISFiles.Count, $f.FullName, [Math]::Round($f.Length / 1MB, 1)) -ForegroundColor DarkGray

        $fs = $null; $sr = $null
        $fileHeaderWritten = $false
        $lastFieldsLine = ''
        $fieldCount = 0
        $offStatus = -1; $offBytes = -1; $offTime = -1; $offXff = -1; $offCip = -1
        $fileHits = 0

        try {
            $fs = [System.IO.File]::Open($f.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true, 65536)
            $ln = 0

            while ($null -ne ($line = $sr.ReadLine())) {
                $ln++
                if ($line.Length -lt 10) { continue }
                if ($line[0] -eq '#') {
                    if ($line.StartsWith('#Fields:')) {
                        $lastFieldsLine = $line
                        $cols = ($line.Substring(8).Trim()) -split '\s+'
                        $fieldCount = $cols.Count
                        $offStatus = -1; $offBytes = -1; $offTime = -1; $offXff = -1; $offCip = -1
                        for ($k = 0; $k -lt $cols.Count; $k++) {
                            switch ($cols[$k].ToLowerInvariant()) {
                                'sc-status'       { $offStatus = $fieldCount - $k }
                                'sc-bytes'        { $offBytes  = $fieldCount - $k }
                                'time-taken'      { $offTime   = $fieldCount - $k }
                                'x-forwarded-for' { $offXff    = $fieldCount - $k }
                                'c-ip'            { $offCip    = $fieldCount - $k }
                            }
                        }
                    }
                    continue
                }

                $m1 = $iisRegex.IsMatch($line)
                $m2 = $bleedRegex.IsMatch($line)
                if ($m1 -or $m2) {
                    $totalHits++; $fileHits++

                    if (-not $fileHeaderWritten) {
                        [void]$Script:RawEvidence.AppendLine("`n=== FILE: $($f.FullName) ===")
                        if ($lastFieldsLine) { [void]$Script:RawEvidence.AppendLine("HEADER: $lastFieldsLine") }
                        $fileHeaderWritten = $true
                    }
                    [void]$Script:RawEvidence.AppendLine("[Line $ln] $line")

                    # Right-anchored token parsing (survives spaces inside malformed exploit URLs)
                    $tokens = $line -split '\s+'
                    $ts     = if ($tokens.Count -ge 2) { "$($tokens[0]) $($tokens[1])" } else { '' }
                    $status = if ($offStatus -gt 0 -and $tokens.Count -ge $offStatus) { $tokens[$tokens.Count - $offStatus] } else { '?' }
                    $bytes  = if ($offBytes  -gt 0 -and $tokens.Count -ge $offBytes)  { $tokens[$tokens.Count - $offBytes] }  else { '?' }
                    $ms     = if ($offTime   -gt 0 -and $tokens.Count -ge $offTime)   { $tokens[$tokens.Count - $offTime] }   else { '?' }
                    $xff    = if ($offXff    -gt 0 -and $tokens.Count -ge $offXff)    { $tokens[$tokens.Count - $offXff] }    else { '' }
                    $cip    = if ($offCip    -gt 0 -and $tokens.Count -ge $offCip)    { $tokens[$tokens.Count - $offCip] }    else { '' }
                    $realIp = if ($xff -and $xff -ne '-') { $xff } else { $cip }

                    $tag = if ($m2) { 'iis2bleed (206/998)' }
                           elseif ($line -match '(?i)(/ews/\(X\(|x509cert)') { 'Exchange EWS / x509cert' }
                           elseif ($line -match '(?i)(#If\+P=0|WScript\.Shell|NEMESIIS|X-Marker)') { 'CVE-2026-142748 (NemesIIS)' }
                           elseif ($line -match '(?i)(artex|sh\.aspx)') { 'ARTEX / WebShell' }
                           else { 'CVE-2026-105519 / Traversal' }

                    Register-AttackerIP -IP $realIp -StatusCode $status -Timestamp $ts -Tag $tag

                    $isSuccessful = ($status -match '^(200|206|500)$')
                    if ($isSuccessful) { $successHits++ } else { $blockedHits++ }

                    if ($fileHits -le 20 -or $isSuccessful) {
                        $sev = if ($isSuccessful) { 'CRITICAL' } else { 'MEDIUM' }
                        $rem = if ($isSuccessful) {
                            'HTTP 200/500 on exploit payload indicates potential code execution! Inspect RawEvidence.txt and initiate IR immediately.'
                        } else {
                            'Request reached IIS but was rejected (4xx/3xx). Block source IP on Firewall/WAF and verify WAF IPS signatures.'
                        }
                        Add-Finding -Severity $sev -Pillar $pillar -CheckId 'LOG-001' `
                            -Title ("{0} | HTTP {1} | IP: {2} ({3}:{4})" -f $tag, $status, $realIp, $f.Name, $ln) `
                            -Details ("Time(UTC): {0} | Status: {1} | Bytes: {2} | Duration: {3}ms | Proxy/c-ip: {4}" -f $ts, $status, $bytes, $ms, $cip) `
                            -Remediation $rem -Source $f.FullName `
                            -ScorePenalty $(if ($isSuccessful) {80} else {0}) -FlagCompromise:$isSuccessful
                    }
                }
            }
            if ($fileHits -gt 20) {
                Add-Finding -Severity 'INFO' -Pillar $pillar -CheckId 'LOG-002' `
                    -Title ("{0}: {1} Total Matches Captured (Full Lines Exported to RawEvidence.txt)" -f $f.Name, $fileHits) `
                    -Details $f.FullName -Source $f.FullName
            }
        }
        finally {
            if ($sr) { $sr.Dispose() }
            if ($fs) { $fs.Dispose() }
        }
    }

    # HTTPERR Logs
    $httpErrFiles = New-Object System.Collections.Generic.List[System.IO.FileInfo]
    foreach ($ed in $IISInfo.HttpErrDirs) {
        Get-ChildItem -LiteralPath $ed -Filter 'httperr*.log' -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $Script:CutoffDate } | ForEach-Object { $httpErrFiles.Add($_) }
    }
    if ($httpErrFiles.Count -gt 0) {
        Write-Host ("  [*] Scanning {0} HTTPERR log files..." -f $httpErrFiles.Count) -ForegroundColor Cyan
        $httpErrRegex = [regex]::new('(\(X\(|%2e%2e|/\.\.\?|WebResource\.axd|WinSxS|x509cert|artex|sh\.aspx|#If\+P=0)', 'IgnoreCase,Compiled')
        foreach ($ef in $httpErrFiles) {
            $fs = $null; $sr = $null; $eHits = 0; $ehWritten = $false
            try {
                $fs = [System.IO.File]::Open($ef.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true, 65536)
                $ln = 0
                while ($null -ne ($line = $sr.ReadLine())) {
                    $ln++
                    if ($line.Length -lt 10 -or $line[0] -eq '#') { continue }
                    if ($httpErrRegex.IsMatch($line)) {
                        $totalHits++; $eHits++; $blockedHits++
                        if (-not $ehWritten) {
                            [void]$Script:RawEvidence.AppendLine("`n=== HTTPERR FILE: $($ef.FullName) ===")
                            $ehWritten = $true
                        }
                        [void]$Script:RawEvidence.AppendLine("[Line $ln] $line")
                        if ($eHits -le 10) {
                            $snip = if ($line.Length -gt 200) { $line.Substring(0, 200) + '...' } else { $line }
                            Add-Finding -Severity 'MEDIUM' -Pillar $pillar -CheckId 'LOG-003' `
                                -Title ("HTTPERR Rejected Exploit Attempt ({0}:{1})" -f $ef.Name, $ln) `
                                -Details $snip -Remediation 'Rejected at HTTP.sys level; review WAF/Perimeter filtering.' -Source $ef.FullName
                        }
                    }
                }
            }
            finally {
                if ($sr) { $sr.Dispose() }
                if ($fs) { $fs.Dispose() }
            }
        }
    }

    if ($totalHits -eq 0) {
        Add-Finding -Severity 'OK' -Pillar $pillar -CheckId 'LOG-001' `
            -Title 'No Exploit Signatures Found in IIS or HTTPERR Logs' `
            -Details ("Scanned {0} IIS logs ({1} MB) and {2} HTTPERR logs." -f $allIISFiles.Count, $totalMB, $httpErrFiles.Count)
    } elseif ($successHits -eq 0 -and $blockedHits -gt 0) {
        Add-Deduction -Pillar $pillar -Points 10
        Add-Finding -Severity 'INFO' -Pillar $pillar -CheckId 'LOG-SUM' `
            -Title ("Exploit Attempts Detected ({0}) - All Rejected at IIS/HTTP.sys (0 Successful)" -f $blockedHits) `
            -Details ("Unique Source IPs: {0}. Perimeter WAF/IPS should be hardened to drop these requests before reaching IIS." -f $Script:AttackerMap.Count) `
            -Remediation 'Forward the generated RawEvidence.txt and Attacker IP Summary table to your SOC/WAF team.'
    }
}
#endregion

#region --- Executive HTML Dashboard, CSV & Raw Evidence Export ---
function Escape-Html {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    return [System.Security.SecurityElement]::Escape($Text)
}

function Export-ShieldReports {
    param([PSCustomObject]$Assessment)

    if ($NoReportFile) {
        Write-Host "`n[*] -NoReportFile specified: No files written to disk." -ForegroundColor Cyan
        return
    }
    if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -Path $OutputDir -ItemType Directory -Force | Out-Null }

    $stamp    = $Script:RunTime.ToString('yyyyMMdd_HHmmss')
    $csvPath  = Join-Path $OutputDir ("IIS-Shield_{0}_{1}.csv" -f $Script:ComputerName, $stamp)
    $htmlPath = Join-Path $OutputDir ("IIS-Shield_{0}_{1}.html" -f $Script:ComputerName, $stamp)
    $rawPath  = Join-Path $OutputDir ("IIS-Shield_{0}_{1}_RawEvidence.txt" -f $Script:ComputerName, $stamp)

    $Script:Findings | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8

    $hasRaw = ($Script:AttackerMap.Count -gt 0 -or $Script:RawEvidence.Length -gt 260)
    if ($hasRaw) {
        [System.IO.File]::WriteAllText($rawPath, $Script:RawEvidence.ToString(), [System.Text.Encoding]::UTF8)
    }

    $gradeColor = switch ($Assessment.Grade) {
        'A' { '#27ae60' } 'B' { '#2ecc71' } 'C' { '#f39c12' } 'D' { '#e67e22' } default { '#c0392b' }
    }

    # Pillar Score Bars HTML (Handles N/A Skipped Pillars)
    $pillarHtml = foreach ($k in $Script:PillarScores.Keys) {
        if (Test-PillarSkipped $k) {
            "<div class='pillar skipped'><div class='p-head'><span>$(Escape-Html $k)</span><span class='p-na'>N/A (Skipped)</span></div><div class='p-bar'><div class='p-fill' style='width:100%;background:#cbd5e1'></div></div></div>"
        } else {
            $val = $Script:PillarScores[$k]
            $barCol = if ($val -ge 90) {'#27ae60'} elseif ($val -ge 70) {'#f39c12'} else {'#c0392b'}
            "<div class='pillar'><div class='p-head'><span>$(Escape-Html $k)</span><span>$val / 100</span></div><div class='p-bar'><div class='p-fill' style='width:$val%;background:$barCol'></div></div></div>"
        }
    }

    # Attacker IP Summary Table HTML
    $attackerSection = ''
    if ($Script:AttackerMap.Count -gt 0) {
        $ipRows = foreach ($ipObj in ($Script:AttackerMap.Values | Sort-Object Hits -Descending)) {
            $stList  = ($ipObj.Statuses | Sort-Object) -join ', '
            $tagList = ($ipObj.Tags | Sort-Object) -join '; '
            "<tr><td><code>$(Escape-Html $ipObj.IP)</code></td><td><b>$($ipObj.Hits)</b></td><td>$(Escape-Html $stList)</td><td>$(Escape-Html $tagList)</td><td>$($ipObj.FirstSeen)</td><td>$($ipObj.LastSeen)</td></tr>"
        }
        $attackerSection = @"
  <div class="section">
    <h2>Detected Source IPs (SOC / WAF Handoff Table)</h2>
    <table>
      <thead><tr><th>Source IP</th><th>Hits</th><th>HTTP Statuses</th><th>Signatures</th><th>First Seen (UTC)</th><th>Last Seen (UTC)</th></tr></thead>
      <tbody>$($ipRows -join "`n")</tbody>
    </table>
  </div>
"@
    }

    # Findings Rows
    $rows = foreach ($f in $Script:Findings) {
        $cls = $f.Severity.ToLower()
        "<tr class='finding-row $cls' data-sev='$($f.Severity)'><td><span class='badge b-$cls'>$($f.Severity)</span></td><td><b>$(Escape-Html $f.CheckId)</b></td><td>$(Escape-Html $f.Pillar)</td><td><b>$(Escape-Html $f.Title)</b><div class='det'>$(Escape-Html $f.Details)</div></td><td>$(Escape-Html $f.Remediation)</td></tr>"
    }

    $crit = @($Script:Findings | Where-Object { $_.Severity -eq 'CRITICAL' }).Count
    $high = @($Script:Findings | Where-Object { $_.Severity -eq 'HIGH' }).Count
    $med  = @($Script:Findings | Where-Object { $_.Severity -eq 'MEDIUM' }).Count
    $info = @($Script:Findings | Where-Object { $_.Severity -eq 'INFO' }).Count
    $ok   = @($Script:Findings | Where-Object { $_.Severity -eq 'OK' }).Count

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>IIS-Shield Security Assessment - $($Script:ComputerName)</title>
<style>
  :root { --navy: #0f2537; --bg: #f4f6f9; --card: #ffffff; --border: #dde2e8; }
  * { box-sizing: border-box; }
  body { font-family: 'Segoe UI', -apple-system, Arial, sans-serif; margin: 0; background: var(--bg); color: #1f2937; }
  .header { background: linear-gradient(135deg, #0f2537 0%, #1d4361 100%); color: #fff; padding: 26px 32px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 20px; }
  .header h1 { margin: 0 0 6px 0; font-size: 24px; letter-spacing: 0.3px; }
  .header .sub { opacity: 0.85; font-size: 13px; }
  .score-box { display: flex; align-items: center; gap: 16px; background: rgba(255,255,255,0.1); padding: 14px 22px; border-radius: 10px; }
  .grade { width: 62px; height: 62px; border-radius: 50%; background: $gradeColor; color: #fff; font-size: 32px; font-weight: 700; display: flex; align-items: center; justify-content: center; box-shadow: 0 2px 8px rgba(0,0,0,0.3); }
  .score-txt .num { font-size: 26px; font-weight: 700; }
  .score-txt .lbl { font-size: 12px; opacity: 0.9; }
  .container { max-width: 1400px; margin: 22px auto; padding: 0 24px 40px 24px; }
  .grid-4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; margin-bottom: 20px; }
  .pillar { background: var(--card); padding: 14px 16px; border-radius: 8px; border: 1px solid var(--border); }
  .pillar.skipped { opacity: 0.72; background: #f8fafc; }
  .p-na { color: #64748b; font-weight: 500; }
  .p-head { display: flex; justify-content: space-between; font-weight: 600; font-size: 13px; margin-bottom: 8px; }
  .p-bar { height: 8px; background: #e5e7eb; border-radius: 4px; overflow: hidden; }
  .p-fill { height: 100%; border-radius: 4px; }
  .section { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 18px 20px; margin-bottom: 20px; }
  .section h2 { margin: 0 0 14px 0; font-size: 16px; color: var(--navy); }
  .toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 14px; }
  .btn { border: 1px solid var(--border); background: #fff; padding: 6px 12px; border-radius: 5px; cursor: pointer; font-size: 12px; font-weight: 600; }
  .btn.active, .btn:hover { background: var(--navy); color: #fff; border-color: var(--navy); }
  .search { margin-left: auto; padding: 6px 12px; border: 1px solid var(--border); border-radius: 5px; width: 260px; font-size: 13px; }
  table { border-collapse: collapse; width: 100%; font-size: 13px; }
  th, td { border-bottom: 1px solid var(--border); padding: 10px 10px; text-align: left; vertical-align: top; word-break: break-word; }
  th { background: #f8fafc; color: var(--navy); font-weight: 600; }
  .det { color: #4b5563; font-size: 12px; margin-top: 4px; font-family: Consolas, monospace; }
  .badge { padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; color: #fff; display: inline-block; }
  .b-critical { background: #c0392b; } .b-high { background: #d35400; } .b-medium { background: #d97706; } .b-info { background: #2980b9; } .b-ok { background: #27ae60; }
  tr.critical { background: #fff5f5; } tr.high { background: #fff9f2; }
  code { background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-family: Consolas, monospace; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>IIS-Shield Security Assessment Report</h1>
      <div class="sub">Host: <b>$($Script:ComputerName)</b> | Mode: <b>$Mode</b> | Scope: <b>Last $LookbackDays Days</b> | Generated: <b>$($Script:RunTime.ToString('yyyy-MM-dd HH:mm:ss'))</b> | v$($Script:ToolVersion)</div>
    </div>
    <div class="score-box">
      <div class="grade">$($Assessment.Grade)</div>
      <div class="score-txt">
        <div class="num">$($Assessment.Score) / 100</div>
        <div class="lbl">$($Assessment.Label)</div>
      </div>
    </div>
  </div>
  <div class="container">
    <div class="grid-4">$($pillarHtml -join "`n")</div>
    $attackerSection
    <div class="section">
      <h2>Security Indicators & Findings ($($Script:Findings.Count) Total)</h2>
      <div class="toolbar">
        <button class="btn active" onclick="filterSev('ALL', this)">All ($($Script:Findings.Count))</button>
        <button class="btn" onclick="filterSev('CRITICAL', this)">CRITICAL ($crit)</button>
        <button class="btn" onclick="filterSev('HIGH', this)">HIGH ($high)</button>
        <button class="btn" onclick="filterSev('MEDIUM', this)">MEDIUM ($med)</button>
        <button class="btn" onclick="filterSev('INFO', this)">INFO ($info)</button>
        <button class="btn" onclick="filterSev('OK', this)">OK ($ok)</button>
        <input type="text" id="searchBox" class="search" placeholder="Filter by keyword, IP, Check ID..." onkeyup="applyFilters()">
      </div>
      <table id="findingsTable">
        <thead><tr><th style="width:90px">Severity</th><th style="width:85px">ID</th><th style="width:170px">Pillar</th><th>Finding & Technical Details</th><th style="width:280px">Remediation Guidance</th></tr></thead>
        <tbody>$($rows -join "`n")</tbody>
      </table>
    </div>
  </div>
<script>
  var activeSev = 'ALL';
  function filterSev(sev, btn) {
    activeSev = sev;
    document.querySelectorAll('.toolbar .btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    applyFilters();
  }
  function applyFilters() {
    var q = document.getElementById('searchBox').value.toLowerCase();
    document.querySelectorAll('#findingsTable tbody tr').forEach(row => {
      var sevOk = (activeSev === 'ALL' || row.getAttribute('data-sev') === activeSev);
      var txtOk = (q === '' || row.innerText.toLowerCase().indexOf(q) !== -1);
      row.style.display = (sevOk && txtOk) ? '' : 'none';
    });
  }
</script>
</body>
</html>
"@
    [System.IO.File]::WriteAllText($htmlPath, $html, [System.Text.Encoding]::UTF8)

    Write-Host ""
    Write-Host ("  [+] Executive HTML Dashboard : {0}" -f $htmlPath) -ForegroundColor Green
    Write-Host ("  [+] CSV Export               : {0}" -f $csvPath) -ForegroundColor Green
    if ($hasRaw) {
        Write-Host ("  [+] Un-Truncated Raw Evidence: {0}" -f $rawPath) -ForegroundColor Yellow
    }
}
#endregion

#region --- Main Execution ---
try {
    Clear-Host
    Write-Host "================================================================================" -ForegroundColor Cyan
    Write-Host ("  IIS-SHIELD v{0} | Read-Only IIS / ASP.NET / Exchange Security Auditor" -f $Script:ToolVersion) -ForegroundColor White
    Write-Host "  Coverage : CVE-2026-142748 (NemesIIS) | CVE-2026-105519 | iis2bleed | ARTEX" -ForegroundColor Gray
    Write-Host ("  Host     : {0} | Safety: 100% READ-ONLY | Priority: BelowNormal" -f $Script:ComputerName) -ForegroundColor Green
    Write-Host "================================================================================" -ForegroundColor Cyan

    if (-not (Test-IsAdmin)) {
        Write-Host "[WARNING] Not running as Administrator. Security 4688 and IIS config checks may be incomplete!" -ForegroundColor Yellow
    }

    if ($Mode -eq 'Interactive') {
        Write-Host ""
        Write-Host "  [1] Fast Audit     - Patch/Reboot, Live Processes/Network, 4688/Sysmon, WebShells, machineKey (~30s)"
        Write-Host "  [2] LogsOnly Hunt  - Fast IIS & HTTPERR Exploit Forensics + Attacker IP Summary + Raw Evidence"
        Write-Host "  [3] Deep Audit     - Full Assessment (Fast Audit + Complete IIS & HTTPERR Forensics)"
        $c = Read-Host "`nSelect Mode (1, 2, or 3) [Default: 1]"
        $Mode = switch ($c) { '2' {'LogsOnly'} '3' {'Deep'} default {'Fast'} }

        $dIn = Read-Host "Lookback window in days (1-90) [Default: $LookbackDays]"
        if ($dIn -match '^\d+$' -and [int]$dIn -ge 1 -and [int]$dIn -le 90) {
            $LookbackDays = [int]$dIn
            $Script:CutoffDate = $Script:RunTime.AddDays(-$LookbackDays)
        }
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $iisInfo = Get-IISDiscovery

    Add-Finding -Severity 'INFO' -Pillar 'Persistence & Hardening' -CheckId 'DISC-000' `
        -Title ("IIS Installed: {0} | Log Roots: {1} | Web Roots: {2}" -f $iisInfo.IISInstalled, $iisInfo.LogDirectories.Count, $iisInfo.SitePaths.Count) `
        -Details ("IIS Logs: {0} | HTTPERR: {1}" -f ($iisInfo.LogDirectories -join '; '), ($iisInfo.HttpErrDirs -join '; '))

    if ($Mode -in @('Fast', 'Deep')) {
        Invoke-PatchAndRebootAssessment
        Invoke-RuntimeAndEventAssessment
        Invoke-PersistenceAndHardeningAssessment -IISInfo $iisInfo
    }
    if ($Mode -in @('LogsOnly', 'Deep')) {
        Invoke-LogForensicsAssessment -IISInfo $iisInfo
    }

    $sw.Stop()
    $assessment = Get-OverallAssessment

    Write-Banner ("ASSESSMENT COMPLETE | SCORE: {0}/100 (GRADE {1}) | DURATION: {2:mm\:ss}" -f $assessment.Score, $assessment.Grade, $sw.Elapsed)
    Write-Host ("  Verdict: {0}" -f $assessment.Label) -ForegroundColor $(if ($assessment.Grade -in @('A','B')) {'Green'} elseif ($assessment.Grade -eq 'C') {'Yellow'} else {'Red'})
    foreach ($k in $Script:PillarScores.Keys) {
        if (Test-PillarSkipped $k) {
            Write-Host ("    - {0,-30}: N/A (Skipped - {1} Mode)" -f $k, $Mode) -ForegroundColor DarkGray
        } else {
            Write-Host ("    - {0,-30}: {1}/100" -f $k, $Script:PillarScores[$k]) -ForegroundColor White
        }
    }

    Export-ShieldReports -Assessment $assessment
}
finally {
    try { $Script:CurrentProc.PriorityClass = $Script:OrigPriority } catch { }
}
#endregion