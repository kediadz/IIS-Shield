# IIS-Shield

[Türkçe Dokümantasyon (README.tr.md)](README.tr.md)

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B%20%7C%207%2B-blue.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Safety: Read-Only](https://img.shields.io/badge/Safety-100%25%20Read--Only-brightgreen.svg)]()

## SCRIPT

See the file `Invoke-IISShield.ps1` in this repository.

## DESCRIPTION

**IIS-Shield** is a zero-impact, **100% read-only** PowerShell security assessment and threat-hunting tool for Windows Server environments running **IIS, ASP.NET, Microsoft Exchange Server, or Office Online Server (OOS)**.

Inspired by the security-scoring and executive-reporting approach of **Purple Knight** and **PingCastle**, IIS-Shield rapidly audits servers against critical ASP.NET/IIS vulnerabilities and active exploitation campaigns—including **CVE-2026-142748 (NemesIIS)**, **CVE-2026-105519 (IIS Out-of-Band)**, **iis2bleed**, and **ARTEX** agentic offensive framework activity.

This script provides the following capabilities:

* **Security Posture Scoring (0–100 / Grade A–F):** Evaluates the host across four security pillars:
  1. **Patch & Reboot Posture:** Verifies exact December 2026 `.NET Framework` and `IIS OOB` KB updates, OS Build/UBR levels, pending reboot registry keys, and validates that a full OS reboot occurred *after* patching (since `iisreset` is insufficient).
  2. **Runtime & Process Integrity:** Inspects live `w3wp.exe` child processes, outbound public/lateral TCP connections (filtering out loopback/APIPA/RFC1918 noise), Security Event ID `4688` / Sysmon Event ID `1` (`w3wp.exe -> vbc.exe / cmd / recon / ARTEX / Potato` chains), and `w3wp.exe` crash logs (Application `1000` & WAS `5002/5009/5011`).
  3. **Persistence & Hardening:** Hunts for known post-exploitation artifacts (`gp.exe`, `netsvc`, `PrintSpoofer`, `GodPotato`, `sh.aspx`), unexpected recently modified `.aspx/.ashx/.asmx` files across IIS/Exchange/OOS web roots, `Temporary ASP.NET Files` (`App_Web_*.dll`), suspicious Windows Defender exclusions, and inventories static `machineKey` configurations (safely masked).
  4. **Exploit Forensics (IIS & HTTPERR):** Dynamically discovers all IIS/HTTPERR log directories (even when redirected to custom volumes), streams live logs without locking (`FileShare.ReadWrite`), and parses `#Fields:` headers from the right to reliably extract HTTP status codes (`200` vs `400/401/404`), response sizes, durations, and `X-Forwarded-for` real client IPs.
* **Actionable Reporting & SOC Handoff:**
  * Generates an **offline interactive HTML Executive Dashboard** with severity filters, search, remediation guidance, and a **Detected Source IPs table** ready for Firewall/WAF blocking.
  * Exports structured **CSV findings** for SIEM/Excel tracking.
  * Automatically exports **un-truncated raw IIS/HTTPERR evidence (`*_RawEvidence.txt`)** whenever exploit patterns are detected.

## REQUIREMENTS

* Windows Server 2016, 2019, 2022, or 2025 (also detects unsupported EOL Server 2012/R2)
* Windows PowerShell `5.1` or PowerShell `7+` (Zero external modules required)
* **Local Administrator** privileges (required to read `Security` Event Log `4688` and `applicationHost.config`)

## PRODUCTION SAFETY DESIGN

* **Read-Only Execution:** Never modifies registry keys, IIS configuration, services, or files on the host.
* **Low Resource Footprint:** Automatically sets its own process CPU priority to `BelowNormal` during execution and restores it upon completion.
* **Non-Locking Log Streaming:** Reads multi-gigabyte IIS logs line-by-line via `FileShare.ReadWrite`, preventing IIS log write contention or memory spikes.

## OPTIONAL PARAMETERS

* `-Mode` => Specifies the assessment mode:
  * `Interactive` *(Default)*: Launches a guided console menu.
  * `Fast`: Audits patches, reboot state, live processes/network, Event Logs, WebShells, Defender, and `machineKey` (~15–45 seconds).
  * `LogsOnly`: Runs high-speed IIS & HTTPERR exploit forensics, Attacker IP summarization, and Raw Evidence extraction.
  * `Deep`: Executes the complete assessment (`Fast` + `LogsOnly`).
* `-LookbackDays` => Number of days to scan in Event Logs, filesystem changes, and IIS/HTTPERR logs (`1`–`90`, default: `5`).
* `-FrontEndOnly` => Restricts IIS log scanning to `W3SVC1` (front-end) folders for faster triage on high-volume Exchange servers.
* `-ExtraLogPaths` => Additional custom log directories to scan alongside auto-discovered IIS log paths.
* `-OutputDir` => Destination folder for HTML, CSV, and Raw Evidence outputs (default: `%TEMP%\IIS-Shield`).
* `-NoReportFile` => Displays findings strictly on screen without writing any files to disk.

## EXAMPLES

**1. Interactive Guided Menu (Recommended for first run)**
```powershell
.\Invoke-IISShield.ps1
```

**2. Fast Security & Patch Posture Audit (30 seconds)**
```powershell
.\Invoke-IISShield.ps1 -Mode Fast -LookbackDays 5
```

**3. Fast Front-End IIS Log Threat Hunt & SOC Evidence Export (Exchange / High-Volume IIS)**
```powershell
.\Invoke-IISShield.ps1 -Mode LogsOnly -LookbackDays 4 -FrontEndOnly
```

**4. Full Deep Security Assessment with Custom Output Folder**
```powershell
.\Invoke-IISShield.ps1 -Mode Deep -LookbackDays 7 -OutputDir "C:\AuditReports"
```

**5. Zero-Disk-Write Console Check**
```powershell
.\Invoke-IISShield.ps1 -Mode Fast -NoReportFile
```

## OUTPUTS

Unless `-NoReportFile` is specified, IIS-Shield generates the following files in `-OutputDir`:

1. `IIS-Shield_<SERVER>_<TIMESTAMP>.html` — Interactive offline executive dashboard with 0–100 score, A–F grade, category breakdown, attacker IP table, and remediation steps.
2. `IIS-Shield_<SERVER>_<TIMESTAMP>.csv` — Structured finding records for bulk analysis or ticketing systems.
3. `IIS-Shield_<SERVER>_<TIMESTAMP>_RawEvidence.txt` — Automatically created *only* when exploit signatures are matched; contains full un-truncated log lines with `#Fields:` headers for forensic verification.

## SAMPLE OUTPUT

![Executive Dashboard](Images/dashboard-sample.png)

![Console Output](Images/console-sample.png)

## NOTES & DISCLAIMER

* For full `Event ID 4688` visibility into `ARTEX` and post-exploitation command lines, ensure the GPO **"Include command line in process creation events"** is enabled or **Sysmon** is deployed.
* On high-traffic Exchange servers where local Security logs roll over rapidly, correlate local results with your centralized SIEM/EDR telemetry.
* This tool is provided "as is" under the MIT License for authorized defensive security auditing and incident response only.
