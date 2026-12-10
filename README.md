# NemesIIS (CVE-2026-142748) – CrowdStrike Falcon Hardening Pack

![Platform](https://img.shields.io/badge/platform-Windows-0078D6)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE)
![CrowdStrike Falcon](https://img.shields.io/badge/CrowdStrike-Falcon-E01F3D)
![Version](https://img.shields.io/badge/version-1.1.0-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![TLP](https://img.shields.io/badge/source-TLP%3ACLEAR-lightgrey)

Custom IOA rules, an IOC and an optional Next-Gen SIEM alert that stop the **NemesIIS** post-exploitation
chain on Windows IIS servers, deployed to your own Falcon tenant with one PowerShell command.

Based on the Israel National Cyber Directorate (INCD) THC report *"NemesIIS"* (TLP:CLEAR, 10/12/2026).

> [!IMPORTANT]
> This is a **compensating control**, not a fix. The fix is **two separate updates plus a restart**: the
> December 8, 2026 **.NET Framework** update (NemesIIS) **and** the December 10, 2026 **Windows out-of-band
> update** (CVE-2026-105519, which also contains the December 8 Windows fixes). See [Patching](#what-falcon-cannot-fix).

> [!WARNING]
> As of 10 December 2026, NemesIIS, CVE-2026-105519 and IIS2Bleed are all reported as exploited in the wild,
> including theft of ASP.NET machine keys. A key stolen before you patch still works after you patch.

---

## Contents

- [About the vulnerability](#about-the-vulnerability)
- [What the pack deploys](#what-the-pack-deploys)
- [Repository layout](#repository-layout)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Script parameters](#script-parameters)
- [Recommended rollout](#recommended-rollout)
- [Baseline queries](#baseline-queries-run-before-prevent-mode)
- [Adding exclusions](#adding-exclusions)
- [Manual deployment (no API)](#manual-deployment-no-api)
- [Optional NG-SIEM correlation rule](#optional-ng-siem-correlation-rule)
- [Verify and test](#verify-and-test)
- [Rollback](#rollback)
- [What Falcon cannot fix](#what-falcon-cannot-fix)
- [IOCs](#iocs)
- [References](#references)
- [Contributing](#contributing)
- [Disclaimer](#disclaimer)

---

## About the vulnerability

**NemesIIS (CVE-2026-142748)** is a pre-authentication remote code execution flaw in .NET Framework ASP.NET,
reached through IIS. The request path is longer than 259 characters and contains `/.../`, and VB.NET code is
injected through `#ExternalSource` using Unicode quotes and line separators.

Affected: any IIS server with ASP.NET 4.x, including **WSUS (vulnerable by default)**, Exchange, SharePoint
and Sitecore. An IIS server **without** the ASP.NET feature is not reachable through this flaw.

### Related flaws patched the same week

| CVE | Name | Component | Fixed by | What this pack does about it |
|-----|------|-----------|----------|------------------------------|
| CVE-2026-142748 | NemesIIS | .NET Framework (ASP.NET) | Dec 8 .NET Framework update | Blocks the post-exploitation chain |
| CVE-2026-105519 | – | IIS (access-restriction bypass, CVSS 8.1, CISA KEV) | Dec 10 Windows out-of-band update | Nothing direct: the bypass starts no process. Rule 1 still blocks a follow-on web shell |
| CVE-2026-145705 | IIS2Bleed | HTTP.sys (out-of-bounds read, leaks `web.config` / machineKey) | Dec 8 Windows update (included in the Dec 10 OOB) | Nothing direct. See the HTTP/2 workaround below |

CVE-2026-105519 is only exploitable when an application uses **ASP.NET Forms authentication with
configuration-based access restrictions**. RD Web Access (`/RDWeb`) uses Forms authentication by default, so
treat RD Web Access / RD Gateway servers as exposed.

Attack chain observed by INCD:

```
HTTP request with X-Cmd header
  -> injected VB.NET code (WScript.Shell.Exec)
    -> w3wp.exe -> cmd.exe /c powershell -NoP -NonI -W Hidden -EncodedCommand ...
      -> download http://91.92.43.233:9091/download/svchost.exe
        -> save and run C:\Users\Public\svchost.exe
```

## What the pack deploys

One Windows custom IOA rule group, **`NemesIIS CVE-2026-142748 hardening`**, with four rules, plus one IOC.

| # | Rule | Falcon type | Detect mode | Prevent mode | Stops |
|---|------|-------------|-------------|--------------|-------|
| 1 | `w3wp.exe` starts a shell or LOLBin | IOA – Process Creation | Detect | **Block Execution** | The fileless web shell (`X-Cmd` → `cmd /c powershell -EncodedCommand`) |
| 2 | `svchost.exe` running outside System32 / SysWOW64 / WinSxS | IOA – Process Creation | Detect | **Block Execution** | The masquerading payload `C:\Users\Public\svchost.exe` |
| 3 | Any `.exe` run directly from `C:\Users\Public` | IOA – Process Creation | Detect | Detect | The payload drop folder |
| 4 | Network connection to `91.92.43.233` | IOA – Network Connection | Detect | **Kill Process** | The payload download server |
| – | `91.92.43.233` | IOC Management (ipv4) | Detect, high | Detect, high | Same server, with retroactive detection |

Rule 1 covers: `cmd`, `powershell`, `pwsh`, `powershell_ise`, `wscript`, `cscript`, `mshta`, `rundll32`,
`regsvr32`, `certutil`, `bitsadmin`, `curl`, `wget`, `wmic`, `net`, `net1`, `whoami`, `nltest`, `reg`,
`schtasks`, `sc`, `msbuild`, `installutil`, `regasm`, `regsvcs`, `forfiles`, `hh`.

## Repository layout

```
.
├── Deploy-NemesIISFalconHardening.ps1   # deploy / update / remove via the Falcon REST API
├── nemesiis-falcon-pack.json            # rule definitions and IOC (edit exclusions here)
└── README.md
```

## Requirements

- **PowerShell 7+** (Windows, macOS, Linux) or **Windows PowerShell 5.1**. No PSFalcon or other modules needed.
- A Falcon **API client** in your tenant (*Support and resources > API clients and keys*) with these scopes:

  | Scope | Access | Needed for |
  |-------|--------|------------|
  | Custom IOA rules | Read, Write | Rule group and rules |
  | Prevention policies | Read, Write | Attaching the group to policies |
  | IOC Management | Read, Write | The IOC (skip with `-SkipIoc`) |

- Your Falcon cloud:

  | Cloud | `-Cloud` | API URL |
  |-------|----------|---------|
  | US-1 | `us-1` (default) | `https://api.crowdstrike.com` |
  | US-2 | `us-2` | `https://api.us-2.crowdstrike.com` |
  | EU-1 | `eu-1` | `https://api.eu-1.crowdstrike.com` |
  | US-GOV-1 | `us-gov-1` | `https://api.laggar.gcw.crowdstrike.com` |

## Quick start

```powershell
git clone https://github.com/AdiMahluf/NemesIIS-Falcon-Pack.git
cd NemesIIS-Falcon-Pack

$id = '<API client ID>'

# 1. Preview - reads your tenant, changes nothing
.\Deploy-NemesIISFalconHardening.ps1 -ClientId $id -Cloud eu-1 -PolicyName 'Servers','Workstations' -WhatIf

# 2. Deploy in Detect mode (you are prompted for the client secret)
.\Deploy-NemesIISFalconHardening.ps1 -ClientId $id -Cloud eu-1 -PolicyName 'Servers','Workstations'

# 3. After a clean baseline period, switch to blocking
.\Deploy-NemesIISFalconHardening.ps1 -ClientId $id -Cloud eu-1 -Mode Prevent -PolicyName 'Servers','Workstations'
```

Attach to every Windows prevention policy except some:

```powershell
.\Deploy-NemesIISFalconHardening.ps1 -ClientId $id -AllWindowsPolicies -ExcludePolicyName 'Detection Only'
```

Non-interactive (for example from a pipeline):

```powershell
$secret = ConvertTo-SecureString $env:FALCON_CLIENT_SECRET -AsPlainText -Force
.\Deploy-NemesIISFalconHardening.ps1 -ClientId $env:FALCON_CLIENT_ID -ClientSecret $secret -Cloud us-2 -PolicyName 'Servers'
```

The script is **idempotent**: it finds the rule group by name and updates it, so re-running never creates
duplicates. Run it again to change mode or attach more policies.

## Script parameters

| Parameter | Description |
|-----------|-------------|
| `-ClientId` | Falcon API client ID (required) |
| `-ClientSecret` | Client secret as a `SecureString`. Prompted if omitted |
| `-Cloud` | `us-1` (default), `us-2`, `eu-1`, `us-gov-1` |
| `-Mode` | `Detect` (default) or `Prevent` |
| `-PolicyName` | Windows prevention policies to attach the group to, by exact name |
| `-AllWindowsPolicies` | Attach to every Windows prevention policy, including `platform_default` |
| `-ExcludePolicyName` | With `-AllWindowsPolicies`, policies to skip |
| `-SkipIoc` | Don't add (or with `-Remove`, don't remove) the IOC |
| `-MemberCid` | MSSP / Flight Control parent: deploy into this child CID |
| `-ApiBaseUrl` | Override the API URL (for example an outbound proxy). Overrides `-Cloud` |
| `-PackPath` | Path to the JSON. Default: next to the script |
| `-Remove` | Roll back: detach, delete the group, remove the IOC |
| `-WhatIf` / `-Confirm` | Standard PowerShell preview / confirmation |

## Recommended rollout

1. Run the [baseline queries](#baseline-queries-run-before-prevent-mode) and add any [exclusions](#adding-exclusions).
2. Deploy in **Detect** mode to a pilot policy, then to all Windows policies.
3. Watch *Endpoint detections* for alerts named `NemesIIS - …` for **3–7 days**.
4. Re-run with **`-Mode Prevent`**.
5. **Patch** .NET Framework and Windows (out-of-band update), restart, then rotate machineKeys. Keep the rules as defence in depth.

## Baseline queries (run before Prevent mode)

Run in *Next-Gen SIEM > Advanced event search* over the last 30 days. Queries B–D should return nothing.

**A. What does `w3wp.exe` start today?** Any result from rule 1's tool list needs an exclusion.

```
#event_simpleName=ProcessRollup2 event_platform=Win ParentBaseFileName=/^w3wp\.exe$/i
| groupBy([ComputerName, FileName, ImageFileName], function=[count(), max(@timestamp, as=lastSeen)])
| sort(_count, order=desc)
```

**B. `svchost.exe` running from an unusual folder**

```
#event_simpleName=ProcessRollup2 event_platform=Win FileName=/^svchost\.exe$/i
| ImageFileName!=/\\Windows\\(System32|SysWOW64|WinSxS)\\svchost\.exe$/i
| groupBy([ComputerName, ImageFileName, SHA256HashData])
```

**C. Executables run directly from `C:\Users\Public`**

```
#event_simpleName=ProcessRollup2 event_platform=Win ImageFileName=/\\Users\\Public\\[^\\]+\.exe$/i
| groupBy([ComputerName, ImageFileName, SHA256HashData])
```

**D. Contact with the INCD IOC**

```
#event_simpleName=NetworkConnectIP4 RemoteAddressIP4="91.92.43.233"
| groupBy([ComputerName, ContextBaseFileName, RemotePort])
```

> [!WARNING]
> Any result from B, C or D may mean the host is already compromised. Start incident response and rotate the
> server's ASP.NET machineKeys before deploying.

## Adding exclusions

Exclusions live in `nemesiis-falcon-pack.json`. Add an `exclude` entry to the field of the rule you need.
Values are regular expressions, and in JSON every backslash is doubled.

Example: allow a legitimate `cmd.exe` call from w3wp that runs one known batch file:

```json
{ "name": "CommandLine", "label": "Command Line", "type": "excludable", "values": [
  { "label": "include", "value": ".*" },
  { "label": "exclude", "value": ".*\\\\MyApp\\\\scripts\\\\export\\.bat.*" }
] }
```

Re-run the script after editing. Existing rules are updated in place.

## Manual deployment (no API)

If you can't create an API client, build it in the console:

1. *Endpoint security > Configure > Custom IOA rule groups* → create a **Windows** group named
   `NemesIIS CVE-2026-142748 hardening`.
2. Add the rules below. Leave unlisted fields at `.*`. The console takes regex, so `\\` matches one backslash.
3. Enable each rule, then the group.
4. *Prevention policies* → each Windows policy → *Assigned custom IOAs* → assign the group.
5. Optional: *IOC management* → add IP `91.92.43.233`, action Detect, severity High, all platforms.

| Rule | Type | Action (Detect → Prevent) | Severity | Field | Include | Exclude |
|------|------|---------------------------|----------|-------|---------|---------|
| 1 | Process Creation | Detect → Block Execution | Critical | Parent Image Filename | `.*\\w3wp\.exe` | |
| | | | | Image Filename | `.*\\(cmd\|powershell\|pwsh\|powershell_ise\|wscript\|cscript\|mshta\|rundll32\|regsvr32\|certutil\|bitsadmin\|curl\|wget\|wmic\|net\|net1\|whoami\|nltest\|reg\|schtasks\|sc\|msbuild\|installutil\|regasm\|regsvcs\|forfiles\|hh)\.exe` | |
| 2 | Process Creation | Detect → Block Execution | Critical | Image Filename | `.*\\svchost\.exe` | `.*\\Windows\\(System32\|SysWOW64\|WinSxS)\\svchost\.exe` |
| 3 | Process Creation | Detect (both) | High | Image Filename | `.*\\Users\\Public\\[^\\]+\.exe` | |
| 4 | Network Connection | Detect → Kill Process | Critical | Remote IP Address | `91\.92\.43\.233` | |
| | | | | Connection Type | TCP, UDP | |

## Optional NG-SIEM correlation rule

Alerts on **any** child of `w3wp.exe`, catching web shells that use tools outside rule 1's list. Requires
Falcon Next-Gen SIEM. Create it under *Next-Gen SIEM > Rules*:

- **Name:** `NemesIIS - w3wp spawned unexpected child process`
- **Severity:** High (70) · **MITRE:** T1190, T1505.003
- **Schedule:** every 10 min, 10 min lookback, ingest time, summary trigger

```
#event_simpleName=ProcessRollup2 event_platform=Win ParentBaseFileName=/^w3wp\.exe$/i
// One not (...) line per legitimate child from baseline query A, pinned to host + file + hash:
// | not (ComputerName=/^APPSRV01$/i FileName=/^myapp\.exe$/i SHA256HashData=<sha256>)
| select([@timestamp, ComputerName, aid, UserName, ParentBaseFileName, FileName, ImageFileName, CommandLine, SHA256HashData, ParentProcessId, TargetProcessId])
```

After patching, expect a few one-off `csc.exe` / `vbc.exe` alerts while IIS recompiles pages.

## Verify and test

- [ ] *Custom IOA rule groups*: group enabled, 4 rules enabled, actions match your mode.
- [ ] *Prevention policies*: target policies list the group under *Assigned custom IOAs*.
- [ ] *IOC management*: `91.92.43.233` present (if deployed).
- [ ] **Lab test (rules 2 and 3)**, elevated prompt on a lab host:

  ```cmd
  copy C:\Windows\System32\svchost.exe C:\Users\Public\svchost.exe
  C:\Users\Public\svchost.exe
  del C:\Users\Public\svchost.exe
  ```

- [ ] **Lab test (rule 1)**, lab IIS server only: a test ASPX page that runs `cmd.exe /c whoami`.

> [!CAUTION]
> Do not test rule 4 by connecting to `91.92.43.233`. It is a live attacker server.

## Rollback

```powershell
.\Deploy-NemesIISFalconHardening.ps1 -ClientId $id -Cloud eu-1 -Remove            # everything
.\Deploy-NemesIISFalconHardening.ps1 -ClientId $id -Cloud eu-1 -Remove -SkipIoc   # keep the IOC
```

To stop blocking without removing anything, re-run with `-Mode Detect`. Delete the correlation rule by hand.

## What Falcon cannot fix

### 1. Patch: two updates, then restart

**a. Windows out-of-band update (December 10, 2026).** Fixes CVE-2026-105519 and includes the December 8
Windows fixes (IIS2Bleed), so it replaces the December 8 cumulative update.

| OS | Update |
|----|--------|
| Windows Server 2025 | KB5143580 |
| Windows Server 2022 | KB5143584 |
| Windows Server 2019 | KB5143582 |
| Windows Server 2016 | KB5143581 |
| Windows 11 24H2 / 25H2 / 26H2 | KB5143579 |
| Windows 11 26H1 | KB5143578 |

**b. .NET Framework security update (December 8, 2026).** Fixes NemesIIS. The package depends on the OS and
.NET version; Windows Update / WSUS picks the right one. Examples: KB5137284 / KB5137287 (Server 2022),
KB5137289 / KB5137290 (Server 2019), KB5137282 (Server 2025, Windows 11 24H2/25H2).

The two are separate: installing only one leaves the server exposed to the other flaw. Start with WSUS
servers (vulnerable by default) and internet-facing IIS. Windows Server 2012 / 2012 R2 receive fixes only
through Extended Security Updates (ESU).

Find exposed hosts in Falcon *Exposure management > Vulnerabilities* (filter `CVE-2026-142748`; Spotlight may
not list CVE-2026-105519 yet, so track that one by OS build). Check for ASP.NET on a host:
`Get-WindowsFeature Web-Asp-Net45` (Server) or `Get-WindowsOptionalFeature -Online -FeatureName IIS-ASPNET45` (client).

### 2. Rotate secrets after patching

Rotate every explicit ASP.NET **machineKey** and any password or connection string stored in `web.config` on
patched IIS servers. Attackers are stealing keys through NemesIIS and IIS2Bleed, and a stolen key keeps
working after the patch. Users may need to sign in again.

### 3. If you can't patch yet

- Remove internet access to the IIS site, or put it behind a WAF.
- **IIS2Bleed:** turn off HTTP/2 and HTTP/3 in HTTP.sys: set `EnableHttp2Tls`, `EnableHttp2Cleartext` and
  `EnableHttp3` to `0` under `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`, then reboot. This is
  machine-wide and breaks anything that needs HTTP/2, such as gRPC.
- **NemesIIS:** WAF / IPS rules for request paths over 259 characters containing `/.../`, and Unicode quotes
  (`%E2%80%9C`, `%E2%80%9D`, `%EF%BC%82`) combined with line separators (`%E2%80%A8`, `%E2%80%A9`, `%C2%85`).
  The INCD report includes a Snort rule and a Splunk query.

### 4. Log IIS requests centrally

Falcon does not see request URLs. Send IIS logs to your SIEM so these patterns can be searched.

## IOCs

| Type | Value | Context |
|------|-------|---------|
| IPv4 | `91.92.43.233` | Payload download server (port 9091) |
| URL | `hxxp://91.92.43[.]233:9091/download/svchost.exe` | Payload download |
| File path | `C:\Users\Public\svchost.exe` | Payload location |
| HTTP header | `X-Cmd` | Carries web shell commands |
| Behaviour | `w3wp.exe → cmd.exe /c powershell -NoP -NonI -W Hidden -EncodedCommand` | Execution chain |

## References

- INCD THC report *"NemesIIS"*, TLP:CLEAR, 10/12/2026
- [Customer guidance for the out-of-band IIS security update CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519) – Microsoft
- [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) – Microsoft Security Update Guide
- [iis2bleed (CVE-2026-145705)](https://iis2bleed.com/) – researchers' write-up
- [NemesIIS and IIS2Bleed: IIS vulnerabilities](https://www.security.com/threat-intelligence/nemesiis-iis2bleed-iis-vulnerabilities) – security.com
- [MITRE ATT&CK T1190 – Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- [MITRE ATT&CK T1505.003 – Web Shell](https://attack.mitre.org/techniques/T1505/003/)

## Changelog

- **1.1.0 (2026-12-10):** Added CVE-2026-105519 and the December 10 out-of-band Windows updates, IIS2Bleed
  HTTP/2 workaround, stronger machineKey rotation guidance, real clone URL. No change to the rules or script.
- **1.0.0 (2026-12-10):** Initial release.

## Contributing

Issues and pull requests are welcome, especially:

- new IOCs as INCD or vendors publish them (add to `iocs` in the JSON)
- false-positive reports with the process tree, so common exclusions can be shared
- tested results on other Falcon clouds (US-2, EU-1, US-GOV-1)

Please **never** include customer names, hostnames, CIDs, API keys or tenant-specific data in issues or PRs.

## Disclaimer

Released under the [MIT License](LICENSE). Provided **as-is, without warranty of any kind**. Test in a non-production prevention policy before enabling
Prevent mode. You are responsible for changes made to your environment.

This project is not affiliated with, endorsed by, or supported by CrowdStrike. CrowdStrike and Falcon are
trademarks of CrowdStrike, Inc.

---

Maintained by [Tenroot](https://tenroot.io).
