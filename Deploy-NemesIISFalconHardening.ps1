<#
.SYNOPSIS
    Deploys the NemesIIS (CVE-2026-142748) hardening pack to a CrowdStrike Falcon tenant.

.DESCRIPTION
    Reads nemesiis-falcon-pack.json and, using the Falcon REST API with your own API client:
      1. Creates (or updates) the Windows custom IOA rule group and its 4 rules.
      2. Sets every rule to the chosen mode (Detect or Prevent) and enables the rules and the group.
      3. Attaches the group to the Windows prevention policies you choose.
      4. Adds the INCD IOC (91.92.43.233) to IOC Management, unless -SkipIoc.

    The script is idempotent: run it again with -Mode Prevent to promote an existing Detect
    deployment, or with new policy names to attach more policies. Use -Remove to roll back.
    Supports -WhatIf. No PSFalcon module is needed. Works on PowerShell 7+ and Windows PowerShell 5.1.

    Required API scopes: Custom IOA rules (Read, Write), Prevention policies (Read, Write),
    IOC Management (Read, Write - only when the IOC is deployed or removed).

.PARAMETER ClientId
    Falcon API client ID.

.PARAMETER ClientSecret
    Falcon API client secret as a SecureString. If omitted, you are prompted for it.

.PARAMETER Cloud
    Falcon cloud: us-1, us-2, eu-1 or us-gov-1. Default us-1.

.PARAMETER MemberCid
    Optional child CID, for MSSP / Flight Control parents deploying into a child tenant.

.PARAMETER Mode
    Detect (default): every rule only creates detections.
    Prevent: rules 1, 2 and 4 block / kill; rule 3 stays Detect.

.PARAMETER PolicyName
    Names of the Windows prevention policies to attach the rule group to.

.PARAMETER AllWindowsPolicies
    Attach the rule group to every Windows prevention policy (including platform_default).

.PARAMETER ExcludePolicyName
    With -AllWindowsPolicies, names of policies to skip (for example a detection-only policy).

.PARAMETER SkipIoc
    Do not add (or, with -Remove, remove) the IOC.

.PARAMETER Remove
    Roll back: detach the rule group from all policies, delete it, and remove the pack's IOC.

.PARAMETER ApiBaseUrl
    Optional API base URL override (for example an outbound API proxy). Overrides -Cloud.

.PARAMETER PackPath
    Path to the pack JSON. Default: nemesiis-falcon-pack.json next to this script.

.EXAMPLE
    # Detect-only on two policies first
    .\Deploy-NemesIISFalconHardening.ps1 -ClientId $id -Cloud eu-1 -PolicyName 'Servers','Workstations'

.EXAMPLE
    # After a clean baseline period, switch to blocking
    .\Deploy-NemesIISFalconHardening.ps1 -ClientId $id -Cloud eu-1 -Mode Prevent -PolicyName 'Servers','Workstations'

.EXAMPLE
    # Every Windows policy except a detection-only one, preview only
    .\Deploy-NemesIISFalconHardening.ps1 -ClientId $id -AllWindowsPolicies -ExcludePolicyName 'Detection Only' -WhatIf

.EXAMPLE
    # Roll back
    .\Deploy-NemesIISFalconHardening.ps1 -ClientId $id -Remove

.NOTES
    Author : Tenroot (tenroot.io)
    Version: 1.1.0 (2026-12-10)
    Source : INCD THC report "NemesIIS", TLP:CLEAR, 10/12/2026
    This is a compensating control. Install the Dec 8 .NET Framework update AND the Dec 10 Windows out-of-band
    update (CVE-2026-105519), restart, then rotate ASP.NET machineKeys.
    Provided as-is, without warranty. Test in a non-production policy first.
#>
[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'ByName')]
param(
    [Parameter(Mandatory = $true)]
    [string]$ClientId,

    [System.Security.SecureString]$ClientSecret,

    [ValidateSet('us-1', 'us-2', 'eu-1', 'us-gov-1')]
    [string]$Cloud = 'us-1',

    [string]$MemberCid,

    [ValidateSet('Detect', 'Prevent')]
    [string]$Mode = 'Detect',

    [Parameter(ParameterSetName = 'ByName')]
    [string[]]$PolicyName,

    [Parameter(ParameterSetName = 'All', Mandatory = $true)]
    [switch]$AllWindowsPolicies,

    [Parameter(ParameterSetName = 'All')]
    [string[]]$ExcludePolicyName = @(),

    [switch]$SkipIoc,

    [Parameter(ParameterSetName = 'Remove', Mandatory = $true)]
    [switch]$Remove,

    [string]$PackPath,

    [string]$ApiBaseUrl
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -lt 6) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

#region Helpers ---------------------------------------------------------------------------------

$script:BaseUrl = @{
    'us-1'     = 'https://api.crowdstrike.com'
    'us-2'     = 'https://api.us-2.crowdstrike.com'
    'eu-1'     = 'https://api.eu-1.crowdstrike.com'
    'us-gov-1' = 'https://api.laggar.gcw.crowdstrike.com'
}[$Cloud]
if ($ApiBaseUrl) { $script:BaseUrl = $ApiBaseUrl.TrimEnd('/') }
$script:Token   = $null
$script:Comment = 'NemesIIS CVE-2026-142748 hardening pack v1.1.0'

function Write-Step([string]$Message) { Write-Host "[*] $Message" -ForegroundColor Cyan }
function Write-Ok([string]$Message)   { Write-Host "[+] $Message" -ForegroundColor Green }
function Write-Warn2([string]$Message){ Write-Host "[!] $Message" -ForegroundColor Yellow }

function ConvertFrom-SecureStringPlain([System.Security.SecureString]$Secure) {
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

function Get-FalconToken {
    if (-not $ClientSecret) { $script:ClientSecretIn = Read-Host -Prompt 'Falcon API client secret' -AsSecureString }
    else { $script:ClientSecretIn = $ClientSecret }
    $body = @{
        client_id     = $ClientId
        client_secret = (ConvertFrom-SecureStringPlain $script:ClientSecretIn)
    }
    if ($MemberCid) { $body.member_cid = $MemberCid }
    try {
        $resp = Invoke-RestMethod -Method Post -Uri "$script:BaseUrl/oauth2/token" -Body $body `
            -ContentType 'application/x-www-form-urlencoded'
    } catch {
        throw "Authentication failed against $script:BaseUrl. Check client ID/secret and -Cloud. $($_.Exception.Message)"
    } finally { $body.client_secret = $null }
    $script:Token = $resp.access_token
}

function Invoke-Falcon {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('GET', 'POST', 'PATCH', 'DELETE')][string]$Method,
        [Parameter(Mandatory = $true)][string]$Path,
        $Body
    )
    $params = @{
        Method  = $Method
        Uri     = "$script:BaseUrl$Path"
        Headers = @{ Authorization = "Bearer $script:Token"; Accept = 'application/json' }
    }
    if ($null -ne $Body) {
        $params.Body        = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 20 -Compress))
        $params.ContentType = 'application/json; charset=utf-8'
    }
    try {
        return Invoke-RestMethod @params
    } catch {
        $detail = $_.ErrorDetails.Message
        if (-not $detail -and $_.Exception.Response) {
            try {
                $reader = New-Object IO.StreamReader($_.Exception.Response.GetResponseStream())
                $detail = $reader.ReadToEnd()
            } catch { }
        }
        $status = $null
        if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
        $err = New-Object Exception("$Method $Path failed (HTTP $status): $detail")
        $err.Data['Status'] = $status
        throw $err
    }
}

function Get-Prop($Obj, [string]$Name) {
    if ($null -ne $Obj -and $Obj.PSObject.Properties[$Name]) { return $Obj.$Name }
    return $null
}

function Get-List($Obj, [string]$Name) {
    # Always returns an array (empty when the property is missing or null).
    return , @(@(Get-Prop $Obj $Name) | Where-Object { $null -ne $_ })
}

function Get-AllIoaGroups {
    $all = @(); $offset = 0
    do {
        $r = Invoke-Falcon -Method GET -Path "/ioarules/queries/rule-groups-full/v1?limit=500&offset=$offset"
        $batch = @($r.resources)
        $all += $batch
        $offset += $batch.Count
        $total = 0
        $pg = Get-Prop (Get-Prop $r 'meta') 'pagination'
        if ($pg) { $total = [int](Get-Prop $pg 'total') }
    } while ($batch.Count -gt 0 -and $offset -lt $total)
    return $all
}

function Get-WindowsPreventionPolicies {
    $filter = [Uri]::EscapeDataString("platform_name:'Windows'")
    $r = Invoke-Falcon -Method GET -Path "/policy/combined/prevention/v1?filter=$filter&limit=5000"
    return @($r.resources)
}

function Copy-FieldValues($FieldValues) {
    # Rebuild as plain hashtables so ConvertTo-Json keeps one-item arrays as arrays (PS 5.1).
    $out = @()
    foreach ($f in $FieldValues) {
        $vals = @()
        foreach ($v in @($f.values)) { $vals += , @{ label = $v.label; value = $v.value } }
        $out += , @{ name = $f.name; label = $f.label; type = $f.type; values = $vals }
    }
    return , $out
}

function Update-IoaRules($GroupId, $Version, $RuleUpdates) {
    $body = @{
        rulegroup_id      = $GroupId
        rulegroup_version = $Version
        comment           = $script:Comment
        rule_updates      = $RuleUpdates
    }
    try {
        return Invoke-Falcon -Method PATCH -Path '/ioarules/entities/rules/v2' -Body $body
    } catch {
        if ($_.Exception.Data['Status'] -eq 404) {
            return Invoke-Falcon -Method PATCH -Path '/ioarules/entities/rules/v1' -Body $body
        }
        throw
    }
}

#endregion

#region Load pack -------------------------------------------------------------------------------

if (-not $PackPath) { $PackPath = Join-Path $PSScriptRoot 'nemesiis-falcon-pack.json' }
if (-not (Test-Path -LiteralPath $PackPath)) { throw "Pack file not found: $PackPath" }
$pack = Get-Content -LiteralPath $PackPath -Raw -Encoding UTF8 | ConvertFrom-Json
$groupName = $pack.ruleGroup.name

if ($PSCmdlet.ParameterSetName -eq 'ByName' -and -not $PolicyName) {
    throw 'Choose where to attach the rule group: -PolicyName <names>, or -AllWindowsPolicies.'
}

Write-Host ''
Write-Host "  $($pack.pack.name) v$($pack.pack.version)" -ForegroundColor White
Write-Host "  Cloud: $Cloud   Mode: $(if ($Remove) { 'REMOVE' } else { $Mode })   WhatIf: $([bool]$WhatIfPreference)" -ForegroundColor White
Write-Host ''

Get-FalconToken
Write-Ok "Authenticated to $script:BaseUrl"

$existing = Get-AllIoaGroups | Where-Object { $_.name -eq $groupName -and -not (Get-Prop $_ 'deleted') } | Select-Object -First 1
$policies = Get-WindowsPreventionPolicies

#endregion

#region Remove ----------------------------------------------------------------------------------

if ($Remove) {
    if ($existing) {
        foreach ($p in $policies) {
            $attached = @((Get-List $p 'ioa_rule_groups') | Where-Object { $_.id -eq $existing.id })
            if ($attached.Count -gt 0 -and $PSCmdlet.ShouldProcess($p.name, "Detach rule group '$groupName'")) {
                $null = Invoke-Falcon -Method POST -Path '/policy/entities/prevention-actions/v1?action_name=remove-rule-group' `
                    -Body @{ ids = @($p.id); action_parameters = @(@{ name = 'rule_group_id'; value = $existing.id }) }
                Write-Ok "Detached from policy '$($p.name)'"
            }
        }
        if ($PSCmdlet.ShouldProcess($groupName, 'Delete IOA rule group')) {
            $c = [Uri]::EscapeDataString($script:Comment + ' - rollback')
            $null = Invoke-Falcon -Method DELETE -Path "/ioarules/entities/rule-groups/v1?ids=$($existing.id)&comment=$c"
            Write-Ok "Deleted rule group '$groupName'"
        }
    } else {
        Write-Warn2 "Rule group '$groupName' not found - nothing to delete."
    }
    if (-not $SkipIoc) {
        foreach ($ioc in @($pack.iocs)) {
            $f = [Uri]::EscapeDataString("type:'$($ioc.type)'+value:'$($ioc.value)'")
            $found = Invoke-Falcon -Method GET -Path "/iocs/queries/indicators/v1?filter=$f"
            foreach ($iocId in (Get-List $found 'resources')) {
                if ($PSCmdlet.ShouldProcess("$($ioc.type) $($ioc.value)", 'Remove IOC')) {
                    $null = Invoke-Falcon -Method DELETE -Path "/iocs/entities/indicators/v1?ids=$iocId"
                    Write-Ok "Removed IOC $($ioc.value)"
                }
            }
        }
    }
    Write-Ok 'Rollback finished.'
    return
}

#endregion

#region Rule group and rules --------------------------------------------------------------------

if ($existing) {
    Write-Step "Rule group '$groupName' exists (version $($existing.version)) - updating it."
    $group = $existing
} else {
    if ($PSCmdlet.ShouldProcess($groupName, 'Create IOA rule group (windows)')) {
        $r = Invoke-Falcon -Method POST -Path '/ioarules/entities/rule-groups/v1' -Body @{
            name        = $groupName
            description = $pack.ruleGroup.description
            platform    = $pack.ruleGroup.platform
            comment     = $script:Comment
        }
        $group = @($r.resources)[0]
        Write-Ok "Created rule group '$groupName' ($($group.id))"
    } else {
        $group = $null
    }
}

if ($group) {
    # Create any rule of the pack that the group does not have yet (matched by name).
    $current = @((Get-List $group 'rules') | Where-Object { -not (Get-Prop $_ 'deleted') })
    foreach ($rule in @($pack.rules)) {
        if (@($current | Where-Object { $_.name -eq $rule.name }).Count -gt 0) { continue }
        if ($PSCmdlet.ShouldProcess($rule.name, 'Create IOA rule')) {
            $null = Invoke-Falcon -Method POST -Path '/ioarules/entities/rules/v1' -Body @{
                rulegroup_id     = $group.id
                name             = $rule.name
                description      = $rule.description
                pattern_severity = $rule.pattern_severity
                ruletype_id      = $rule.ruletype_id
                disposition_id   = [int]$rule.disposition.$Mode
                field_values     = (Copy-FieldValues $rule.field_values)
                comment          = $script:Comment
            }
            Write-Ok "Created rule '$($rule.name)'"
        }
    }

    # Re-read the group, then set mode + enable every pack rule in one update.
    $group = Get-AllIoaGroups | Where-Object { $_.id -eq $group.id } | Select-Object -First 1
    $updates = @()
    foreach ($rule in @($pack.rules)) {
        $live = @((Get-List $group 'rules') | Where-Object { $_.name -eq $rule.name -and -not (Get-Prop $_ 'deleted') }) | Select-Object -First 1
        if (-not $live) { continue }
        $updates += , @{
            instance_id       = $live.instance_id
            rulegroup_version = [int]$group.version
            name              = $rule.name
            description       = $rule.description
            pattern_severity  = $rule.pattern_severity
            disposition_id    = [int]$rule.disposition.$Mode
            enabled           = $true
            field_values      = (Copy-FieldValues $rule.field_values)
        }
    }
    if ($updates.Count -gt 0 -and $PSCmdlet.ShouldProcess($groupName, "Set $($updates.Count) rules to $Mode and enable them")) {
        $r = Update-IoaRules -GroupId $group.id -Version ([int]$group.version) -RuleUpdates $updates
        $newVersion = [int](@($r.resources)[0].version)
        Write-Ok "Rules set to $Mode mode and enabled"

        $r = Invoke-Falcon -Method PATCH -Path '/ioarules/entities/rule-groups/v1' -Body @{
            id                = $group.id
            rulegroup_version = $newVersion
            name              = $groupName
            description       = $pack.ruleGroup.description
            enabled           = $true
            comment           = $script:Comment
        }
        Write-Ok 'Rule group enabled'
    }
}

#endregion

#region Attach to prevention policies -----------------------------------------------------------

if ($AllWindowsPolicies) {
    $targets = @($policies | Where-Object { $ExcludePolicyName -notcontains $_.name })
} else {
    $targets = @()
    foreach ($n in $PolicyName) {
        $p = @($policies | Where-Object { $_.name -eq $n }) | Select-Object -First 1
        if ($p) { $targets += $p } else { Write-Warn2 "Windows prevention policy '$n' not found - skipped." }
    }
}

$attachedNames = @()
foreach ($p in $targets) {
    $already = $false
    if ($group) { $already = @((Get-List $p 'ioa_rule_groups') | Where-Object { $_.id -eq $group.id }).Count -gt 0 }
    if ($already) { Write-Step "Already attached to '$($p.name)'"; $attachedNames += $p.name; continue }
    if (-not $p.enabled) { Write-Warn2 "Policy '$($p.name)' is disabled - attaching anyway, but it has no effect until enabled." }
    if ($PSCmdlet.ShouldProcess($p.name, "Attach rule group '$groupName'")) {
        # The API accepts one policy per add-rule-group call.
        $null = Invoke-Falcon -Method POST -Path '/policy/entities/prevention-actions/v1?action_name=add-rule-group' `
            -Body @{ ids = @($p.id); action_parameters = @(@{ name = 'rule_group_id'; value = $group.id }) }
        Write-Ok "Attached to policy '$($p.name)'"
        $attachedNames += $p.name
    }
}

#endregion

#region IOC -------------------------------------------------------------------------------------

if (-not $SkipIoc) {
    foreach ($ioc in @($pack.iocs)) {
        $f = [Uri]::EscapeDataString("type:'$($ioc.type)'+value:'$($ioc.value)'")
        try {
            $found = Invoke-Falcon -Method GET -Path "/iocs/queries/indicators/v1?filter=$f"
        } catch {
            Write-Warn2 "Cannot read IOC Management ($($_.Exception.Message)). Add the IOC scope or use -SkipIoc. The IOA network rule still covers $($ioc.value)."
            break
        }
        if ((Get-List $found 'resources').Count -gt 0) { Write-Step "IOC $($ioc.value) already exists - left as is."; continue }
        if ($PSCmdlet.ShouldProcess("$($ioc.type) $($ioc.value)", "Add IOC ($($ioc.action), $($ioc.severity))")) {
            $null = Invoke-Falcon -Method POST -Path '/iocs/entities/indicators/v1?retrodetects=true' -Body @{
                comment    = $script:Comment
                indicators = @(@{
                    type             = $ioc.type
                    value            = $ioc.value
                    action           = $ioc.action
                    severity         = $ioc.severity
                    platforms        = @($ioc.platforms)
                    applied_globally = $true
                    description      = $ioc.description
                    tags             = @($ioc.tags)
                    source           = $ioc.source
                })
            }
            Write-Ok "Added IOC $($ioc.value)"
        }
    }
}

#endregion

#region Summary ---------------------------------------------------------------------------------

Write-Host ''
Write-Ok 'Done.'
Write-Host "    Rule group : $groupName"
Write-Host "    Mode       : $Mode"
Write-Host "    Policies   : $(if ($attachedNames.Count) { $attachedNames -join ', ' } else { '(none)' })"
Write-Host ''
Write-Host '    Next: verify in Endpoint security > Custom IOA rule groups, then install the .NET update AND the Windows OOB update, restart, rotate machineKeys.' -ForegroundColor Yellow

#endregion
