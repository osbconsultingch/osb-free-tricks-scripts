<#
.SYNOPSIS
  READ-ONLY audit: does Microsoft Entra Conditional Access target and block the device code flow?

.DESCRIPTION
  Lists all Conditional Access policies, flags those that target the "Device code flow"
  authentication flow (transferMethods = deviceCodeFlow), and reports whether at least one
  ENABLED policy blocks it. Nothing is created, changed or deleted in the tenant.

  Microsoft Graph permission (delegated, read-only): Policy.Read.All
  Entra role for the signed-in admin (least privilege): Security Reader or Global Reader.

.PARAMETER OutputPath
  CSV file written on the local machine. Default: current folder, timestamped name.

.PARAMETER TenantId
  Optional tenant ID or domain, if the admin account belongs to several tenants.

.EXAMPLE
  .\Get-OsbDeviceCodeCaAudit.ps1
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path -Path (Get-Location) -ChildPath ('CA-DeviceCode-Audit-{0}.csv' -f (Get-Date -Format 'yyyyMMdd-HHmm'))),
    [string]$TenantId
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# --- 1. Prerequisites: cmdlets only (no module is installed or changed by this script) -------------
foreach ($cmd in 'Connect-MgGraph', 'Disconnect-MgGraph', 'Get-MgIdentityConditionalAccessPolicy', 'Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy') {
    if (-not (Get-Command -Name $cmd -ErrorAction SilentlyContinue)) {
        throw "Cmdlet '$cmd' not found. Install the read-only SDK modules first: Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Identity.SignIns -Scope CurrentUser"
    }
}

function Test-ContainsValue {
    param($Collection, [string]$Value)
    if ($null -eq $Collection) { return $false }
    return (@($Collection) -contains $Value)
}

function Get-ItemCount {
    param($Collection)
    if ($null -eq $Collection) { return 0 }
    return @($Collection | Where-Object { $null -ne $_ }).Count
}

try {
    # --- 2. Connect with ONE read-only scope --------------------------------------------------------
    $connectParams = @{ Scopes = @('Policy.Read.All'); NoWelcome = $true }
    if ($TenantId) { $connectParams['TenantId'] = $TenantId }
    Connect-MgGraph @connectParams | Out-Null

    # --- 3. Security Defaults state (informational) -------------------------------------------------
    $securityDefaults = $null
    try {
        $securityDefaults = [bool](Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy).IsEnabled
    }
    catch {
        Write-Warning ('Security Defaults state could not be read: {0}' -f $_.Exception.Message)
    }

    # --- 4. Read the Conditional Access policies ----------------------------------------------------
    try {
        $policies = @(Get-MgIdentityConditionalAccessPolicy -All)
    }
    catch {
        throw ('Conditional Access policies could not be read. Check the licence (Business Premium or Entra ID P1/P2), the signed-in role and admin consent for Policy.Read.All. Details: {0}' -f $_.Exception.Message)
    }

    # --- 5. Evaluate each policy ----------------------------------------------------------------------
    $rows = foreach ($p in $policies) {
        $transfer = ''
        $cond = $p.Conditions
        if ($null -ne $cond -and $null -ne $cond.AuthenticationFlows -and $null -ne $cond.AuthenticationFlows.TransferMethods) {
            $transfer = [string]$cond.AuthenticationFlows.TransferMethods
        }
        $targetsDeviceCode = ($transfer -match 'deviceCodeFlow')

        $blocks = $false
        if ($null -ne $p.GrantControls) { $blocks = Test-ContainsValue -Collection $p.GrantControls.BuiltInControls -Value 'block' }

        $allUsers = $false; $allApps = $false; $exclusions = 0
        if ($null -ne $cond -and $null -ne $cond.Users) {
            $allUsers = Test-ContainsValue -Collection $cond.Users.IncludeUsers -Value 'All'
            $exclusions = (Get-ItemCount $cond.Users.ExcludeUsers) + (Get-ItemCount $cond.Users.ExcludeGroups) + (Get-ItemCount $cond.Users.ExcludeRoles)
        }
        if ($null -ne $cond -and $null -ne $cond.Applications) {
            $allApps = Test-ContainsValue -Collection $cond.Applications.IncludeApplications -Value 'All'
        }

        $assessment = 'Not related to device code flow'
        if ($targetsDeviceCode) {
            if ($blocks -and $p.State -eq 'enabled') { $assessment = 'ENFORCED - blocks device code flow' }
            elseif ($blocks -and $p.State -eq 'enabledForReportingButNotEnforced') { $assessment = 'REPORT-ONLY - logs what would be blocked' }
            elseif ($p.State -eq 'disabled') { $assessment = 'DISABLED' }
            else { $assessment = 'TARGETS device code flow with a non-block control - review' }
        }

        [pscustomobject]@{
            PolicyName          = $p.DisplayName
            State               = $p.State
            TargetsDeviceCode   = $targetsDeviceCode
            GrantsBlock         = $blocks
            IncludesAllUsers    = $allUsers
            IncludesAllApps     = $allApps
            ExclusionCount      = $exclusions
            Assessment          = $assessment
            LastModifiedUtc     = $p.ModifiedDateTime
            PolicyId            = $p.Id
        }
    }
    $rows = @($rows)

    # --- 6. Console report ------------------------------------------------------------------------------
    Write-Host ''
    Write-Host ('Conditional Access policies found: {0}' -f $rows.Count)
    if ($null -ne $securityDefaults) { Write-Host ('Security Defaults enabled: {0}' -f $securityDefaults) }

    $enabled = @($rows | Where-Object { $_.State -eq 'enabled' })
    Write-Host ('Enabled policies: {0}' -f $enabled.Count)
    if ($enabled.Count -gt 0) {
        $enabled | Sort-Object PolicyName | Format-Table PolicyName, TargetsDeviceCode, GrantsBlock, IncludesAllUsers, ExclusionCount, Assessment -AutoSize
    }

    $related = @($rows | Where-Object { $_.TargetsDeviceCode })
    Write-Host ('Policies that target the device code flow (any state): {0}' -f $related.Count)
    if ($related.Count -gt 0) {
        $related | Format-Table PolicyName, State, GrantsBlock, IncludesAllUsers, ExclusionCount -AutoSize
    }

    $enforced   = @($rows | Where-Object { $_.Assessment -like 'ENFORCED*' })
    $reportOnly = @($rows | Where-Object { $_.Assessment -like 'REPORT-ONLY*' })

    Write-Host '--- RESULT ---'
    if ($enforced.Count -gt 0) {
        $broad = @($enforced | Where-Object { $_.IncludesAllUsers -and $_.IncludesAllApps })
        if ($broad.Count -gt 0) {
            Write-Host 'OK: at least one enabled policy blocks device code flow for all users and all resources. Review its exclusions.'
        }
        else {
            Write-Host 'PARTIAL: an enabled policy blocks device code flow, but not for all users and all resources. Review its scope.'
        }
    }
    elseif ($reportOnly.Count -gt 0) {
        Write-Host 'REPORT-ONLY: a policy targets device code flow but does not enforce it yet. Review the sign-in impact, then plan enforcement through change control.'
    }
    else {
        Write-Host 'FINDING: no Conditional Access policy targets the device code flow.'
        if ($rows.Count -eq 0 -and $securityDefaults) {
            Write-Host 'Note: no Conditional Access policies exist and Security Defaults are on. Conditional Access needs Business Premium or Entra ID P1/P2.'
        }
    }

    # --- 7. CSV export (local file only) --------------------------------------------------------------------
    $csvParams = @{ Path = $OutputPath; Encoding = 'UTF8' }
    if ($PSVersionTable.PSVersion.Major -lt 7) { $csvParams['NoTypeInformation'] = $true }
    $rows | Export-Csv @csvParams
    Write-Host ('CSV written: {0}' -f $OutputPath)
}
finally {
    try { Disconnect-MgGraph | Out-Null } catch { }
}
