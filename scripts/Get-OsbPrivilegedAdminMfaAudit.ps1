# Copyright 2026 OSB Consulting Mentha
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

<#
.SYNOPSIS
  READ-ONLY audit: who holds privileged Entra ID roles, and which authentication methods
  are registered for those accounts?

.DESCRIPTION
  Reads role definitions and role assignments, resolves each assigned principal, reads the
  registered authentication methods of the USER accounts only, and exports one CSV row per
  principal. Nothing is created, changed or deleted in the tenant.

  Microsoft Graph permissions (delegated, read-only):
    RoleManagement.Read.Directory, UserAuthenticationMethod.Read.All, User.Read.All
  Admin consent is required once for these three permissions. Consent is granted to
  the first-party application "Microsoft Graph Command Line Tools" (application ID
  14d82eec-204b-4c2f-b7e8-296a70dab67e). It is tenant-wide and remains after
  Disconnect-MgGraph. It is not limited to the accounts the script actually reads.
  A Global Administrator or Privileged Role Administrator can grant consent; a
  Global Reader can run the script afterwards but cannot grant it.
  UserAuthenticationMethod.Read.All allows the consented application to read
  registered authentication methods for every user in the tenant, not only
  privileged accounts. The script itself only queries the privileged principals
  it lists. To revoke consent, open Enterprise applications in the Microsoft Entra
  admin centre, select Microsoft Graph Command Line Tools, open Permissions, and
  revoke the admin consent (or remove the application). See the README for the full wording.
  Entra role for the signed-in admin (least privilege, to run the script): Global Reader.

  Notes
  - "Registered" is not "enforced": confirm enforcement in Conditional Access / Authentication Strength.
  - Group principals (role-assignable groups) and service principals are listed but not expanded.
  - Eligible (PIM) assignments are optional (-IncludeEligible); they need Entra ID P2 / Governance.
  - The CSV contains account names and user principal names. Store it like any other admin report.
  - Microsoft Graph v1.0 may not expose hardware OATH tokens (hardwareOath) through
    this authentication methods API; a user who has only that factor could be flagged
    incorrectly. Methods qrCodePin and external exist in v1.0 but are not classified
    as MFA-capable or phishing-resistant by this script.

.PARAMETER RoleNames
  Display names of the roles to audit. Defaults to a core set of privileged built-in roles.

.PARAMETER IncludeEligible
  Also read eligible (PIM) role assignments. Skipped with a warning if the tenant is not licensed.

.PARAMETER OutputPath
  CSV file written on the local machine. Default: current folder, timestamped name.

.PARAMETER TenantId
  Optional tenant ID or domain.

.EXAMPLE
  .\Get-OsbPrivilegedAdminMfaAudit.ps1 -IncludeEligible
#>
[CmdletBinding()]
param(
    [string[]]$RoleNames = @(
        'Global Administrator',
        'Privileged Role Administrator',
        'Privileged Authentication Administrator',
        'Security Administrator',
        'Conditional Access Administrator',
        'Authentication Administrator',
        'User Administrator',
        'Exchange Administrator',
        'SharePoint Administrator',
        'Application Administrator',
        'Cloud Application Administrator'
    ),
    [switch]$IncludeEligible,
    [string]$OutputPath = (Join-Path -Path (Get-Location) -ChildPath ('Privileged-Admin-MFA-Audit-{0}.csv' -f (Get-Date -Format 'yyyyMMdd-HHmm'))),
    [string]$TenantId
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$required = @('Connect-MgGraph', 'Disconnect-MgGraph', 'Get-MgRoleManagementDirectoryRoleDefinition',
              'Get-MgRoleManagementDirectoryRoleAssignment', 'Get-MgUser', 'Get-MgUserAuthenticationMethod')
if ($IncludeEligible) { $required += 'Get-MgRoleManagementDirectoryRoleEligibilitySchedule' }
foreach ($cmd in $required) {
    if (-not (Get-Command -Name $cmd -ErrorAction SilentlyContinue)) {
        throw "Cmdlet '$cmd' not found. Install the read-only SDK modules first, one at a time: Install-Module <ModuleName> -Repository PSGallery -Scope CurrentUser (Microsoft.Graph.Authentication, Microsoft.Graph.Identity.Governance, Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Users)"
    }
}

# Method-type classification (names from the Microsoft Entra authentication methods API overview)
$phishingResistant = @('fido2', 'windowsHelloForBusiness', 'platformCredential')
$mfaCapable        = @('microsoftAuthenticator', 'softwareOath', 'hardwareOath', 'phone', 'fido2',
                       'windowsHelloForBusiness', 'platformCredential', 'x509Certificate')

function Get-MethodName {
    param($Method)
    $type = ''
    if ($null -ne $Method.AdditionalProperties -and $Method.AdditionalProperties.ContainsKey('@odata.type')) {
        $type = [string]$Method.AdditionalProperties['@odata.type']
    }
    $type = $type -replace '^#microsoft\.graph\.', '' -replace 'AuthenticationMethod$', ''
    if ([string]::IsNullOrWhiteSpace($type)) { return 'unknown' }
    return $type
}

try {
    # --- 1. Connect with three read-only scopes --------------------------------------------------------
    $connectParams = @{ Scopes = @('RoleManagement.Read.Directory', 'UserAuthenticationMethod.Read.All', 'User.Read.All'); NoWelcome = $true }
    if ($TenantId) { $connectParams['TenantId'] = $TenantId }
    Connect-MgGraph @connectParams | Out-Null

    # --- 2. Role definitions in scope --------------------------------------------------------------------
    $allDefinitions = @(Get-MgRoleManagementDirectoryRoleDefinition -All)
    $definitions = @($allDefinitions | Where-Object { $RoleNames -contains $_.DisplayName })
    foreach ($name in $RoleNames) {
        if (-not ($definitions | Where-Object { $_.DisplayName -eq $name })) { Write-Warning "Role not found in this tenant: $name" }
    }

    # --- 3. Assignments (active, and optionally eligible) -----------------------------------------------
    $assignments = New-Object System.Collections.Generic.List[object]
    foreach ($def in $definitions) {
        $filter = "roleDefinitionId eq '{0}'" -f $def.Id
        foreach ($a in @(Get-MgRoleManagementDirectoryRoleAssignment -Filter $filter -All)) {
            $assignments.Add([pscustomobject]@{ PrincipalId = $a.PrincipalId; Role = $def.DisplayName; Kind = 'Active' })
        }
        if ($IncludeEligible) {
            try {
                foreach ($e in @(Get-MgRoleManagementDirectoryRoleEligibilitySchedule -Filter $filter -All)) {
                    $assignments.Add([pscustomobject]@{ PrincipalId = $e.PrincipalId; Role = $def.DisplayName; Kind = 'Eligible' })
                }
            }
            catch {
                Write-Warning ('Eligible assignments skipped (licence or permission): {0}' -f $_.Exception.Message)
                $IncludeEligible = $false
            }
        }
    }

    # --- 4. One row per principal -----------------------------------------------------------------------
    $rows = foreach ($group in ($assignments | Group-Object -Property PrincipalId)) {
        $principalId = $group.Name
        $roles = ($group.Group | ForEach-Object { '{0} ({1})' -f $_.Role, $_.Kind } | Sort-Object -Unique) -join '; '

        $user = $null
        $lookupNote = ''
        try {
            $user = Get-MgUser -UserId $principalId -Property @('id', 'displayName', 'userPrincipalName', 'accountEnabled', 'userType', 'onPremisesSyncEnabled')
        }
        catch {
            if ($_.Exception.Message -match 'ResourceNotFound|does not exist|NotFound') { $lookupNote = 'NON-USER-PRINCIPAL-REVIEW-MANUALLY' }
            else { $lookupNote = 'USER-LOOKUP-ERROR' }
        }

        if ($null -eq $user) {
            [pscustomobject]@{
                DisplayName = ''; UserPrincipalName = ''; PrincipalId = $principalId; PrincipalType = 'Group or service principal (or lookup error)'
                AccountEnabled = ''; UserType = ''; Roles = $roles; RegisteredMethods = ''; MfaCapable = ''
                PhishingResistant = ''; Flags = $lookupNote
            }
            continue
        }

        $methodNames = @()
        $flags = New-Object System.Collections.Generic.List[string]
        try {
            $methodNames = @(Get-MgUserAuthenticationMethod -UserId $principalId -All | ForEach-Object { Get-MethodName -Method $_ } | Sort-Object -Unique)
        }
        catch {
            $flags.Add('METHODS-NOT-READABLE')
        }

        $hasMfa = @($methodNames | Where-Object { $mfaCapable -contains $_ }).Count -gt 0
        $hasPhishingResistant = @($methodNames | Where-Object { $phishingResistant -contains $_ }).Count -gt 0

        if (-not ($flags -contains 'METHODS-NOT-READABLE')) {
            if (-not $hasMfa) { $flags.Add('NO-MFA-METHOD-REGISTERED') }
            elseif (-not $hasPhishingResistant) { $flags.Add('NO-PHISHING-RESISTANT-METHOD') }
            if ($hasMfa -and (@($methodNames | Where-Object { $_ -ne 'password' -and $_ -ne 'email' -and $_ -ne 'phone' }).Count -eq 0)) { $flags.Add('PHONE-ONLY-SMS-OR-VOICE') }
            if ($methodNames -contains 'temporaryAccessPass') { $flags.Add('TEMPORARY-ACCESS-PASS-PRESENT') }
        }
        if ($user.AccountEnabled -eq $false) { $flags.Add('ACCOUNT-DISABLED') }
        if ($user.UserType -eq 'Guest') { $flags.Add('GUEST-ACCOUNT') }
        if ($user.OnPremisesSyncEnabled -eq $true) { $flags.Add('SYNCED-FROM-ON-PREMISES') }

        [pscustomobject]@{
            DisplayName       = $user.DisplayName
            UserPrincipalName = $user.UserPrincipalName
            PrincipalId       = $principalId
            PrincipalType     = 'User'
            AccountEnabled    = $user.AccountEnabled
            UserType          = $user.UserType
            Roles             = $roles
            RegisteredMethods = ($methodNames -join ', ')
            MfaCapable        = $hasMfa
            PhishingResistant = $hasPhishingResistant
            Flags             = ($flags -join '; ')
        }
    }
    $rows = @($rows)

    # --- 5. Console summary -------------------------------------------------------------------------------
    $userRows = @($rows | Where-Object { $_.PrincipalType -eq 'User' })
    $globalAdmins = @($assignments | Where-Object { $_.Role -eq 'Global Administrator' -and $_.Kind -eq 'Active' } | Select-Object -ExpandProperty PrincipalId -Unique)

    Write-Host ''
    Write-Host ('Privileged principals found:                {0}' -f $rows.Count)
    Write-Host ('  user accounts:                            {0}' -f $userRows.Count)
    Write-Host ('  active Global Administrator principals:   {0}  (Microsoft recommends fewer than five)' -f $globalAdmins.Count)
    Write-Host ('  user accounts with no MFA method:         {0}' -f @($userRows | Where-Object { $_.Flags -match 'NO-MFA-METHOD-REGISTERED' }).Count)
    Write-Host ('  user accounts without phishing-resistant: {0}' -f @($userRows | Where-Object { $_.PhishingResistant -eq $false }).Count)
    Write-Host ('  principals to review manually:            {0}' -f @($rows | Where-Object { $_.PrincipalType -ne 'User' }).Count)

    $attention = @($rows | Where-Object { $_.Flags })
    if ($attention.Count -gt 0) {
        Write-Host ''
        Write-Host 'Accounts with flags:'
        $attention | Format-Table UserPrincipalName, Roles, Flags -AutoSize -Wrap
    }

    # --- 6. CSV export (local file only) ---------------------------------------------------------------------
    $csvParams = @{ Path = $OutputPath; Encoding = 'UTF8' }
    if ($PSVersionTable.PSVersion.Major -lt 7) { $csvParams['NoTypeInformation'] = $true }
    $rows | Sort-Object -Property UserPrincipalName | Export-Csv @csvParams
    Write-Host ('CSV written: {0}' -f $OutputPath)
    Write-Warning 'The CSV may contain account names, user principal names and role assignments. Store it like any other admin report and do not commit it to a repository.'
}
finally {
    try { Disconnect-MgGraph | Out-Null } catch { }
}
