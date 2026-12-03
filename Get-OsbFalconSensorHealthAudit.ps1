<#
.SYNOPSIS
  READ-ONLY audit of CrowdStrike Falcon sensor health: stale check-ins, reduced functionality
  mode (RFM) and outdated sensor versions.

.DESCRIPTION
  Uses the PSFalcon module (https://github.com/CrowdStrike/psfalcon) to read host records
  with Get-FalconHost. No host, policy or sensor setting is changed.

  Falcon API client scope (read-only): Hosts: Read   (no Write scope is needed or used)
  Credentials are read from environment variables only. Nothing is hardcoded or written to disk:
    $env:FALCON_CLIENT_ID
    $env:FALCON_CLIENT_SECRET
    $env:FALCON_CLOUD          (optional: us-1, us-2, eu-1, us-gov-1, us-gov-2; default us-1)

  The only write-type call is the OAuth2 token request / revocation for this script's own token.

.PARAMETER StaleDays
  A host is "stale" if it has not checked in for more than this many days. Default 14.

.PARAMETER MinimumSensorVersion
  Optional. Hosts below this version are flagged (all branches).

.PARAMETER MinimumBuildByBranch
  Optional hashtable of minimum builds per sensor branch, key = "Major.Minor" without leading zeros,
  for example @{ '7.40' = '7.40.21309'; '8.10' = '8.10.21408' }. Takes precedence over
  -MinimumSensorVersion for the branches listed. Copy the fixed builds from the vendor advisory
  or from your own sensor update policy.

.PARAMETER VersionCheckPlatform
  Platform name the version check applies to (matches platform_name). Default 'Windows'. Use 'All' for every platform.

.PARAMETER OutputPath
  CSV file written on the local machine (flagged hosts only). Default: current folder, timestamped name.

.EXAMPLE
  $env:FALCON_CLIENT_ID = '<read-only client id>'; $env:FALCON_CLIENT_SECRET = '<read-only secret>'
  .\Get-OsbFalconSensorHealthAudit.ps1 -StaleDays 14 -MinimumBuildByBranch @{ '7.40' = '7.40.21309' }
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)][int]$StaleDays = 14,
    [version]$MinimumSensorVersion,
    [hashtable]$MinimumBuildByBranch,
    [string]$VersionCheckPlatform = 'Windows',
    [string]$OutputPath = (Join-Path -Path (Get-Location) -ChildPath ('Falcon-Sensor-Health-{0}.csv' -f (Get-Date -Format 'yyyyMMdd-HHmm')))
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# --- 1. Prerequisites ------------------------------------------------------------------------------------------
foreach ($cmd in 'Request-FalconToken', 'Get-FalconHost', 'Revoke-FalconToken') {
    if (-not (Get-Command -Name $cmd -ErrorAction SilentlyContinue)) {
        throw "Cmdlet '$cmd' not found. Install PSFalcon first: Install-Module -Name PSFalcon -Scope CurrentUser"
    }
}
if ([string]::IsNullOrWhiteSpace($env:FALCON_CLIENT_ID) -or [string]::IsNullOrWhiteSpace($env:FALCON_CLIENT_SECRET)) {
    throw 'Set the environment variables FALCON_CLIENT_ID and FALCON_CLIENT_SECRET for a read-only API client (scope: Hosts: Read).'
}
$cloud = if ([string]::IsNullOrWhiteSpace($env:FALCON_CLOUD)) { 'us-1' } else { $env:FALCON_CLOUD }

# --- helpers (strict-mode safe) --------------------------------------------------------------------------------
function Get-HostProperty {
    param($HostObject, [string]$Name)
    $prop = $HostObject.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function ConvertTo-UtcDate {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $parsed = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
        return $parsed.UtcDateTime
    }
    return $null
}

function ConvertTo-SensorVersion {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    $parsed = $null
    if ([version]::TryParse([string]$Value, [ref]$parsed)) { return $parsed }
    return $null
}

# --- 2. Read hosts (Hosts: Read) ---------------------------------------------------------------------------------
$hosts = @()
try {
    Request-FalconToken -ClientId $env:FALCON_CLIENT_ID -ClientSecret $env:FALCON_CLIENT_SECRET -Cloud $cloud
    $hosts = @(Get-FalconHost -Detailed -All)
}
catch {
    throw ('Falcon API read failed. Check the cloud region, the client credentials and the Hosts: Read scope. Details: {0}' -f $_.Exception.Message)
}
finally {
    try { Revoke-FalconToken } catch { }
}

# --- 3. Evaluate -----------------------------------------------------------------------------------------------
$now = (Get-Date).ToUniversalTime()
$cutoff = $now.AddDays(-$StaleDays)

$rows = foreach ($h in $hosts) {
    $platform   = [string](Get-HostProperty $h 'platform_name')
    $lastSeen   = ConvertTo-UtcDate (Get-HostProperty $h 'last_seen')
    $rfmRaw     = Get-HostProperty $h 'reduced_functionality_mode'
    $rawVersion = [string](Get-HostProperty $h 'agent_version')
    $version    = ConvertTo-SensorVersion $rawVersion

    $flags = New-Object System.Collections.Generic.List[string]

    $daysSince = $null
    if ($null -eq $lastSeen) { $flags.Add('LAST-SEEN-UNKNOWN') }
    else {
        $daysSince = [math]::Round(($now - $lastSeen).TotalDays, 1)
        if ($lastSeen -lt $cutoff) { $flags.Add('STALE-CHECK-IN') }
    }

    if (("$rfmRaw" -eq 'yes') -or ($rfmRaw -is [bool] -and $rfmRaw)) { $flags.Add('REDUCED-FUNCTIONALITY-MODE') }

    $requiredText = ''
    $appliesHere = ($VersionCheckPlatform -eq 'All') -or ($platform -eq $VersionCheckPlatform)
    if ($appliesHere -and ($MinimumSensorVersion -or $MinimumBuildByBranch)) {
        if ($null -eq $version) { $flags.Add('VERSION-UNPARSEABLE') }
        else {
            $required = $null
            $branchKey = '{0}.{1}' -f $version.Major, $version.Minor
            if ($MinimumBuildByBranch -and $MinimumBuildByBranch.ContainsKey($branchKey)) {
                $required = [version]$MinimumBuildByBranch[$branchKey]
            }
            elseif ($MinimumSensorVersion) { $required = $MinimumSensorVersion }

            if ($null -ne $required) {
                $requiredText = $required.ToString()
                if ($version -lt $required) { $flags.Add('SENSOR-BELOW-REQUIRED-VERSION') }
            }
        }
    }

    if ($flags.Count -gt 0) {
        [pscustomobject]@{
            Hostname        = [string](Get-HostProperty $h 'hostname')
            Platform        = $platform
            OsVersion       = [string](Get-HostProperty $h 'os_version')
            SensorVersion   = $rawVersion
            RequiredVersion = $requiredText
            LastSeenUtc     = $lastSeen
            DaysSinceSeen   = $daysSince
            Rfm             = [string]$rfmRaw
            Status          = [string](Get-HostProperty $h 'status')
            Flags           = ($flags -join '; ')
            DeviceId        = [string](Get-HostProperty $h 'device_id')
        }
    }
}
$rows = @($rows)

# --- 4. Console summary ---------------------------------------------------------------------------------------------
Write-Host ''
Write-Host ('Hosts read:                          {0}' -f $hosts.Count)
Write-Host ('Hosts with at least one flag:        {0}' -f $rows.Count)
Write-Host ('  stale check-in (> {0} days):        {1}' -f $StaleDays, @($rows | Where-Object { $_.Flags -match 'STALE-CHECK-IN' }).Count)
Write-Host ('  reduced functionality mode (RFM):  {0}' -f @($rows | Where-Object { $_.Flags -match 'REDUCED-FUNCTIONALITY-MODE' }).Count)
Write-Host ('  sensor below required version:     {0}' -f @($rows | Where-Object { $_.Flags -match 'SENSOR-BELOW-REQUIRED-VERSION' }).Count)
if (-not ($MinimumSensorVersion -or $MinimumBuildByBranch)) {
    Write-Host 'Version check skipped: pass -MinimumSensorVersion or -MinimumBuildByBranch to enable it.'
}

if ($hosts.Count -gt 0) {
    Write-Host ''
    Write-Host 'Sensor versions in use (top 10):'
    $hosts | Group-Object { [string](Get-HostProperty $_ 'agent_version') } |
        Sort-Object Count -Descending | Select-Object -First 10 |
        Format-Table @{ n = 'SensorVersion'; e = { $_.Name } }, Count -AutoSize
}

# --- 5. CSV export (local file only, flagged hosts) -----------------------------------------------------------------
$csvParams = @{ Path = $OutputPath; Encoding = 'UTF8' }
if ($PSVersionTable.PSVersion.Major -lt 7) { $csvParams['NoTypeInformation'] = $true }
$rows | Sort-Object -Property Flags, Hostname | Export-Csv @csvParams
Write-Host ('CSV written: {0}' -f $OutputPath)
