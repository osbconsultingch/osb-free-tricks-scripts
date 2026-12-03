# OSB Free Tricks — Issue #1 Read-Only Audit Scripts (Microsoft 365 & CrowdStrike)

Three read-only PowerShell scripts from OSB Consulting, published as Issue #1 of the OSB Free Tricks Monthly Newsletter. They answer three practical questions:

1. Does Microsoft Entra Conditional Access target and block the device code flow?
2. Who holds privileged Entra roles, and which authentication methods are registered on those accounts?
3. Which CrowdStrike Falcon sensors are stale, in Reduced Functionality Mode, or below a version you define?

Nothing in these scripts creates, updates or deletes anything in your tenant or your Falcon console. The only file written is a CSV on the machine where you run the script.

## Read-only disclaimer

- The scripts are strictly read-only against Microsoft Graph and the Falcon API. The Falcon script's only non-read call is the request and revocation of its own OAuth2 token.
- No credentials or tenant data are hardcoded. The Microsoft scripts sign in interactively with delegated, read-only scopes. The Falcon script reads its API client from environment variables.
- They stop with a plain message on a missing module, missing permission or API error, and sign out or revoke their own token at the end.
- Compatible with Windows PowerShell 5.1 and PowerShell 7+.
- Cmdlet names, parameters and scopes were checked against Microsoft Learn and the PSFalcon documentation, and against the published module packages (Microsoft Graph PowerShell SDK 2.42.0, PSFalcon 2.2.9). The scripts parse without errors and their logic was tested with simulated data. They have **not** been run against a live tenant or Falcon console by us. Start in a test tenant or on a read-only pilot, as with any script.
- The scripts do not guarantee a result, a configuration, or a compliance outcome. "Registered" is not the same as "enforced".
- Released under the MIT License. See `LICENSE`.

## Scripts

| Script | Platform | What it checks | Required read-only permissions |
| --- | --- | --- | --- |
| `Get-OsbDeviceCodeCaAudit.ps1` | Microsoft Entra ID / Microsoft Graph | Lists Conditional Access policies, flags those that target the device code flow, and reports whether at least one enabled policy blocks it. Also reports whether Security Defaults are on. | Graph delegated permission: `Policy.Read.All`. Signed-in Entra role (least privilege): Security Reader or Global Reader. Conditional Access requires Microsoft 365 Business Premium or Microsoft Entra ID P1/P2 (or a suite that includes them). |
| `Get-OsbPrivilegedAdminMfaAudit.ps1` | Microsoft 365 / Entra ID, Microsoft Graph | Lists principals that hold a core set of privileged Entra roles and, for user accounts, the authentication methods registered on those accounts, with flags that deserve review. Writes one CSV row per principal. | Graph delegated permissions: `RoleManagement.Read.Directory`, `UserAuthenticationMethod.Read.All`, `User.Read.All` (admin consent required once). Signed-in Entra role (least privilege): Global Reader. Eligible (PIM) assignments are optional (`-IncludeEligible`) and need Microsoft Entra ID P2 or ID Governance. |
| `Get-OsbFalconSensorHealthAudit.ps1` | CrowdStrike Falcon (PSFalcon) | Flags hosts with no check-in for more than 14 days (configurable), Reduced Functionality Mode (RFM), or a sensor version below a minimum you supply. Writes a CSV of flagged hosts only. | Falcon API client scope: **Hosts: Read** only. No Write scope. Credentials from environment variables: `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET`, and optionally `FALCON_CLOUD` (`us-1`, `us-2`, `eu-1`, `us-gov-1`, `us-gov-2`; default `us-1`). |

## Prerequisites and quick start

Install only the modules named below, in the current-user scope. Then copy each `.ps1` file locally and run it from PowerShell.

### 1. Device code flow — Conditional Access

```powershell
Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Identity.SignIns -Scope CurrentUser
.\Get-OsbDeviceCodeCaAudit.ps1
```

Optional: `.\Get-OsbDeviceCodeCaAudit.ps1 -TenantId <tenant-id-or-domain>` if the signed-in account belongs to several tenants. The script writes a timestamped CSV in the current folder by default (`-OutputPath` to override).

Console result in brief: `OK` (an enabled policy blocks the flow for all users and all resources — review exclusions), `PARTIAL` (a blocking policy exists but is scoped), `REPORT-ONLY` (a policy exists but only logs), or `FINDING` (nothing targets the flow). That last result is a common starting point, not an emergency. Following Microsoft's guidance, any new blocking policy should be created in report-only mode first.

### 2. Privileged admin MFA methods

```powershell
Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Identity.Governance, Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Users -Scope CurrentUser
.\Get-OsbPrivilegedAdminMfaAudit.ps1
```

To include eligible (PIM) assignments, if licensed:

```powershell
.\Get-OsbPrivilegedAdminMfaAudit.ps1 -IncludeEligible
```

The CSV contains account names. Store it like any other admin report. Flags such as `NO-MFA-METHOD-REGISTERED` or `NO-PHISHING-RESISTANT-METHOD` are for review; registered methods are not the same as Conditional Access or Authentication Strength enforcement. Microsoft recommends fewer than five Global Administrators; the script prints the count. This script only reads the small set of privileged accounts, not the whole directory.

### 3. Falcon sensor health

In the Falcon console, create a dedicated API client with exactly one scope: **Hosts: Read**. Then, in your session (values from your secret store, not from this repo):

```powershell
Install-Module -Name PSFalcon -Scope CurrentUser
$env:FALCON_CLIENT_ID = '<read-only client id>'
$env:FALCON_CLIENT_SECRET = '<read-only secret>'
# optional: $env:FALCON_CLOUD = 'eu-1'
.\Get-OsbFalconSensorHealthAudit.ps1 -StaleDays 14
```

To also flag sensor builds below a minimum, pass `-MinimumSensorVersion` or `-MinimumBuildByBranch`. Without either, the version check is skipped and the script says so. Always take the exact fixed build for your branch from the vendor advisory or from your own sensor update policy. Example using fixed builds listed by CrowdStrike for CVE-2026-40058 (Windows sensor; confirm against the current advisory before you use them):

```powershell
.\Get-OsbFalconSensorHealthAudit.ps1 -StaleDays 14 -MinimumBuildByBranch @{ '7.40' = '7.40.21309'; '7.39' = '7.39.21113'; '8.10' = '8.10.21408' }
```

Remove the environment variables from the session when finished. Use the CSV as a report only. Sensor updates, policy changes and host clean-up are made through your Falcon sensor update policies and your change control.

## References

- Swiss NCSC (OFCS), Week 48 — device code phishing against Microsoft sign-in (published 1 December 2026): [EN](https://www.bacs.admin.ch/en/26w48-en) · [FR](https://www.bacs.admin.ch/fr/26w48-fr)
- Microsoft Learn — Block authentication flows with Conditional Access: https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows
- Microsoft Graph — List Conditional Access policies: https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-list-policies
- Microsoft Graph — `authenticationFlows` resource: https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessauthenticationflows
- Microsoft Graph — Directory role assignments: https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignments
- Microsoft Graph — Role eligibility schedules: https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleeligibilityschedules
- Microsoft Graph — List authentication methods: https://learn.microsoft.com/en-us/graph/api/authentication-list-methods
- Microsoft Learn — Best practices for Entra roles: https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices
- CrowdStrike — CVE-2026-40058 (Falcon sensor for Windows): https://www.crowdstrike.com/en-us/security-advisories/cve-2026-40058
- PSFalcon — `Get-FalconHost`: https://github.com/CrowdStrike/psfalcon/wiki/Get-FalconHost
- PSFalcon — `Request-FalconToken`: https://github.com/CrowdStrike/psfalcon/wiki/Request-FalconToken
- CrowdStrike Developer — Hosts API: https://developer.crowdstrike.com/api-reference/collections/hosts/

---

OSB Consulting Mentha, Courtelary, Switzerland · https://www.osbconsulting.ch

OSB Free Tricks Monthly Newsletter: https://www.osbconsulting.ch/newsletter.html
