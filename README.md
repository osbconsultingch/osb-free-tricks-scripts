# OSB Free Tricks — read-only audit scripts for Microsoft 365

We are OSB Consulting, a Swiss IT and cybersecurity consultancy. In the age of AI, we provide a real Swiss human single point of contact (SPOC) who knows your environment and owns end-to-end accountability.

This repository publishes two read-only PowerShell scripts from Issue #1 of our OSB Free Tricks monthly newsletter. They answer two practical questions:

1. Does Microsoft Entra Conditional Access target and block the device code flow?
2. Who holds privileged Entra roles, and which authentication methods are registered on those accounts?

Nothing in these scripts creates, updates or deletes anything in your tenant. The only file written is a CSV on the machine where you run the script.

A CrowdStrike Falcon sensor-health script is in preparation and will be added after it has been tested. It is not part of this repository yet.

## Disclaimer

Use at your own risk.

We ran both scripts on our own Microsoft 365 tenant on 6 December 2026 (see "Tested with"). That is one small tenant, not a broad validation. Start in a test tenant or on a read-only pilot, as with any script you did not write yourself.

The scripts do not guarantee a result, a configuration, or a compliance outcome. "Registered" is not the same as "enforced". We provide the scripts as-is, without warranty of any kind. See `LICENSE`.

## What each script does

| Script | Platform | What it checks |
| --- | --- | --- |
| `scripts/Get-OsbDeviceCodeCaAudit.ps1` | Microsoft Entra ID / Microsoft Graph | Lists Conditional Access policies, flags those that target the device code flow, and reports whether at least one enabled policy blocks it. Also reports whether Security Defaults are on. If the tenant has no Business Premium or Entra ID P1/P2 licence, the script reports FINDING and does not stop with an error. Security Defaults do not by themselves block the device code flow. |
| `scripts/Get-OsbPrivilegedAdminMfaAudit.ps1` | Microsoft 365 / Entra ID, Microsoft Graph | Lists principals that hold a core set of privileged Entra roles and, for user accounts, the authentication methods registered on those accounts, with flags that deserve review. Writes one CSV row per principal. |

## Requirements

- PowerShell 7 or later (tested on macOS). Windows PowerShell 5.1 should work but is not tested yet.
- Install only the modules named in the "How to run" section, in the current-user scope. The scripts do not install or update modules.
- Device code script: Conditional Access requires Microsoft 365 Business Premium or Microsoft Entra ID P1/P2 (or a suite that includes them). Without those licences, Security Defaults may apply instead; the script reports that state and continues.
- Privileged admin script: optional `-IncludeEligible` (PIM) needs Microsoft Entra ID P2 or ID Governance.

No credentials or tenant data are hardcoded. The scripts sign in interactively with delegated, read-only scopes.

If you downloaded the `.ps1` files on Windows, run `Unblock-File` on each file before the first run.

## Tested with

Tested on 6 December 2026 on our own Microsoft 365 tenant (not a customer tenant): Security Defaults on, no Conditional Access policy.

- PowerShell 7 on macOS, Microsoft.Graph modules 2.42.0 (Authentication, Identity.SignIns, Identity.Governance, Users).
- `Get-OsbPrivilegedAdminMfaAudit.ps1`: ran as expected and produced the CSV.
- `Get-OsbDeviceCodeCaAudit.ps1`: ran as expected and returned `FINDING` with 0 policies. The code path that detects a policy targeting `deviceCodeFlow` has not yet been exercised on a live tenant.

We recommend Microsoft.Graph 2.42.0 or later. We do not pin a single required version in the scripts.

## Read-only permissions needed

| Script | Required read-only permissions | Signed-in role (least privilege, to run the script) |
| --- | --- | --- |
| `Get-OsbDeviceCodeCaAudit.ps1` | Microsoft Graph delegated: `Policy.Read.All` | Security Reader or Global Reader |
| `Get-OsbPrivilegedAdminMfaAudit.ps1` | Microsoft Graph delegated: `RoleManagement.Read.Directory`, `UserAuthenticationMethod.Read.All`, `User.Read.All` | Global Reader |

The two Microsoft Graph scripts sign in through the first-party Microsoft application "Microsoft Graph Command Line Tools" (application ID 14d82eec-204b-4c2f-b7e8-296a70dab67e). The first run may prompt a Global Administrator or a Privileged Role Administrator to grant admin consent. A Global Reader can run the scripts after consent is granted, but cannot grant it.

Consent is tenant-wide and remains in place after the script signs out. It is not limited to the accounts the script actually reads.

Exact delegated, read-only scopes we request:

- Get-OsbDeviceCodeCaAudit.ps1: Policy.Read.All
- Get-OsbPrivilegedAdminMfaAudit.ps1: RoleManagement.Read.Directory, UserAuthenticationMethod.Read.All, User.Read.All

UserAuthenticationMethod.Read.All allows the consented application to read registered authentication methods for every user in the tenant, not only privileged accounts. The script itself only queries the privileged principals it lists.

To review or remove this consent later: in the Microsoft Entra admin centre, open Enterprise applications, select Microsoft Graph Command Line Tools, open Permissions, and revoke the admin consent (or remove the application). This does not delete Conditional Access policies or role assignments; it only removes the permission grant.

The scripts stop with a plain message on a missing module, missing permission or unexpected API error, and they sign out at the end. A missing Conditional Access licence is reported as FINDING, not as a script failure.

## How to run

Copy the `.ps1` files locally and run them from PowerShell.

### 1. Device code flow — Conditional Access

```powershell
foreach ($m in 'Microsoft.Graph.Authentication','Microsoft.Graph.Identity.SignIns') { Install-Module $m -Repository PSGallery -Scope CurrentUser -MinimumVersion 2.42.0 }
.\Get-OsbDeviceCodeCaAudit.ps1
```

Optional: `.\Get-OsbDeviceCodeCaAudit.ps1 -TenantId <tenant-id-or-domain>` if the signed-in account belongs to several tenants. The script writes a timestamped CSV in the current folder by default (`-OutputPath` to override).

Console result in brief: `OK` (an enabled policy blocks the flow for all users and all resources — review exclusions), `PARTIAL` (a blocking policy exists but is scoped), `REPORT-ONLY` (a policy exists but only logs), or `FINDING` (nothing targets the flow). That last result is a common starting point, not an emergency. If the tenant has no Business Premium or Entra ID P1/P2 licence and Security Defaults are on, the expected result is `FINDING`, with a note that Security Defaults do not by themselves block the device code flow. Following Microsoft's guidance, any new blocking policy should be created in report-only mode first, through your own change control. These scripts will not create that policy.

`ExclusionCount` in the CSV counts `ExcludeUsers`, `ExcludeGroups` and `ExcludeRoles` only. It does not count `ExcludeApplications` or guest exclusions. A result of `OK` can therefore still exclude some applications; review those exclusions in the portal.

### 2. Privileged admin MFA methods

```powershell
foreach ($m in 'Microsoft.Graph.Authentication','Microsoft.Graph.Identity.Governance','Microsoft.Graph.Identity.SignIns','Microsoft.Graph.Users') { Install-Module $m -Repository PSGallery -Scope CurrentUser -MinimumVersion 2.42.0 }
.\Get-OsbPrivilegedAdminMfaAudit.ps1
```

To include eligible (PIM) assignments, if licensed:

```powershell
.\Get-OsbPrivilegedAdminMfaAudit.ps1 -IncludeEligible
```

The CSV contains account names and user principal names. Store it like any other admin report. Flags such as `NO-MFA-METHOD-REGISTERED` or `NO-PHISHING-RESISTANT-METHOD` are for review; registered methods are not the same as Conditional Access or Authentication Strength enforcement. Microsoft recommends fewer than five Global Administrators; the script prints the count. This script only reads the small set of privileged accounts, not the whole directory.

Microsoft Graph v1.0 may not expose hardware OATH tokens (`hardwareOath`) through this authentication methods API; a user who has only that factor could be flagged incorrectly. Methods `qrCodePin` and `external` exist in v1.0 but are not classified as MFA-capable or phishing-resistant by this script.

## CSV output

Both scripts write a CSV on the local machine. These files are sensitive:

- Device code script: Conditional Access policy names and policy IDs.
- Privileged admin script: account names, user principal names and role assignments.

Store them like any other admin report. Do not commit them to a repository. The scripts also print a warning after each export. This repository's `.gitignore` ignores `*.csv`.

## Newsletter

Explanations, checklists and later scripts are published in the OSB Free Tricks monthly newsletter. Subscribe at:

https://www.osbconsulting.ch/newsletter.html?utm_source=github&utm_medium=referral&utm_campaign=free-tricks-scripts

## References

- Swiss NCSC (OFCS), Week 48 — device code phishing against Microsoft sign-in (published 1 December 2026): [EN](https://www.bacs.admin.ch/en/26w48-en) · [FR](https://www.bacs.admin.ch/fr/26w48-fr)
- Microsoft Learn — Block authentication flows with Conditional Access: https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows
- Microsoft Graph — List Conditional Access policies: https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-list-policies
- Microsoft Graph — `authenticationFlows` resource: https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessauthenticationflows
- Microsoft Graph — Directory role assignments: https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignments
- Microsoft Graph — Role eligibility schedules: https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleeligibilityschedules
- Microsoft Graph — List authentication methods: https://learn.microsoft.com/en-us/graph/api/authentication-list-methods
- Microsoft Learn — Best practices for Entra roles: https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices

## Licence

Released under the Apache License, Version 2.0. See `LICENSE` and `NOTICE`.

Microsoft, Microsoft 365, Microsoft Entra, Microsoft Graph and related names are trademarks of Microsoft Corporation. Use of these names does not imply endorsement.

Copyright 2026 OSB Consulting Mentha

https://www.osbconsulting.ch

Contact: info@osbconsulting.ch
