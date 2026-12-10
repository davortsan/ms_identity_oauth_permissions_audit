# ms_identity_oauth_permissions_audit

PowerShell scripts to audit two of the most abused attack surfaces in Microsoft Entra ID:

1. **Application permissions** configured directly on App Registrations (app-only access, no user involved).
2. **Delegated OAuth consents** granted by end users to applications (user consent).

Both scripts are **read-only**: they query Microsoft Graph and produce a report (console and/or CSV). They do not modify, revoke or delete anything in the tenant.

---

## Table of contents

- [The problem](#the-problem)
  - [1. Over-privileged application permissions](#1-over-privileged-application-permissions)
  - [2. Uncontrolled user consent to OAuth applications](#2-uncontrolled-user-consent-to-oauth-applications)
  - [Why this matters](#why-this-matters)
- [Prerequisites](#prerequisites)
- [Scripts](#scripts)
  - [Get-AppRegistrationsApplicationPermissions.ps1](#get-appregistrationsapplicationpermissionsps1)
  - [Get-UserConsentOAuth.ps1](#get-userconsentoauthps1)
- [Suggested review process](#suggested-review-process)
- [Disclaimer](#disclaimer)

---

## The problem

Identity has become the main entry point for attacks against Microsoft 365 and Azure tenants. Besides compromising user accounts, attackers increasingly target **applications and the permissions granted to them**, because an application with the right permissions offers persistent, often unmonitored access to corporate data that survives password resets and MFA enforcement on users.

Two related problems are being detected repeatedly in customer tenants:

### 1. Over-privileged application permissions

App Registrations can request two kinds of Microsoft Graph (or other API) permissions:

| Type | Graph `type` value | Who acts | Typical risk |
|------|--------------------|----------|--------------|
| **Delegated permission** | `Scope` | The app acts **on behalf of a signed-in user**, limited to what that user can access | Limited to the user's own access |
| **Application permission** (app role) | `Role` | The app acts **as itself**, with no user signed in | Tenant-wide access (e.g. every mailbox, every file, every user) |

Common findings:

- App Registrations holding highly privileged application permissions such as `Mail.ReadWrite`, `Files.ReadWrite.All`, `Sites.FullControl.All`, `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory` or `AppRoleAssignment.ReadWrite.All`, often far beyond what the workload needs.
- Legacy, test or proof-of-concept apps that were never decommissioned but still hold admin consent for powerful permissions.
- Apps with **no owners** or with owners who have left the organization, so nobody is accountable for them.
- Apps whose credentials (client secrets / certificates) can be added by attackers who gain control of an owner account or of a privileged role, turning the app into a stealthy backdoor.
- Permissions requested in the manifest but whose admin consent status is unknown, making it hard to know the real effective privilege.

Because application permissions are not bound to a user, activity performed with them does not appear as a user's activity, is not affected by user MFA or Conditional Access for users, and can be easily overlooked.

### 2. Uncontrolled user consent to OAuth applications

When user consent is allowed, any user can grant a third-party (or internal) application delegated access to their data (mail, files, calendar, contacts, profile, etc.) just by clicking **Accept** on a consent prompt. This creates an `oAuth2PermissionGrant` with `consentType = Principal`.

Common findings:

- **Consent phishing (illicit consent grant)**: attackers register a multi-tenant app with an attractive name and send users a link. Once the user consents, the attacker receives tokens (including refresh tokens with `offline_access`) and can read mail and files **without knowing the user's password and without triggering MFA again**.
- Users consenting to unverified publishers or apps from unknown tenants.
- Broad scopes such as `Mail.Read`, `Mail.Send`, `Files.Read.All`, `Contacts.Read` or `offline_access` granted to productivity tools, browser extensions or "free" SaaS services, causing data leakage outside the organization (shadow IT).
- Consent grants that remain active for deleted users or long-forgotten apps.
- No regular review of which users have consented to which apps and with which scopes.

### Why this matters

- **Persistence**: OAuth grants and app credentials survive password resets. Revoking sessions is not enough if the grant or app credential remains.
- **Low visibility**: these permissions are rarely reviewed and are not visible in the user's own account settings unless explicitly checked.
- **Data exfiltration at scale**: a single app with `Mail.Read` (application) or `Files.Read.All` can read data for the whole tenant.
- **Compliance**: least privilege, accountability (owners) and periodic access reviews are required by most security frameworks.

Recommended mitigations (outside the scope of these scripts) include restricting user consent (allow only verified publishers and low-risk permissions, or disable it), enabling the **admin consent workflow**, applying app governance / app consent policies, assigning owners to every app, and running periodic reviews. **The scripts in this repository give you the inventory needed to start that review.**

---

## Prerequisites

- Windows PowerShell 5.1 or PowerShell 7+.
- Microsoft Graph PowerShell SDK modules:

  ```powershell
  Install-Module Microsoft.Graph -Scope CurrentUser
  ```

- An account able to read the directory, for example **Global Reader**, **Cloud Application Administrator** or **Application Administrator**.
- Consent (in the tenant) for the delegated Microsoft Graph scopes requested by each script (`Application.Read.All` and/or `Directory.Read.All`). The first time, an administrator may need to approve them for the *Microsoft Graph Command Line Tools* app.
- If scripts downloaded from the internet are blocked, unblock them first:

  ```powershell
  Unblock-File -Path .\*.ps1
  ```

---

## Scripts

### Get-AppRegistrationsApplicationPermissions.ps1

**Purpose:** inventory every App Registration in the tenant that has at least one **application permission** (app role, `type = Role`) configured, and check whether admin consent has actually been granted for it.

**What it does, step by step:**

1. Validates the parameters: `-Tenant` must be a tenant ID (GUID) or an initial domain `<tenant_name>.onmicrosoft.com`; `-ExportCsv` is mandatory.
2. Checks that the `Microsoft.Graph.Authentication` and `Microsoft.Graph.Applications` modules are installed (it stops with an error if they are missing; it does **not** install them) and imports them.
3. Resolves the output path:
   - If `-ExportCsv` is an existing folder, it creates a file named `AppRegistrations_ApplicationPermissions_yyyyMMdd_HHmmss.csv` inside it.
   - If the path does not end in `.csv`, the extension is appended.
   - If the destination folder does not exist, it is created.
4. Connects to Microsoft Graph in the specified tenant with the delegated scopes `Application.Read.All` and `Directory.Read.All`, and shows the signed-in account and tenant.
5. Retrieves **all** App Registrations (`application` objects), including their `requiredResourceAccess`.
6. For each App Registration, keeps only the entries with `type = Role` (application permissions). Delegated permissions (`type = Scope`) are ignored. Apps without application permissions are skipped.
7. For each app with application permissions:
   - Looks up the app's **service principal** in the tenant and its **app role assignments**, to determine whether admin consent has been granted for each permission.
   - Gets the app's **owners** (UPN or display name).
   - Resolves the resource API (e.g. Microsoft Graph) and translates the permission GUID into its name (e.g. `Mail.Read`) and description, using a cache to avoid repeated calls.
8. Writes **one row per application permission** to a CSV file (UTF-8, `;` delimiter), sorted by app, resource and permission.
9. Prints a summary (number of apps with application permissions and total permissions exported) and disconnects from Graph.

**CSV columns:**

| Column | Description |
|--------|-------------|
| `TenantId` | Tenant analysed |
| `AppDisplayName`, `AppId`, `AppObjectId` | App Registration identity |
| `CreatedDateTime` | Creation date of the App Registration |
| `SignInAudience` | Single-tenant / multi-tenant / personal accounts |
| `ServicePrincipalExists` | Whether the app has a service principal (enterprise app) in the tenant |
| `ResourceDisplayName`, `ResourceAppId` | API the permission belongs to (e.g. Microsoft Graph) |
| `PermissionType` | Always `Application` |
| `PermissionName`, `PermissionId`, `PermissionDescription` | Permission (app role) requested |
| `AdminConsentGranted` | `True` if the permission is actually granted in the tenant |
| `Owners` | Owners of the App Registration (`;`-separated) |

**Parameters:**

| Parameter | Required | Description |
|-----------|----------|-------------|
| `-Tenant` | Yes | Tenant ID (GUID) or `<tenant_name>.onmicrosoft.com` |
| `-ExportCsv` | Yes | Full path of the CSV file, or an existing folder (file name generated automatically) |

**Required Graph scopes:** `Application.Read.All`, `Directory.Read.All` (delegated, read-only).

**Examples:**

```powershell
# Export to a specific CSV file using the tenant's initial domain
.\Get-AppRegistrationsApplicationPermissions.ps1 -Tenant "contoso.onmicrosoft.com" -ExportCsv "C:\Temp\AppPerms.csv"

# Export to a folder (file name generated automatically) using the tenant ID
.\Get-AppRegistrationsApplicationPermissions.ps1 -Tenant "00000000-0000-0000-0000-000000000000" -ExportCsv "C:\Temp"
```

Quick analysis of the result, for example to list granted high-risk permissions:

```powershell
Import-Csv "C:\Temp\AppPerms.csv" -Delimiter ';' |
    Where-Object { $_.AdminConsentGranted -eq 'True' -and $_.PermissionName -match 'ReadWrite|FullControl|Mail\.|Files\.|Sites\.' } |
    Format-Table AppDisplayName, ResourceDisplayName, PermissionName, Owners -AutoSize
```

---

### Get-UserConsentOAuth.ps1

**Purpose:** list every **delegated OAuth consent granted by individual users** to applications (`oAuth2PermissionGrant` objects with `consentType = Principal`), showing who consented, to which app, from which publisher and with which scopes.

**What it does, step by step:**

1. Receives the tenant (`-Tenant`, tenant ID or domain) and, optionally, a CSV path (`-ExportCsv`).
2. Checks that the `Microsoft.Graph.Authentication`, `Microsoft.Graph.Identity.SignIns`, `Microsoft.Graph.Applications` and `Microsoft.Graph.Users` modules are available. **If any is missing, it installs it automatically** for the current user (`Install-Module -Scope CurrentUser -Force -AllowClobber`).
3. Connects to Microsoft Graph in the specified tenant with the delegated scope `Directory.Read.All`, and shows the tenant ID and account used.
4. Retrieves **all** OAuth2 permission grants in the tenant and keeps only those with `ConsentType = Principal` (consent given by a single user). Tenant-wide admin consents (`AllPrincipals`) are excluded.
5. For each grant, resolves (with caches to minimise Graph calls):
   - The **user** who consented (display name and UPN). If the user no longer exists, it is shown as `<Deleted/unavailable user>`.
   - The **client application** (service principal): display name, AppId, publisher name and publisher tenant ID (`AppOwnerOrganizationId`).
   - The **resource API** the scopes apply to (e.g. Microsoft Graph).
6. Shows a table in the console (UPN, application, publisher, resource, scopes), sorted by user and application.
7. If `-ExportCsv` is specified, exports the full result to CSV (UTF-8, comma delimiter).
8. Prints a summary: tenant, number of individual grants, number of distinct users and number of distinct applications, then disconnects from Graph.

**Output / CSV columns:**

| Column | Description |
|--------|-------------|
| `UserDisplayName`, `UserPrincipalName`, `UserObjectId` | User who granted consent |
| `Application`, `ApplicationId`, `ServicePrincipalId` | Application that received consent |
| `Publisher` | Publisher name of the application |
| `PublisherTenantId` | Tenant that owns the app (a tenant different from yours means a third-party / external app) |
| `Resource`, `ResourceAppId` | API the scopes apply to |
| `Scopes` | Delegated scopes consented (space-separated, e.g. `Mail.Read offline_access`) |
| `ConsentType` | Always `Principal` (user consent) |
| `GrantId` | ID of the `oAuth2PermissionGrant` (useful to revoke it later if needed) |

**Parameters:**

| Parameter | Required | Description |
|-----------|----------|-------------|
| `-Tenant` | Yes | Tenant ID (GUID) or domain (e.g. `contoso.onmicrosoft.com`) |
| `-ExportCsv` | No | Path of the CSV file to generate. If omitted, results are only shown in the console |

**Required Graph scopes:** `Directory.Read.All` (delegated, read-only).

**Examples:**

```powershell
# Show user consents in the console only
.\Get-UserConsentOAuth.ps1 -Tenant "contoso.onmicrosoft.com"

# Using the tenant ID
.\Get-UserConsentOAuth.ps1 -Tenant "00000000-0000-0000-0000-000000000000"

# Show in the console and export to CSV
.\Get-UserConsentOAuth.ps1 -Tenant "contoso.onmicrosoft.com" -ExportCsv "C:\Temp\OAuthConsents.csv"
```

Quick analysis of the result, for example to find consents to external apps with sensitive scopes:

```powershell
$myTenantId = "00000000-0000-0000-0000-000000000000"
Import-Csv "C:\Temp\OAuthConsents.csv" |
    Where-Object { $_.PublisherTenantId -ne $myTenantId -and $_.Scopes -match 'Mail\.|Files\.|offline_access|Contacts\.' } |
    Format-Table UserPrincipalName, Application, Publisher, Scopes -AutoSize
```

---

## Suggested review process

1. Run both scripts and keep the CSV files as a baseline.
2. For **application permissions**: review every app with `AdminConsentGranted = True` and high-privilege permissions; confirm the business owner, the need for each permission and whether a less privileged alternative exists (e.g. `Sites.Selected`, RBAC for applications in Exchange Online). Assign owners to apps without them and remove unused apps.
3. For **user consents**: review apps from unknown publishers or external tenants, apps with sensitive scopes and grants belonging to deleted users. Revoke what is not justified and investigate suspicious grants as potential consent phishing.
4. Restrict user consent in the tenant and enable the admin consent workflow.
5. Repeat periodically and compare with the baseline.

---

## Disclaimer

These scripts are provided "as is", without warranty of any kind. They are read-only, but always test them in a non-production tenant first and review the code before running it in your environment.
