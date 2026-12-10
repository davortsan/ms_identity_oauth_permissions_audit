<#
.SYNOPSIS
    Exports to CSV every App Registration in the tenant that has at least one
    Application permission (app role) configured.

.DESCRIPTION
    The script connects to Microsoft Graph in the specified tenant, goes through all
    App Registrations ("application" objects) and reviews their
    requiredResourceAccess property. Entries with type = "Role" are considered
    Application permissions (entries with type = "Scope" are Delegated permissions
    and are ignored).

    For each application permission, one CSV row is generated with:
      - App Registration data (name, AppId, ObjectId, creation date, audience)
      - Resource API (name and AppId) and the permission (name, Id, description)
      - Whether the permission has admin consent granted in the tenant (app role
        assignment on the application's Service Principal)
      - Owners of the App Registration

.PARAMETER Tenant
    Tenant ID (GUID) or initial domain of the tenant (<tenant_name>.onmicrosoft.com).

.PARAMETER ExportCsv
    Full path of the CSV file to generate (for example C:\Temp\AppPermissions.csv).
    If an existing folder is specified, a file with an automatic name is created inside it.

.EXAMPLE
    .\Get-AppRegistrationsApplicationPermissions.ps1 -Tenant "contoso.onmicrosoft.com" -ExportCsv "C:\Temp\AppPerms.csv"

.EXAMPLE
    .\Get-AppRegistrationsApplicationPermissions.ps1 -Tenant "00000000-0000-0000-0000-000000000000" -ExportCsv "C:\Temp"

.NOTES
    Requirements:
      - Microsoft.Graph.Authentication and Microsoft.Graph.Applications modules
        (Install-Module Microsoft.Graph -Scope CurrentUser)
      - Read-only delegated permissions: Application.Read.All and Directory.Read.All
      - Recommended role: Global Reader, Cloud Application Administrator or Application Administrator
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, HelpMessage = "Tenant ID (GUID) or <tenant_name>.onmicrosoft.com")]
    [ValidateScript({
        if ($_ -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or
            $_ -match '^[a-zA-Z0-9][a-zA-Z0-9-]*\.onmicrosoft\.com$') { $true }
        else { throw "The value '$_' is not a valid Tenant ID (GUID) or <tenant_name>.onmicrosoft.com domain." }
    })]
    [string]$Tenant,

    [Parameter(Mandatory = $true, HelpMessage = "Path where the CSV file will be generated")]
    [ValidateNotNullOrEmpty()]
    [string]$ExportCsv
)

$ErrorActionPreference = 'Stop'

#region Module check
$requiredModules = @('Microsoft.Graph.Authentication', 'Microsoft.Graph.Applications')
foreach ($module in $requiredModules) {
    if (-not (Get-Module -ListAvailable -Name $module)) {
        throw "Module '$module' was not found. Install it with: Install-Module Microsoft.Graph -Scope CurrentUser"
    }
    Import-Module $module -ErrorAction Stop
}
#endregion

#region CSV path resolution
if (Test-Path -Path $ExportCsv -PathType Container) {
    $fileName  = "AppRegistrations_ApplicationPermissions_{0}.csv" -f (Get-Date -Format 'yyyyMMdd_HHmmss')
    $ExportCsv = Join-Path -Path $ExportCsv -ChildPath $fileName
}
elseif ([System.IO.Path]::GetExtension($ExportCsv) -ne '.csv') {
    $ExportCsv = "$ExportCsv.csv"
}

$exportFolder = Split-Path -Path $ExportCsv -Parent
if ([string]::IsNullOrWhiteSpace($exportFolder)) { $exportFolder = (Get-Location).Path; $ExportCsv = Join-Path $exportFolder $ExportCsv }
if (-not (Test-Path -Path $exportFolder)) {
    Write-Host "Creating destination folder: $exportFolder" -ForegroundColor Yellow
    New-Item -Path $exportFolder -ItemType Directory -Force | Out-Null
}
#endregion

#region Microsoft Graph connection
Write-Host "Connecting to Microsoft Graph in tenant '$Tenant'..." -ForegroundColor Cyan
try {
    Connect-MgGraph -TenantId $Tenant -Scopes 'Application.Read.All', 'Directory.Read.All' -NoWelcome
}
catch {
    throw "Could not connect to Microsoft Graph in tenant '$Tenant'. Details: $($_.Exception.Message)"
}
$context = Get-MgContext
Write-Host ("Connected as {0} to tenant {1}" -f $context.Account, $context.TenantId) -ForegroundColor Green
#endregion

#region Helper functions
# Cache of resource API Service Principals (to translate permission Ids into names)
$resourceSpCache = @{}

function Get-ResourceServicePrincipal {
    param([string]$ResourceAppId)

    if (-not $resourceSpCache.ContainsKey($ResourceAppId)) {
        $sp = Get-MgServicePrincipal -Filter "appId eq '$ResourceAppId'" -Property 'id,appId,displayName,appRoles' -ErrorAction SilentlyContinue |
              Select-Object -First 1
        $resourceSpCache[$ResourceAppId] = $sp
    }
    return $resourceSpCache[$ResourceAppId]
}
#endregion

#region Retrieve App Registrations
Write-Host "Retrieving all App Registrations in the tenant..." -ForegroundColor Cyan
$applications = Get-MgApplication -All -Property 'id,appId,displayName,createdDateTime,signInAudience,requiredResourceAccess'
Write-Host ("{0} App Registrations found. Analyzing application permissions..." -f $applications.Count) -ForegroundColor Cyan
#endregion

#region Analysis
$results  = [System.Collections.Generic.List[object]]::new()
$appsWithAppPerms = 0
$i = 0

foreach ($app in $applications) {
    $i++
    Write-Progress -Activity "Analyzing App Registrations" -Status $app.DisplayName -PercentComplete (($i / [math]::Max($applications.Count,1)) * 100)

    # Application permissions only (type = Role)
    $appRoleEntries = foreach ($rra in $app.RequiredResourceAccess) {
        foreach ($ra in $rra.ResourceAccess) {
            if ($ra.Type -eq 'Role') {
                [pscustomobject]@{ ResourceAppId = $rra.ResourceAppId; PermissionId = $ra.Id }
            }
        }
    }
    if (-not $appRoleEntries) { continue }
    $appsWithAppPerms++

    # Service Principal of the app in this tenant (to check admin consent)
    $appSp = Get-MgServicePrincipal -Filter "appId eq '$($app.AppId)'" -Property 'id' -ErrorAction SilentlyContinue | Select-Object -First 1
    $grantedAssignments = @()
    if ($appSp) {
        $grantedAssignments = @(Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $appSp.Id -All -ErrorAction SilentlyContinue)
    }

    # Owners
    $owners = @()
    try {
        $owners = Get-MgApplicationOwner -ApplicationId $app.Id -All -ErrorAction Stop | ForEach-Object {
            if     ($_.AdditionalProperties.userPrincipalName) { $_.AdditionalProperties.userPrincipalName }
            elseif ($_.AdditionalProperties.displayName)       { $_.AdditionalProperties.displayName }
            else                                               { $_.Id }
        }
    } catch { $owners = @('N/A') }

    foreach ($entry in $appRoleEntries) {
        $resourceSp = Get-ResourceServicePrincipal -ResourceAppId $entry.ResourceAppId
        $appRole    = $null
        if ($resourceSp) { $appRole = $resourceSp.AppRoles | Where-Object { $_.Id -eq $entry.PermissionId } | Select-Object -First 1 }

        $consented = $false
        if ($resourceSp -and $grantedAssignments) {
            $consented = [bool]($grantedAssignments | Where-Object {
                $_.AppRoleId -eq $entry.PermissionId -and $_.ResourceId -eq $resourceSp.Id
            })
        }

        $results.Add([pscustomobject]@{
            TenantId               = $context.TenantId
            AppDisplayName         = $app.DisplayName
            AppId                  = $app.AppId
            AppObjectId            = $app.Id
            CreatedDateTime        = $app.CreatedDateTime
            SignInAudience         = $app.SignInAudience
            ServicePrincipalExists = [bool]$appSp
            ResourceDisplayName    = if ($resourceSp) { $resourceSp.DisplayName } else { 'Unknown (SP not found in tenant)' }
            ResourceAppId          = $entry.ResourceAppId
            PermissionType         = 'Application'
            PermissionName         = if ($appRole) { $appRole.Value } else { 'Unknown' }
            PermissionId           = $entry.PermissionId
            PermissionDescription  = if ($appRole) { $appRole.DisplayName } else { '' }
            AdminConsentGranted    = $consented
            Owners                 = ($owners -join '; ')
        })
    }
}
Write-Progress -Activity "Analyzing App Registrations" -Completed
#endregion

#region Export
if ($results.Count -gt 0) {
    $results | Sort-Object AppDisplayName, ResourceDisplayName, PermissionName |
        Export-Csv -Path $ExportCsv -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    Write-Host ""
    Write-Host ("App Registrations with Application permissions: {0}" -f $appsWithAppPerms) -ForegroundColor Green
    Write-Host ("Total application permissions exported:         {0}" -f $results.Count) -ForegroundColor Green
    Write-Host ("CSV generated at: {0}" -f $ExportCsv) -ForegroundColor Green
}
else {
    Write-Host "No App Registration with Application permissions configured was found." -ForegroundColor Yellow
}
#endregion

Disconnect-MgGraph | Out-Null
