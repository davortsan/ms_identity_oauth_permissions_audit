<#
.SYNOPSIS
    Retrieves the delegated OAuth consents granted by users in a Microsoft Entra ID tenant.

.DESCRIPTION
    Shows:
      - User
      - UPN
      - Application
      - AppId
      - Publisher
      - Publisher tenant
      - API/Resource
      - Consented scopes
      - Consent type

    The tenant can be specified using:
      - Tenant ID: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
      - Domain:    contoso.onmicrosoft.com

.PARAMETER Tenant
    Tenant ID (GUID) or domain of the tenant (for example contoso.onmicrosoft.com).

.PARAMETER ExportCsv
    Optional. Path of the CSV file to export the results to.

.EXAMPLE
    .\Get-UserConsentOAuth.ps1 -Tenant "contoso.onmicrosoft.com"

.EXAMPLE
    .\Get-UserConsentOAuth.ps1 -Tenant "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"

.EXAMPLE
    .\Get-UserConsentOAuth.ps1 -Tenant "contoso.onmicrosoft.com" `
        -ExportCsv ".\OAuthConsents.csv"
#>

param (
    [Parameter(Mandatory = $true)]
    [string]$Tenant,

    [Parameter(Mandatory = $false)]
    [string]$ExportCsv
)

# ----------------------------------------------------------
# Check Microsoft Graph PowerShell modules
# ----------------------------------------------------------

$RequiredModules = @(
    "Microsoft.Graph.Authentication",
    "Microsoft.Graph.Identity.SignIns",
    "Microsoft.Graph.Applications",
    "Microsoft.Graph.Users"
)

foreach ($Module in $RequiredModules) {

    if (-not (Get-Module -ListAvailable -Name $Module)) {

        Write-Host "Installing module $Module..." -ForegroundColor Yellow

        Install-Module $Module `
            -Scope CurrentUser `
            -Force `
            -AllowClobber
    }
}

# ----------------------------------------------------------
# Connection
# ----------------------------------------------------------

Write-Host ""
Write-Host "Connecting to tenant: $Tenant" -ForegroundColor Cyan

Connect-MgGraph `
    -TenantId $Tenant `
    -Scopes @(
        "Directory.Read.All"
    ) `
    -NoWelcome

$Context = Get-MgContext

Write-Host ""
Write-Host "Connection established" -ForegroundColor Green
Write-Host "Tenant ID : $($Context.TenantId)"
Write-Host "Account   : $($Context.Account)"
Write-Host ""

# ----------------------------------------------------------
# Retrieve OAuth2 Permission Grants
# ----------------------------------------------------------

Write-Host "Retrieving OAuth2 Permission Grants..." -ForegroundColor Cyan

$Grants = Get-MgOauth2PermissionGrant -All

# Keep only consents granted by individual users
$UserGrants = $Grants | Where-Object {
    $_.ConsentType -eq "Principal" -and
    $_.PrincipalId
}

Write-Host "Individual user consents found: $($UserGrants.Count)" `
    -ForegroundColor Green

# ----------------------------------------------------------
# Caches to avoid repeated calls to Graph
# ----------------------------------------------------------

$UserCache     = @{}
$SPCache       = @{}
$ResourceCache = @{}

$Results = foreach ($Grant in $UserGrants) {

    # ------------------------------------------------------
    # User
    # ------------------------------------------------------

    if (-not $UserCache.ContainsKey($Grant.PrincipalId)) {

        try {

            $UserCache[$Grant.PrincipalId] = Get-MgUser `
                -UserId $Grant.PrincipalId `
                -Property Id,DisplayName,UserPrincipalName `
                -ErrorAction Stop

        }
        catch {

            $UserCache[$Grant.PrincipalId] = $null
        }
    }

    $User = $UserCache[$Grant.PrincipalId]

    # ------------------------------------------------------
    # Client application (Service Principal)
    # ------------------------------------------------------

    if (-not $SPCache.ContainsKey($Grant.ClientId)) {

        try {

            $SPCache[$Grant.ClientId] = Get-MgServicePrincipal `
                -ServicePrincipalId $Grant.ClientId `
                -Property Id,AppId,DisplayName,PublisherName,AppOwnerOrganizationId `
                -ErrorAction Stop

        }
        catch {

            $SPCache[$Grant.ClientId] = $null
        }
    }

    $App = $SPCache[$Grant.ClientId]

    # ------------------------------------------------------
    # API / Resource
    # ------------------------------------------------------

    if (-not $ResourceCache.ContainsKey($Grant.ResourceId)) {

        try {

            $ResourceCache[$Grant.ResourceId] = Get-MgServicePrincipal `
                -ServicePrincipalId $Grant.ResourceId `
                -Property Id,AppId,DisplayName `
                -ErrorAction Stop

        }
        catch {

            $ResourceCache[$Grant.ResourceId] = $null
        }
    }

    $Resource = $ResourceCache[$Grant.ResourceId]

    # ------------------------------------------------------
    # Result
    # ------------------------------------------------------

    [PSCustomObject]@{

        UserDisplayName = if ($User) {
            $User.DisplayName
        }
        else {
            "<Deleted/unavailable user>"
        }

        UserPrincipalName = if ($User) {
            $User.UserPrincipalName
        }
        else {
            ""
        }

        UserObjectId = $Grant.PrincipalId

        Application = if ($App) {
            $App.DisplayName
        }
        else {
            "<Application not available>"
        }

        ApplicationId = if ($App) {
            $App.AppId
        }
        else {
            ""
        }

        ServicePrincipalId = $Grant.ClientId

        Publisher = if ($App) {
            $App.PublisherName
        }
        else {
            ""
        }

        PublisherTenantId = if ($App) {
            $App.AppOwnerOrganizationId
        }
        else {
            ""
        }

        Resource = if ($Resource) {
            $Resource.DisplayName
        }
        else {
            "<Resource not available>"
        }

        ResourceAppId = if ($Resource) {
            $Resource.AppId
        }
        else {
            ""
        }

        Scopes = $Grant.Scope

        ConsentType = $Grant.ConsentType

        GrantId = $Grant.Id
    }
}

# ----------------------------------------------------------
# Display results
# ----------------------------------------------------------

Write-Host ""
Write-Host "Delegated OAuth consents per user:" `
    -ForegroundColor Cyan
Write-Host ""

$Results |
    Sort-Object UserPrincipalName, Application |
    Format-Table `
        UserPrincipalName,
        Application,
        Publisher,
        Resource,
        Scopes `
        -AutoSize

# ----------------------------------------------------------
# Optional CSV export
# ----------------------------------------------------------

if ($ExportCsv) {

    $Results |
        Sort-Object UserPrincipalName, Application |
        Export-Csv `
            -Path $ExportCsv `
            -NoTypeInformation `
            -Encoding UTF8

    Write-Host ""
    Write-Host "CSV exported to:" -ForegroundColor Green
    Write-Host $ExportCsv
}

# ----------------------------------------------------------
# Summary
# ----------------------------------------------------------

$UniqueUsers = @(
    $Results |
    Where-Object UserPrincipalName |
    Select-Object -ExpandProperty UserPrincipalName -Unique
).Count

$UniqueApps = @(
    $Results |
    Where-Object ApplicationId |
    Select-Object -ExpandProperty ApplicationId -Unique
).Count

Write-Host ""
Write-Host "==========================================" -ForegroundColor DarkGray
Write-Host "SUMMARY" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor DarkGray

Write-Host "Tenant             : $($Context.TenantId)"
Write-Host "Individual grants  : $($Results.Count)"
Write-Host "Users              : $UniqueUsers"
Write-Host "Applications       : $UniqueApps"

Write-Host ""

Disconnect-MgGraph | Out-Null