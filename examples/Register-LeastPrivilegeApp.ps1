<#
.SYNOPSIS
    Registers a Microsoft Entra app with a single least-privilege application permission,
    creates the service principal, and grants admin consent — all via Microsoft Graph PowerShell.

.DESCRIPTION
    Automates the full lifecycle of a least-privilege Entra app registration for
    unattended (app-only / daemon) workloads:

      1. Connects to Microsoft Graph with the minimum delegated scopes needed to
         perform the registration (Application.ReadWrite.All +
         AppRoleAssignment.ReadWrite.All).
      2. Resolves the requested permission ID dynamically from the live Microsoft
         Graph service principal — no hardcoded GUIDs.
      3. Creates the app registration (single-tenant, no redirect URIs).
      4. Creates the corresponding enterprise application (service principal).
      5. Updates RequiredResourceAccess on the app registration.
      6. Grants tenant-wide admin consent via New-MgServicePrincipalAppRoleAssignment.
      7. Prints a summary with placeholders showing what to do next.

    SECRETS / KEY VAULT
    -------------------
    This script does NOT create a client secret or certificate. Credentials must be
    added separately and stored in Azure Key Vault — never in code, environment
    variables, or config files.

    EXCHANGE MAILBOX SCOPING
    ------------------------
    Entra application grants and Exchange RBAC grants add together. For Mail.* or
    Calendar.* permissions, remove the tenant-wide Entra grant to enforce an
    Exchange RBAC scope. Use an Application Access Policy to limit a retained
    Entra grant. See the mailbox scoping commands below.

    PREREQUISITES
    -------------
    - PowerShell 7.x recommended (runs on 5.1 with minor output differences).
    - Microsoft.Graph module: Install-Module Microsoft.Graph -Scope CurrentUser
    - The account running this script must hold one of:
        * Application Administrator + Cloud Application Administrator, OR
        * Global Administrator
      AND the AppRoleAssignment.ReadWrite.All delegated permission must be in scope
      (the Connect-MgGraph call below requests it).

.PARAMETER AppDisplayName
    Display name for the new Entra app registration.
    Example: "Contoso-MailReader-Prod"

.PARAMETER GraphPermission
    The Microsoft Graph application permission (app role) to assign.
    Must match the exact Value field — e.g. Mail.Read, Mail.ReadBasic,
    Calendars.Read, User.Read.All, Files.Read.All.
    Defaults to "Mail.Read".

.PARAMETER SignInAudience
    Entra app audience. For enterprise apps, always use "AzureADMyOrg"
    (single-tenant). Other values broaden exposure unnecessarily.
    Defaults to "AzureADMyOrg".

.EXAMPLE
    # Register a mail-reading daemon with the default Mail.Read permission
    .\Register-LeastPrivilegeApp.ps1 -AppDisplayName "Contoso-MailReader-Prod"

.EXAMPLE
    # Register with a different permission
    .\Register-LeastPrivilegeApp.ps1 `
        -AppDisplayName "Contoso-CalendarSync-Dev" `
        -GraphPermission "Calendars.Read"

.NOTES
    Author  : Kwashawn Warren — Security+ | Microsoft 365 | Entra ID
    Version : 1.0.0
    Ref     : https://learn.microsoft.com/graph/auth-v2-service
              https://learn.microsoft.com/powershell/microsoftgraph/app-only
              https://learn.microsoft.com/exchange/permissions-exo/application-access-policies
              https://learn.microsoft.com/exchange/permissions-exo/application-rbac
#>

[CmdletBinding(SupportsShouldProcess)]
param (
    [Parameter(Mandatory = $true,
               HelpMessage = 'Display name for the new Entra app registration (e.g. Contoso-MailReader-Prod)')]
    [ValidateNotNullOrEmpty()]
    [string] $AppDisplayName,

    [Parameter(Mandatory = $false,
               HelpMessage = 'Microsoft Graph application permission value to assign (default: Mail.Read)')]
    [ValidateNotNullOrEmpty()]
    [string] $GraphPermission = 'Mail.Read',

    [Parameter(Mandatory = $false,
               HelpMessage = 'Entra sign-in audience. Default is AzureADMyOrg (single-tenant, recommended).')]
    [ValidateSet('AzureADMyOrg')]   # Only single-tenant accepted here; widen only with explicit justification.
    [string] $SignInAudience = 'AzureADMyOrg'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ── Well-known Microsoft Graph app ID (constant across all tenants) ────────────
$GRAPH_APP_ID = '00000003-0000-0000-c000-000000000000'

# ── STEP 0: Connect ────────────────────────────────────────────────────────────
# Scopes required:
#   Application.ReadWrite.All       — create/update app + service principal
#   AppRoleAssignment.ReadWrite.All — grant admin consent programmatically
Write-Host "`n[1/6] Connecting to Microsoft Graph..." -ForegroundColor Cyan
Connect-MgGraph `
    -Scopes 'Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All' `
    -NoWelcome `
    -ErrorAction Stop

$context     = Get-MgContext -ErrorAction Stop
$tenantId    = $context.TenantId
$connectedAs = $context.Account

Write-Host "      Connected as : $connectedAs" -ForegroundColor DarkCyan
Write-Host "      Tenant ID    : $tenantId"    -ForegroundColor DarkCyan

# ── STEP 1: Resolve the permission ID from the live Graph service principal ────
Write-Host "`n[2/6] Resolving permission '$GraphPermission' from Microsoft Graph..." -ForegroundColor Cyan

$graphSp = Get-MgServicePrincipal -Filter "appId eq '$GRAPH_APP_ID'" -ErrorAction Stop

$appRole = $graphSp.AppRoles | Where-Object { $_.Value -eq $GraphPermission -and $_.AllowedMemberTypes -contains 'Application' }

if (-not $appRole) {
    Write-Error ("Permission '$GraphPermission' was not found as an application role on Microsoft Graph. " +
                 "Check the exact permission name at https://learn.microsoft.com/graph/permissions-reference")
    exit 1
}

Write-Host "      Resolved '$GraphPermission' -> ID: $($appRole.Id)" -ForegroundColor DarkCyan

# Build the RequiredResourceAccess object
$resourceAccess = @(
    @{
        Id   = $appRole.Id
        Type = 'Role'          # 'Role' = application permission; 'Scope' = delegated
    }
)

# ── STEP 2: Create the app registration ───────────────────────────────────────
Write-Host "`n[3/6] Creating app registration '$AppDisplayName'..." -ForegroundColor Cyan

if ($PSCmdlet.ShouldProcess($AppDisplayName, 'New-MgApplication')) {

    $appRegistration = New-MgApplication `
        -DisplayName       $AppDisplayName `
        -SignInAudience    $SignInAudience `
        -RequiredResourceAccess @(
            @{
                ResourceAppId  = $GRAPH_APP_ID
                ResourceAccess = $resourceAccess
            }
        ) `
        -ErrorAction Stop

    Write-Host "      App ID (client ID) : $($appRegistration.AppId)"  -ForegroundColor Green
    Write-Host "      Object ID           : $($appRegistration.Id)"     -ForegroundColor DarkCyan
}

# ── STEP 3: Create the enterprise application (service principal) ──────────────
Write-Host "`n[4/6] Creating service principal (enterprise application)..." -ForegroundColor Cyan

if ($PSCmdlet.ShouldProcess($appRegistration.AppId, 'New-MgServicePrincipal')) {

    $sp = New-MgServicePrincipal `
        -AppId $appRegistration.AppId `
        -ErrorAction Stop

    Write-Host "      Service principal object ID : $($sp.Id)" -ForegroundColor DarkCyan
}

# ── STEP 4: Grant tenant-wide admin consent ────────────────────────────────────
# New-MgServicePrincipalAppRoleAssignment grants consent for an application
# permission by assigning the app role to the app's own service principal.
# Source: https://learn.microsoft.com/powershell/microsoftgraph/how-to-grant-revoke-api-permissions
Write-Host "`n[5/6] Granting admin consent for '$GraphPermission'..." -ForegroundColor Cyan

if ($PSCmdlet.ShouldProcess($GraphPermission, 'New-MgServicePrincipalAppRoleAssignment')) {

    $consentParams = @{
        ServicePrincipalId = $sp.Id          # The enterprise app being granted consent
        PrincipalId        = $sp.Id          # Same SP — the grantee for app permissions
        ResourceId         = $graphSp.Id     # Microsoft Graph enterprise app object ID
        AppRoleId          = $appRole.Id     # The specific app role (permission) to grant
    }

    New-MgServicePrincipalAppRoleAssignment @consentParams -ErrorAction Stop | Out-Null

    Write-Host "      Admin consent granted." -ForegroundColor Green
}

# ── STEP 5: Disconnect and print summary ──────────────────────────────────────
Disconnect-MgGraph | Out-Null

Write-Host "`n[6/6] Done. Summary" -ForegroundColor Cyan
Write-Host ('─' * 60)
Write-Host "  App display name  : $AppDisplayName"
Write-Host "  Client ID (App ID): $($appRegistration.AppId)"
Write-Host "  Object ID         : $($appRegistration.Id)"
Write-Host "  Tenant ID         : $tenantId"
Write-Host "  Permission granted: $GraphPermission (application)"
Write-Host "  Sign-in audience  : $SignInAudience"
Write-Host ('─' * 60)

Write-Host @"

NEXT STEPS
----------
1. ADD CREDENTIALS — store in Azure Key Vault, not in code:
   Option A (certificate, recommended):
     Add-MgApplicationKey -ApplicationId '<OBJECT_ID>' ...
     Retrieve cert from: kv-contoso-prod.vault.azure.net

   Option B (client secret — rotate every 90 days, store in Key Vault):
     `$secret = Add-MgApplicationPassword -ApplicationId '$($appRegistration.Id)' ``
                 -PasswordCredential @{ DisplayName = 'InitialSecret-$(Get-Date -Format yyyyMMdd)' }
     # Write `$secret.SecretText to Key Vault immediately; it is not retrievable later.

2. SCOPE MAILBOX ACCESS. For Exchange RBAC, remove the tenant-wide Entra grant.
   To keep the Entra grant, limit it with an Application Access Policy. See below.

3. AUDIT — verify in Entra admin center:
   https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationMenuBlade/~/CallAnAPI/appId/$($appRegistration.AppId)

4. MONITOR — enable sign-in and audit logs for this service principal in
   Microsoft Entra ID > Monitoring > Audit logs (filter by App ID).

"@ -ForegroundColor Yellow

# ══════════════════════════════════════════════════════════════════════════════
# MAILBOX SCOPING — EXCHANGE ONLINE
# ══════════════════════════════════════════════════════════════════════════════
#
# By default, admin consent for Mail.Read grants the app access to EVERY mailbox
# in the tenant. Always restrict to only the mailboxes the app legitimately needs.
#
# TWO OPTIONS — pick one based on your environment:
#
# ─────────────────────────────────────────────────────────────────────────────
# OPTION A: App RBAC (MODERN — preferred for new deployments as of 2024+)
# Ref: https://learn.microsoft.com/exchange/permissions-exo/application-rbac
# ─────────────────────────────────────────────────────────────────────────────
#
# Use the Enterprise Application service principal object ID for $appSpId.
# This example scopes Mail.Read to the mailbox with alias 'notifications'.
# Choose a unique scope name. For another permission, use the matching Exchange
# role and Entra app role in the commands below.
# $appSpId = '<SERVICE_PRINCIPAL_OBJECT_ID>'
# $appId = '<CLIENT_ID>'
# Connect-ExchangeOnline -UserPrincipalName admin@contoso.onmicrosoft.com
# New-ServicePrincipal -AppId $appId -ObjectId $appSpId -ErrorAction Stop
# New-ManagementScope -Name 'MailReaderScope' `
#     -RecipientRestrictionFilter { Alias -eq 'notifications' } -ErrorAction Stop
# New-ManagementRoleAssignment -Role 'Application Mail.Read' -App $appSpId `
#     -CustomResourceScope 'MailReaderScope' -ErrorAction Stop
#
# # After the Exchange commands succeed, remove the tenant-wide Entra grant for Mail.Read.
# Connect-MgGraph -Scopes 'Application.Read.All', 'AppRoleAssignment.ReadWrite.All'
# $graph = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
# $role = $graph.AppRoles | Where-Object {
#     $_.Value -eq 'Mail.Read' -and $_.AllowedMemberTypes -contains 'Application'
# }
# Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $appSpId -All |
#     Where-Object { $_.ResourceId -eq $graph.Id -and $_.AppRoleId -eq $role.Id } |
#     ForEach-Object {
#         Remove-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $appSpId `
#             -AppRoleAssignmentId $_.Id -ErrorAction Stop
#     }
#
# # Expect InScope True for notifications and False for other.
# Test-ServicePrincipalAuthorization -Identity $appSpId -Resource 'notifications@contoso.com'
# Test-ServicePrincipalAuthorization -Identity $appSpId -Resource 'other@contoso.com'
#
# Test-ServicePrincipalAuthorization ignores Entra grants. Check the Entra app role
# assignments too, then verify with a fresh app token after changes propagate.
#
# ─────────────────────────────────────────────────────────────────────────────
# OPTION B: Application Access Policy (LEGACY — still works, deprecation pending)
# Ref: https://learn.microsoft.com/exchange/permissions-exo/application-access-policies
# Use this policy to limit mailbox access when you retain the Entra grant.
# ─────────────────────────────────────────────────────────────────────────────
#
# Connect-ExchangeOnline -UserPrincipalName admin@contoso.onmicrosoft.com
#
# # Add the allowed mailboxes to a mail-enabled security group and scope the policy.
# New-ApplicationAccessPolicy `
#     -AccessRight        RestrictAccess `
#     -AppId              '<CLIENT_ID>' `
#     -PolicyScopeGroupId 'app-mailbox-scope@contoso.com' `
#     -Description        'Restrict the app to the notification mailbox group'
#
# # Expect Granted for a group member and Denied for a mailbox outside the group.
# Test-ApplicationAccessPolicy -AppId '<CLIENT_ID>' -Identity 'notifications@contoso.com'
# Test-ApplicationAccessPolicy -AppId '<CLIENT_ID>' -Identity 'other@contoso.com'
#
# # View all policies for this app:
# Get-ApplicationAccessPolicy | Where-Object AppId -eq '<CLIENT_ID>'
#
# ─────────────────────────────────────────────────────────────────────────────
# WHY THIS MATTERS
# Exchange RBAC and Entra grants add together. Remove all overlapping tenant-wide
# Entra grants for an Exchange RBAC scope to take effect, or limit the retained
# Entra grant with an Application Access Policy.
# ─────────────────────────────────────────────────────────────────────────────
