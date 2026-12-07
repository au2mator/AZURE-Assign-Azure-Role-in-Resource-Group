#########
# au2mator PS Services
# Type: PowerShell Question
#
# Title: AZURE - GetUsers
#
# v 1.0 Initial Release
# v 2.0 Migrated to Code Template V 2.0 (a2m_ variables, KeyVault/Stored/Other authentication, log levels, multi language messages)
#
# Last Update: 07.12.2026
# Code Template V 2.0
#
# Github: https://github.com/au2mator/AZURE-Assign-Azure-Role-in-Resource-Group
#################

#region InputParamaters
param ($au2matorhook)
$jsondata = $au2matorhook | ConvertFrom-Json
#endregion InputParamaters

#region BasicVariables
#region BasicVariables_LogSettings
[string]$a2m_LogPath = "C:\_SCOworkingDir\TFS\PS-Services\AZURE - Assign Role to Azure Resource Group"
[string]$a2m_LogfileName = "Question-GetUsers"
[string]$a2m_LogLocation = "Local"
[string]$a2m_LogLevel = "DEBUG"
[int]$a2m_LogDeleteAfterDays = 30
#endregion BasicVariables_LogSettings

[string]$a2m_FallbackLanguage = "EN"

#region BasicVariables_Authentication
# https://click.au2mator.com/PSCreds/?utm_source=github&utm_medium=social&utm_campaign=PS_Template&utm_content=PS1
[string]$a2m_Authentication = "Stored" #KeyVault, Stored, Other
if ($a2m_Authentication -eq "KeyVault") {
    $global:a2m_AZKeyVaultResponse = $null
    [string]$a2m_AZKeyVaultName = "AA-Prod-au2matorInternal" #your KeyVault Name
    [string]$a2m_AZKeyVaultEnvironment = "Hybrid" #Hybrid, Cloud
    [string]$a2m_AZKeyVaultEnvironmentHybrid = "AzureVM" #AzureArc, AzureVM
}
if ($a2m_Authentication -eq "Stored") {
    [string]$a2m_CredentialStorePath = "C:\_SCOworkingDir\TFS\PS-Services\CredentialStore"
}
#endregion BasicVariables_Authentication
#endregion BasicVariables


#region Functions
function Write-au2matorLog {
    [CmdletBinding()]
    param (
        [ValidateSet('DEBUG', 'INFO', 'WARNING', 'ERROR')]
        [string]$Type,
        [string]$Text
    )
    if ($a2m_LogLevel -eq "DEBUG" -and ($Type -eq "DEBUG" -or $Type -eq "INFO" -or $Type -eq "WARNING" -or $Type -eq "ERROR")) { $Logging = $true }
    elseif ($a2m_LogLevel -eq "INFO" -and ($Type -eq "INFO" -or $Type -eq "WARNING" -or $Type -eq "ERROR")) { $Logging = $true }
    elseif ($a2m_LogLevel -eq "WARNING" -and ($Type -eq "WARNING" -or $Type -eq "ERROR")) { $Logging = $true }
    elseif ($a2m_LogLevel -eq "ERROR" -and $Type -eq "ERROR") { $Logging = $true }
    else { $Logging = $false }

    if ($Logging) {
        if ($a2m_LogLocation -eq "Local" -or $a2m_LogLocation -eq "Hybrid") {
            if (!(Test-Path -Path $a2m_LogPath)) { try { $null = New-Item -Path $a2m_LogPath -ItemType Directory } catch { } }
            [string]$logFile = '{0}\{1}_{2}.log' -f $a2m_LogPath, $(Get-Date -Format 'yyyyMMdd'), $a2m_LogfileName
            Out-File -FilePath $logFile -Append -InputObject ('{0}: <{1}> {2}' -f $(Get-Date -Format dd.MM.yyyy-HH:mm:ss), $Type, $Text) -Encoding utf8
        }
        if ($a2m_LogLocation -eq "Hybrid" -or $a2m_LogLocation -eq "Azure") {
            $logEntry = '{0}: <{1}> {2}' -f $(Get-Date -Format yyyyMMdd_HHmmss), $Type, $Text
            switch ($Type) {
                INFO { Write-Verbose $logEntry }; WARNING { Write-Warning $logEntry }
                ERROR { Write-Error $logEntry }; DEBUG { Write-Verbose $logEntry }
                Default { Write-Verbose $logEntry }
            }
        }
    }
}

function Get-AZKeyVaultSecret {
    param ([string]$SecretName)
    $ResourceURL = "https://vault.azure.net/&api-version=2021-02-01"
    if ($null -eq $global:a2m_AZKeyVaultResponse) {
        if ($a2m_AZKeyVaultEnvironment -eq "Hybrid") {
            if ($a2m_AZKeyVaultEnvironmentHybrid -eq "AzureArc") {
                $endpoint = "http://localhost:40342/metadata/identity/oauth2/token?resource=$ResourceURL"
                try { Invoke-WebRequest -Method GET -Uri $endpoint -Headers @{Metadata = 'True' } -UseBasicParsing }
                catch { $wwwAuthHeader = $_.Exception.Response.Headers["WWW-Authenticate"] }
                if ($wwwAuthHeader -match "Basic realm=.+") { $secretFile = ($wwwAuthHeader -split "Basic realm=")[1] }
                $secret = cat -Raw $secretFile
                $global:a2m_AZKeyVaultResponse = [System.Text.Encoding]::Default.GetString((Invoke-WebRequest -Method GET -Uri $endpoint -Headers @{Metadata = 'True'; Authorization = "Basic $secret" } -UseBasicParsing).RawContentStream.ToArray()) | ConvertFrom-Json
            }
            elseif ($a2m_AZKeyVaultEnvironmentHybrid -eq "AzureVM") {
                $endpoint = "http://169.254.169.254/metadata/identity/oauth2/token?resource=$ResourceURL"
                $global:a2m_AZKeyVaultResponse = [System.Text.Encoding]::Default.GetString((Invoke-WebRequest -Method GET -Uri $endpoint -Headers @{Metadata = 'True' } -UseBasicParsing).RawContentStream.ToArray()) | ConvertFrom-Json
            }
        }
        else {
            $global:a2m_AZKeyVaultResponse = [System.Text.Encoding]::Default.GetString((Invoke-WebRequest -UseBasicParsing -Uri "$($env:IDENTITY_ENDPOINT)?resource=$resourceURL" -Method 'GET' -Headers @{'X-IDENTITY-HEADER' = "$env:IDENTITY_HEADER"; 'Metadata' = 'True' }).RawContentStream.ToArray()) | ConvertFrom-Json
        }
    }
    $token = $global:a2m_AZKeyVaultResponse.access_token
    $Return = Invoke-RestMethod -Uri "https://$($a2m_AZKeyVaultName).vault.azure.net/secrets/$($SecretName)?api-version=7.4" -Method GET -Headers @{Authorization = "Bearer $($token)" }
    return $return.value
}

Function Get-EndUserText {
    [CmdletBinding()]
    Param(
        [ValidateSet('EN', 'DE', 'HU', 'FR')]
        [string]$Language,
        [ValidateSet('ErrorGraphAuth', 'ErrorGetData')]
        [string]$Key,
        [hashtable]$Placeholders
    )
    Write-au2matorLog -Type DEBUG -Text "Function Get-EndUserText"

    $Phrases_DE = @{
        "ErrorGraphAuth" = "Fehler bei der Authentifizierung mit MS Graph API. Bitte kontaktieren Sie den Helpdesk."
        "ErrorGetData" = "Fehler beim Abrufen der Benutzerliste. Bitte kontaktieren Sie den Helpdesk."
    }
    $Phrases_EN = @{
        "ErrorGraphAuth" = "Authentication error with MS Graph API. Please contact the helpdesk."
        "ErrorGetData" = "Error retrieving the user list. Please contact the helpdesk."
    }

    $MailPhrases = Get-Variable "Phrases_$($Language)" -ValueOnly -ErrorAction SilentlyContinue
    if (-not $MailPhrases) { $MailPhrases = $Phrases_EN }
    $f_Text = $MailPhrases[$Key]
    if ($Placeholders) {
        foreach ($placeholder in $Placeholders.GetEnumerator()) {
            $f_Text = $f_Text.replace("{$($placeholder.Key)}", $placeholder.Value)
        }
    }
    return $f_Text
}
#endregion Functions


#region CustomVariables
## MS Graph API credentials
if ($a2m_Authentication -eq "KeyVault") {
    $MSGraphAPI_clientId = Get-AZKeyVaultSecret -SecretName "MSGraphAPI-clientID" #Change with your KeyVault Secret Name
    $MSGraphAPI_clientSecret = Get-AZKeyVaultSecret -SecretName "MSGraphAPI-Clientsecret" #Change with your KeyVault Secret Name
    $MSGraphAPI_tenantID = Get-AZKeyVaultSecret -SecretName "MSGraphAPI-tenantID" #Change with your KeyVault Secret Name
}
if ($a2m_Authentication -eq "Stored") {
    $MSGraphAPICred_File = "MSGraphAPICred.xml"
    $MSGraphAPICred = Import-CliXml -Path (Get-ChildItem -Path $a2m_CredentialStorePath -Filter $MSGraphAPICred_File).FullName
    $MSGraphAPI_clientId = $MSGraphAPICred.clientId
    $MSGraphAPI_clientSecret = $MSGraphAPICred.clientSecret
    $MSGraphAPI_tenantID = $MSGraphAPICred.tenantName
}
if ($a2m_Authentication -eq "Other") {
    $MSGraphAPI_clientId = Get-AutomationVariable -Name "MSGraphAPI-clientID" #Change with your Automation Variable
    $MSGraphAPI_clientSecret = Get-AutomationVariable -Name "MSGraphAPI-Clientsecret" #Change with your Automation Variable
    $MSGraphAPI_tenantID = Get-AutomationVariable -Name "MSGraphAPI-tenantID" #Change with your Automation Variable
}

#endregion CustomVariables


#region Script
Write-au2matorLog -Type INFO -Text "Start Script"
Write-au2matorLog -Type DEBUG -Text "Hook JSON: $au2matorhook"

# Determine language upfront
if ($jsondata.Internal.Language.length -gt 0) { $f_Language = $jsondata.Internal.Language.ToUpper() }
else { $f_Language = $a2m_FallbackLanguage.ToUpper() }

try {
    Write-au2matorLog -Type INFO -Text "Try to connect to MSGraph  API"
    
    $tokenBody = @{  
        Grant_Type    = "client_credentials"  
        Scope         = "https://graph.microsoft.com/.default"  
        Client_Id     = $MSGraphAPI_clientId  
        Client_Secret = $MSGraphAPI_clientSecret  
    }   
  
    $tokenResponse = Invoke-RestMethod -Uri "https://login.microsoftonline.com/$MSGraphAPI_tenantID/oauth2/v2.0/token" -Method POST -Body $tokenBody  

    $headers = @{
        "Authorization" = "Bearer $($tokenResponse.access_token)"
        "Content-type"  = "application/json"
    }
    
    try {
        Write-au2matorLog -Type INFO -Text "Try to get Users"
        $URL = "https://graph.microsoft.com/v1.0/users"
        
        $UserList = Invoke-RestMethod -Method GET -URI $URL -headers $headers 
        $ReturnList = @()

        foreach ($User in $UserList.value) {
            $PSObject = New-Object -TypeName PSObject
            $PSObject | Add-Member -MemberType NoteProperty -Name UPN -Value $User.userPrincipalName
            $PSObject | Add-Member -MemberType NoteProperty -Name Name -Value $User.displayName
            $ReturnList += $PSObject
        }
    }
    catch {
        Write-au2matorLog -Type ERROR -Text "Error to get Users"
        Write-au2matorLog -Type ERROR -Text $Error
        $ReturnList = Get-EndUserText -Language $f_Language -Key "ErrorGetData"
    }
}
catch {
    Write-au2matorLog -Type ERROR -Text "Failed to connect to MS GRAPH API"
    Write-au2matorLog -Type ERROR -Text $Error
    $ReturnList = Get-EndUserText -Language $f_Language -Key "ErrorGraphAuth"
}
#endregion Script

#region Cleanup
if ($a2m_LogLocation -eq "Hybrid" -or $a2m_LogLocation -eq "Local") {
    $limit = (Get-Date).AddDays(-$a2m_LogDeleteAfterDays)
    Get-ChildItem -Path $a2m_LogPath -Filter "*$a2m_LogfileName.log" -ErrorAction SilentlyContinue | Where-Object { !$_.PSIsContainer -and $_.CreationTime -lt $limit } | Remove-Item -Force -ErrorAction SilentlyContinue
}
#endregion Cleanup

return $ReturnList