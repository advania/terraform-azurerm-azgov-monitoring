locals {
  scriptcontent = <<EOT
# Retrieve Log Analytics workspace info
$SubId   = "${var.subscription_id}"
$RgName  = "${var.rg_name_loganalytics}"
$LAWName = "${var.loganalytics_workspace_name}"

# Info needed to send data to the DCR endpoint
$endpoint_uri   = "${azurerm_monitor_data_collection_endpoint.this.logs_ingestion_endpoint}"
$dcrImmutableId = "${azurerm_monitor_data_collection_rule.this.immutable_id}"
$streamName     = "Custom-MyTableRawData"

# Connect to Azure with system-assigned managed identity
Connect-AzAccount -Identity | Out-Null

$token = (Get-AzAccessToken -ResourceUrl "https://monitor.azure.com//.default").Token

$expirationThreshold = 1095 # 3 years

# Get all Azure AD applications
$applications = Get-AzADApplication
$logEntries = @()

foreach ($app in $applications) {
    # Check secrets
    foreach ($secret in $app.PasswordCredentials) {
        $daysUntilExpiration = ($secret.EndDateTime - (Get-Date)).days
        [datetime]$dateTime = (Get-Date ([datetime]::UtcNow) -Format O)
        
        if ($daysUntilExpiration -le $expirationThreshold -and $daysUntilExpiration -gt 0) {
            Write-Output "Warning: Secret for App $($app.DisplayName) is expiring in $daysUntilExpiration days."
            $logEntries += @{
                "AppName"             = $app.DisplayName
                "AppId"               = $app.AppId
                "AppLink"             = "https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationMenuBlade/~/Overview/appId/$($app.AppId)/isMSAApp~/false"
                "SecretName"          = $secret.DisplayName
                "DaysUntilExpiration" = $daysUntilExpiration
                "ExpirationDate"      = $secret.EndDateTime
                "TimeGenerated"       = $dateTime
            }
        }
    }

    # Check certificates
    foreach ($certificate in $app.KeyCredentials) {
        $daysUntilExpiration = ($certificate.EndDateTime - (Get-Date)).days
        [datetime]$dateTime = (Get-Date ([datetime]::UtcNow) -Format O)

        if ($daysUntilExpiration -le $expirationThreshold -and $daysUntilExpiration -gt 0) {
            Write-Output "Warning: Certificate for App $($app.DisplayName) is expiring in $daysUntilExpiration days."
            $logEntries += @{
                "AppName"             = $app.DisplayName
                "AppId"               = $app.AppId
                "AppLink"             = "https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationMenuBlade/~/Overview/appId/$($app.AppId)/isMSAApp~/false"
                "CertificateName"     = $certificate.DisplayName
                "DaysUntilExpiration" = $daysUntilExpiration
                "ExpirationDate"      = $certificate.EndDateTime
                "TimeGenerated"       = $dateTime
            }
        }
    }
}


# Create Custom table in Log Analytics (one-time operation)
$tableParams = @'
{
    "properties": {
        "schema": {
            "name": "AppCredentials_CL",
            "columns": [
                {
                    "name": "TimeGenerated",
                    "type": "datetime",
                    "description": "The time at which the data was generated"
                },
                {
                    "name": "AppName",
                    "type": "string",
                    "description": "The App registration that the credential belongs to"
                },
                {
                    "name": "AppLink",
                    "type": "string",
                    "description": "Link to the App registration in azure portal"
                },
                {
                    "name": "AppId",
                    "type": "string",
                    "description": "The App registrations Application Id"
                },
                {
                    "name": "SecretName",
                    "type": "string",
                    "description": "Name of the app secret"
                },
                {
                    "name": "CertificateName",
                    "type": "string",
                    "description": "Name of the app certificate"
                },
                {
                    "name": "DaysUntilExpiration",
                    "type": "int",
                    "description": "Days until credential expires"
                },
                {
                    "name": "ExpirationDate",
                    "type": "datetime",
                    "description": "Date of credential expiration"
                }
            ]
        }
    }
}
'@

Invoke-AzRestMethod `
  -Path "/subscriptions/$SubId/resourcegroups/$RgName/providers/microsoft.operationalinsights/workspaces/$LAWName/tables/AppCredentials_CL?api-version=2022-10-01" `
  -Method PUT `
  -Payload $tableParams

# Send data to Log Analytics via DCR endpoint
$body = ($logEntries | ConvertTo-Json -AsArray)
$headers = @{
  "Authorization" = "Bearer $token"
  "Content-Type"  = "application/json"
}
$uri = "$endpoint_uri/dataCollectionRules/$dcrImmutableId/streams/$streamName?api-version=2021-11-01-preview"

Write-Output "Sending log entries to custom table AppCredentials_CL"
Invoke-RestMethod -Uri $uri -Method "Post" -Body $body -Headers $headers

EOT
}
