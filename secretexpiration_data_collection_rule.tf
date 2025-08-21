
# Create Custom Log Analytics Table for App Credentials
resource "azapi_resource" "app_credentials_custom_table" {
  type      = "Microsoft.OperationalInsights/workspaces/tables@2022-10-01"
  name      = "AppCredentials_CL"
  parent_id = "/subscriptions/${var.subscription_id}/resourcegroups/${var.rg_name_loganalytics}/providers/microsoft.operationalinsights/workspaces/${var.loganalytics_workspace_name}"

  body = {
    properties = {
      schema = {
        name = "AppCredentials_CL"
        columns = [
          {
            name        = "TimeGenerated"
            type        = "datetime"
            description = "The time at which the data was generated"
          },
          {
            name        = "AppName"
            type        = "string"
            description = "The App registration that the credential belongs to"
          },
          {
            name        = "AppLink"
            type        = "string"
            description = "Link to the App registration in azure portal"
          },
          {
            name        = "AppId"
            type        = "string"
            description = "The App registrations Application Id"
          },
          {
            name        = "SecretName"
            type        = "string"
            description = "Name of the app secret"
          },
          {
            name        = "CertificateName"
            type        = "string"
            description = "Name of the app certificate"
          },
          {
            name        = "DaysUntilExpiration"
            type        = "int"
            description = "Days until credential expires"
          },
          {
            name        = "ExpirationDate"
            type        = "datetime"
            description = "Date of credential expiration"
          }
        ]
      }
    }
  }
}



// useful info https://github.com/hashicorp/terraform-provider-azurerm/issues/21880
resource "azurerm_monitor_data_collection_endpoint" "this" {
  name                = "dce-appcredentials"
  resource_group_name = azurerm_resource_group.azuremonitor.name
  location            = azurerm_resource_group.azuremonitor.location

  lifecycle {
    create_before_destroy = true
  }

  tags = var.default_tags
}

resource "azurerm_monitor_data_collection_rule" "this" {
  name                        = "dcr-appcredentials"
  resource_group_name         = azurerm_resource_group.azuremonitor.name
  location                    = var.location
  data_collection_endpoint_id = azurerm_monitor_data_collection_endpoint.this.id

  destinations {
    log_analytics {
      workspace_resource_id = data.azurerm_log_analytics_workspace.this.id
      name                  = var.loganalytics_workspace_name
    }
  }

  data_flow {
    streams      = ["Custom-MyTableRawData"]
    destinations = [var.loganalytics_workspace_name]
    // output stream name should both respect the DCR naming requirement of the Custom- prefix
    // followed by the Log analytics table Name, which for custom tables, has a _CL suffix naming requirement
    output_stream = "Custom-AppCredentials_CL"
  }

  stream_declaration {
    stream_name = "Custom-MyTableRawData"

    column {
      name = "TimeGenerated"
      type = "datetime"
    }
    column {
      name = "AppName"
      type = "string"
    }
    column {
      name = "AppId"
      type = "string"
    }
    column {
      name = "AppLink"
      type = "string"
    }
    column {
      name = "SecretName"
      type = "string"
    }
    column {
      name = "CertificateName"
      type = "string"
    }
    column {
      name = "DaysUntilExpiration"
      type = "int"
    }
    column {
      name = "ExpirationDate"
      type = "datetime"
    }
  }

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.this.id]
  }

  description = "data collection rule for app registration secret info"

  tags = var.default_tags



}
