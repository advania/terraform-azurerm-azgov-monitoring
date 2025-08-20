resource "random_uuid" "role_assigment_reader_guid" {
}

resource "random_uuid" "role_assigment_la_reader_guid" {
}

data "azurerm_role_definition" "reader" {
  name = "Reader"
}

data "azurerm_role_definition" "la_reader" {
  name = "Log Analytics Reader"
}

#Using azapi cause azurerm doesnt want to allow root level role assignments

#Grant user managed identity access to all resources (to read azure resource graph info)
resource "azapi_resource" "role_assignment_reader" {
  name      = random_uuid.role_assigment_reader_guid.id
  parent_id = "/providers/Microsoft.Management/managementGroups/${data.azurerm_client_config.current.tenant_id}"
  type      = "Microsoft.Authorization/roleAssignments@2022-04-01"
  body = {
    properties = {
      roleDefinitionId = data.azurerm_role_definition.reader.id
      principalId      = azurerm_user_assigned_identity.this.principal_id
      principalType    = "ServicePrincipal"
    }
  }
  schema_validation_enabled = true
}


#Grant user managed identity access to log analytics workspace to run kusto queries
resource "azapi_resource" "role_assignment_la_reader" {
  name      = random_uuid.role_assigment_la_reader_guid.id
  parent_id = "/providers/Microsoft.Management/managementGroups/${data.azurerm_client_config.current.tenant_id}"
  type      = "Microsoft.Authorization/roleAssignments@2022-04-01"
  body = {
    properties = {
      roleDefinitionId = data.azurerm_role_definition.la_reader.id
      principalId      = azurerm_user_assigned_identity.this.principal_id
      principalType    = "ServicePrincipal"
    }
  }
  schema_validation_enabled = true
}



#Grant automation account access to log analytics 
resource "azurerm_role_assignment" "aa_log_analytics_contributor" {
  scope                = data.azurerm_log_analytics_workspace.this.id
  role_definition_name = "Log Analytics Contributor"
  principal_id         = azurerm_automation_account.this.identity[0].principal_id
}


#Grant automation account access to send api requests to DCR
resource "azurerm_role_assignment" "aa_monitoring_metrics_publisher" {
  scope                = azurerm_monitor_data_collection_rule.this.id
  role_definition_name = "Monitoring Metrics Publisher"
  principal_id         = azurerm_automation_account.this.identity[0].principal_id
}

resource "time_sleep" "wait_for_role_assignment" {
  depends_on = [
    azurerm_role_assignment.aa_monitoring_metrics_publisher,
    azurerm_role_assignment.aa_log_analytics_contributor,
    azapi_resource.role_assignment_reader,
    azapi_resource.role_assignment_la_reader
  ]
  create_duration = "120s"
}

