
#Runbook schedule needs to be in future
locals {
  futurestimestamp = timeadd(timestamp(), "1h")
}



resource "azurerm_automation_account" "this" {
  name                = "aa-azgov-azuremonitor"
  location            = azurerm_resource_group.azuremonitor.location
  resource_group_name = azurerm_resource_group.azuremonitor.name
  sku_name            = "Basic"
  identity {
    type = "SystemAssigned"
  }

  tags = var.default_tags
}


resource "azurerm_automation_runbook" "appreg" {
  name                    = "Get-EntraID-Application-Info"
  location                = azurerm_resource_group.azuremonitor.location
  resource_group_name     = azurerm_resource_group.azuremonitor.name
  automation_account_name = azurerm_automation_account.this.name
  log_verbose             = "true"
  log_progress            = "true"
  description             = "Get entra ID application info and send to log analytics custom table"
  runbook_type            = "PowerShell72"

  content = local.scriptcontent
  tags    = var.default_tags
}

resource "azurerm_automation_schedule" "daily_schedule" {
  name                    = "daily-schedule"
  resource_group_name     = azurerm_resource_group.azuremonitor.name
  automation_account_name = azurerm_automation_account.this.name
  frequency               = "Day"
  interval                = 1
  timezone                = "UTC"


  # Start time of the schedule
  start_time = local.futurestimestamp

  lifecycle {
    ignore_changes = [timezone, start_time]
  }

}

resource "azurerm_automation_job_schedule" "daily_job" {
  automation_account_name = azurerm_automation_account.this.name
  resource_group_name     = azurerm_resource_group.azuremonitor.name
  runbook_name            = azurerm_automation_runbook.appreg.name
  schedule_name           = azurerm_automation_schedule.daily_schedule.name
}

