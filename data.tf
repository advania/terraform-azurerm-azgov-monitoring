data "azurerm_log_analytics_workspace" "this" {
  name                = var.loganalytics_workspace_name
  resource_group_name = var.rg_name_loganalytics
}

data "azurerm_subscription" "current" {

}
data "azurerm_client_config" "current" {}
