resource "azurerm_monitor_action_group" "snow" {
  name                = var.action_group_name
  resource_group_name = azurerm_resource_group.azuremonitor.name
  short_name          = "adv-snow"

  webhook_receiver {
    name                    = "webhook-servicenow-advania"
    service_uri             = var.webhook
    use_common_alert_schema = true
  }

  tags = var.default_tags

}
