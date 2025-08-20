
resource "azurerm_dashboard_grafana" "azmon" {
  count                             = var.deploy_grafana ? 1 : 0
  name                              = "graf-azure-monitor"
  resource_group_name               = azurerm_resource_group.azuremonitor.name
  location                          = var.location
  api_key_enabled                   = true
  deterministic_outbound_ip_enabled = true
  public_network_access_enabled     = true
  grafana_major_version             = "10"


  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.this.id]
  }



  tags = var.default_tags
}

