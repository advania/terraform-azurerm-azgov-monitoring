resource "azurerm_user_assigned_identity" "this" {
  location            = azurerm_resource_group.azuremonitor.location
  name                = var.managedidentity_name
  resource_group_name = azurerm_resource_group.azuremonitor.name
  tags                = var.default_tags
}
