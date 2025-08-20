resource "azurerm_resource_group" "azuremonitor" {
  location = var.location
  name     = var.rg_name
  tags     = var.default_tags
}
