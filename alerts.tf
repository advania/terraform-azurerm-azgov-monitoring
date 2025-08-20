# Common alert properties
locals {

  #Commonly used alert properties
  common_alert_properties = {
    resource_group_name                  = azurerm_resource_group.azuremonitor.name
    location                             = var.location
    action_group_ids                     = [azurerm_monitor_action_group.snow.id]
    log_analytics_workspace_id           = data.azurerm_log_analytics_workspace.this.id
    custom_properties                    = { customer = var.customer_name }
    auto_mitigation_enabled              = true
    workspace_alerts_storage_enabled     = false
    identity_ids                         = [azurerm_user_assigned_identity.this.id]
    time_aggregation_method              = "Count"
    operator                             = "GreaterThan"
    evaluation_frequency                 = "PT5M"
    window_duration                      = "PT5M"
    threshold                            = 0
    enabled                              = true
    tags                                 = var.default_tags
    resource_id_column                   = "ResourceId"
    min_failing_periods_to_trigger_alert = 1
    number_of_evaluation_periods         = 1
  }
}

# Create alerts directly with filtering
resource "azurerm_monitor_scheduled_query_rules_alert_v2" "alerts" {
  for_each = {
    for alert_key, alert in local.alert_queries :
    alert_key => alert
    if contains(var.enabled_alert_types, alert_key)
  }

  name         = "advania-${each.key}"
  display_name = "Advania monitor - ${each.value.display_name}"
  description  = each.value.description

  resource_group_name              = local.common_alert_properties.resource_group_name
  location                         = local.common_alert_properties.location
  evaluation_frequency             = try(each.value.evaluation_frequency, local.common_alert_properties.evaluation_frequency)
  window_duration                  = try(each.value.window_duration, local.common_alert_properties.window_duration)
  scopes                           = [local.common_alert_properties.log_analytics_workspace_id]
  severity                         = each.value.severity
  auto_mitigation_enabled          = try(each.value.auto_mitigation_enabled, local.common_alert_properties.auto_mitigation_enabled)
  workspace_alerts_storage_enabled = local.common_alert_properties.workspace_alerts_storage_enabled
  enabled                          = local.common_alert_properties.enabled

  criteria {
    query                   = each.value.query
    time_aggregation_method = try(each.value.time_aggregation_method, local.common_alert_properties.time_aggregation_method)
    threshold               = try(each.value.threshold, local.common_alert_properties.threshold)
    operator                = try(each.value.operator, local.common_alert_properties.operator)
    resource_id_column      = try(each.value.resource_id_column, local.common_alert_properties.resource_id_column)
    metric_measure_column   = try(each.value.metric_measure_column, null)
    dynamic "dimension" {
      for_each = try(each.value.dimensions, [])
      content {
        name     = dimension.value.name
        operator = dimension.value.operator
        values   = dimension.value.values
      }
    }

    failing_periods {
      minimum_failing_periods_to_trigger_alert = try(each.value.min_failing_periods, local.common_alert_properties.min_failing_periods_to_trigger_alert)
      number_of_evaluation_periods             = try(each.value.evaluation_periods, local.common_alert_properties.number_of_evaluation_periods)
    }
  }

  action {
    action_groups     = local.common_alert_properties.action_group_ids
    custom_properties = local.common_alert_properties.custom_properties
  }

  identity {
    type         = "UserAssigned"
    identity_ids = local.common_alert_properties.identity_ids
  }

  tags = local.common_alert_properties.tags

  depends_on = [
    time_sleep.wait_for_role_assignment #Wait for role assignment to be completed before creating alerts or else it fails on first run
  ]
}

