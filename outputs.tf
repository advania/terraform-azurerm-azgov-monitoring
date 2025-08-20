output "alert_ids" {
  description = "Map of alert names to their resource IDs"
  value = {
    for alert_key, alert in azurerm_monitor_scheduled_query_rules_alert_v2.alerts :
    alert_key => alert.id
  }
}


