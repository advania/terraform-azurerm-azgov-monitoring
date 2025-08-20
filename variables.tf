variable "subscription_id" {
  type = string
}

variable "rg_name" {
  type = string
}

variable "rg_name_loganalytics" {
  type = string
}

variable "loganalytics_workspace_name" {
  type = string
}

variable "location" {
  type = string
}

variable "webhook" {
  type      = string
  sensitive = true

}

variable "action_group_name" {
  type    = string
  default = "advania-servicenow"
}

variable "customer_name" {
  type = string
}

variable "managedidentity_name" {
  type    = string
  default = "umi-advania-azuremonitor"
}

variable "deploy_grafana" {
  type    = bool
  default = false
}

variable "default_tags" {
  type = map(string)
  default = {
    ServiceProvider = "Advania",
    Product         = "AdvaniaAzureMonitor"
    ManagedBy       = "Terraform"
  }
}

variable "expressroute_availability_threshold" {
  type    = number
  default = 80
}

variable "enabled_alert_types" {
  type        = list(string)
  description = "List of alert types to enable"
  default = [
    "resourcedeletion_keyvault",
    "logicapp_run_failed",
    "resourcedeletion_nsg",
    "resourcedeletion_nsg_securityrule",
    "resourcedeletion_loganalytics",
    "resourcedeletion_routetable",
    "resourcedeletion_storageaccount",
    "appreg_secret_expiration",
    "vm_high_avg_cpu_usage",
    "vm_high_memoryusage",
    "vm_diskspace_percentage",
    "app_service_plan_high_avg_cpu_usage",
    "azurebackup_action_failed",
    "servicehealth_impacted_resources",
    "vpn_tunnel_disconnected",
    "expressroute_availability",
    "firewall_health_below_threshold",
    "storage_account_availability_below_threshold",
    "keyvault_availability_below_threshold",
    "loadbalancer_availability_below_threshold",
    "vnet_pip_is_under_ddos_attack",
    "app_service_health_check_below_threshold",
    "sql_database_availability_below_threshold",
    "vm_heartbeat_missing"
  ]
}
