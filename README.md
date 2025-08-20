
## Overview

This Terraform module deploys a complete monitoring stack including:
-  **28 Pre-configured Azure Monitor Alerts** covering infrastructure, security, and application health
-  **Optional Grafana Dashboard** for visualization
-  **App Registration Secret/Certificate Expiry Monitoring** with automated data collection
-  **ServiceNow Integration** for automated ticket creation
-  **Log Analytics Integration** for centralized logging

## Features

### Alert Categories
- **Resource Deletion Monitoring**: Key Vault, NSG, Route Tables, Storage Accounts, Log Analytics
- **Application Health**: Logic Apps, App Services, App Registration credentials
- **Infrastructure Performance**: VM CPU/Memory/Disk, App Service Plans
- **Network Monitoring**: VPN tunnels, ExpressRoute, Firewall health, DDoS detection
- **Service Health**: Azure service incidents, backup failures, SQL availability
- **Security**: Resource deletions, credential expiry warnings

### Key Components
- **User-Assigned Managed Identity** with tenant-wide read permissions
- **Azure Automation Account** for scheduled PowerShell scripts
- **Data Collection Rules** for custom log ingestion
- **Action Groups** for ServiceNow webhook integration
- **Optional Grafana Dashboard** for advanced visualization

## Prerequisites

- Azure subscription with appropriate permissions
- Existing Log Analytics workspace
- ServiceNow webhook URL (for alert notifications)
- Terraform >= 1.0
- Azure CLI or service principal with sufficient permissions

## Required Permissions

### Deployment Permissions
The identity deploying this module needs:
- `Contributor` role on the target subscription (Management subscription with central LAW)
- `User Access Administrator` role on the Management Group (for tenant-wide role assignments)

### Runtime Permissions (Automatically Configured)
The module creates a User-Assigned Managed Identity with the following permissions:

#### Tenant Root Level:
- **Reader** - Access to Azure Resource Graph for querying all resources
- **Log Analytics Reader** - Query Log Analytics workspaces across the tenant

#### Log Analytics Workspace Level:
- **Log Analytics Contributor** - For the Automation Account to create custom tables

#### Data Collection Rule Level:
- **Monitoring Metrics Publisher** - For the Automation Account to send data to DCR

## Usage

### Basic Example

```hcl
module "azure_monitor" {
  source = "./path/to/azuremonitor

  # Required Variables
  subscription_id              = "12345678-1234-1234-1234-123456789012"
  customer_name               = "customer-name"
  location                    = "West Europe"
  loganalytics_workspace_name = "law-customer-prod"
  rg_name_loganalytics        = "rg-customer-logging"
  webhook                     = "https://your-servicenow-instance.service-now.com/api/webhook/endpoint"

  # Optional Customizations
  rg_name                = "rg-customer-monitoring"
  action_group_name      = "customer-alerts"
  managedidentity_name   = "umi-customer-monitor"
  deploy_grafana         = true
  
  # Alert Configuration
  enabled_alert_types = [
    "resourcedeletion_keyvault",
    "vm_high_avg_cpu_usage",
    "azurebackup_action_failed",
    "appreg_secret_expiration"
  ]

  # Thresholds
  expressroute_availability_threshold = 85

  # Tags
  default_tags = {
    Environment     = "Production"
    Customer        = "CustomerName"
    ServiceProvider = "Advania"
    ManagedBy      = "Terraform"
  }
}
```

### Advanced Configuration

```hcl
module "azure_monitor" {
  source = "./path/to/azuremonitor-cleanup"

  subscription_id              = var.subscription_id
  customer_name               = var.customer_name
  location                    = var.location
  loganalytics_workspace_name = var.law_name
  rg_name_loganalytics        = var.law_rg_name
  webhook                     = var.servicenow_webhook

  # Deploy all available alerts
  enabled_alert_types = [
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

  # Enable Grafana dashboard
  deploy_grafana = true
  
  # Custom thresholds
  expressroute_availability_threshold = 90
}
```
