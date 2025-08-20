# Azure Monitor Alert Definitions
#
# Resource Deletion Alerts:
# - resourcedeletion_keyvault:         Monitors Key Vault deletions (Severity 2)
# - resourcedeletion_nsg:              Monitors Network Security Group deletions (Severity 2)
# - resourcedeletion_nsg_securityrule: Monitors NSG security rule deletions (Severity 2)
# - resourcedeletion_loganalytics:     Monitors Log Analytics workspace deletions (Severity 2)
# - resourcedeletion_routetable:       Monitors Route Table deletions (Severity 2)
# - resourcedeletion_storageaccount:   Monitors Storage Account deletions (Severity 3)
#
# Application Alerts:
# - logicapp_run_failed:               Logic App failures (Severity 3)
# - appreg_secret_expiration:          App registration credential expiry in 7 days (Severity 2)
# - app_service_plan_high_avg_cpu_usage: App Service high CPU usage (Severity 2)
# - app_service_health_check_below_threshold: App Service health check < 100% (Severity 1)
#
# Infrastructure Alerts:
# - vm_high_avg_cpu_usage:             VM high CPU usage (Severity 2)
# - vm_high_memoryusage:               VM high memory usage (Severity 2)
# - vm_diskspace_percentage:           VM disk space threshold exceeded (Severity 2)
#
# Network Alerts:
# - vpn_tunnel_disconnected:           VPN tunnel disconnection (Severity 1)
# - expressroute_availability:         ExpressRoute ARP/BGP availability < 80% (Severity 1)
# - firewall_health_below_threshold:   Firewall health < 90% (Severity 1)
# - loadbalancer_availability_below_threshold: Load Balancer availability < 90% (Severity 1)
# - vnet_pip_is_under_ddos_attack:     DDoS attack detection on Public IP / VNET (Severity 1)
#
# Service Health & Availability:
# - servicehealth_impacted_resources:  Azure service health issues (Severity 1)
# - storage_account_availability_below_threshold: Storage Account availability < 100% (Severity 1)
# - keyvault_availability_below_threshold: Key Vault availability < 100% (Severity 1)
# - sql_database_availability_below_threshold: SQL Database availability < 100% (Severity 1)
# - azurebackup_action_failed:         Azure Backup failures (Severity 1)
#
# Default Configuration:
# - Evaluation frequency: 5 minutes
# - Window duration: 5 minutes
# - Auto-mitigation: Enabled for performance alerts, disabled for deletion/failure alerts
#
# Overridden Defaults:
# - expressroute_availability: Uses variable threshold (default 80%)
# - firewall_health: Uses 15m window duration
# - keyvault_availability: Uses threshold of 1.0 (represents 100%)
# - vnet_pip_ddos: Uses Maximum aggregation instead of Average
#
# Severity Levels:
# - Severity 1: Critical impact requiring immediate attention
# - Severity 2: Significant impact requiring prompt attention
# - Severity 3: Moderate impact requiring monitoring


locals {
  alert_queries = {

    ###############################Key Vault Deletion    ###########################################################
    resourcedeletion_keyvault = {
      display_name = "Deletion of Key Vault"
      description  = "Resource Deletion in Key Vault"
      query        = <<-QUERY
AzureActivity
| where OperationNameValue == "MICROSOFT.KEYVAULT/KEYVAULTS/DELETE"
| summarize arg_max(TimeGenerated , *) by _ResourceId
| extend P = parse_json(Properties)
| extend ResourceId = tolower(_ResourceId), ResourceName = tostring(P.resource)
      QUERY
      severity     = 2
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = false
    },

    ########################################## Logic App Run Failed ###########################################################
    logicapp_run_failed = {
      display_name = "Logic App run failed"
      description  = "Logic App run exceeded failure count threshold"
      query        = <<-QUERY
              arg("").resources
              | where tags.Monitored == true
              | mv-expand bagexpansion=array tags limit 400
              | extend tagName = tags[0], tagValue = tags[1] 
              | where tagName == "AlertThreshold-RunsFailed"
              | project ResourceId=tolower(id), name, resourceGroup, tagName, tagValue
            |join kind = inner(
            AzureDiagnostics
                      | where ResourceProvider == "MICROSOFT.LOGIC"
                      | where ResourceType == "WORKFLOWS/RUNS"
                      | where status_s == "Failed"
                      | extend resourceName = resource_workflowName_s, status = status_s
                      | summarize AggregatedValue = count() by resourceName, status, ResourceId = tolower(workflowId_s)
            )
            on ResourceId
            | where AggregatedValue > tagValue
            | project AggregatedValue, ResourceId, ResourceName = name, ResourceGroup = resourceGroup, tagValue
      QUERY
      severity     = 3
      threshold    = 1
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = false
    },

    ########################################## App Registration Secret Expiring ###########################################################
    appreg_secret_expiration = {
      display_name = "App registration secret/certificate is expiring in 7 days"
      description  = "App registration secret/certificate is expiring in 7 days"
      query        = <<-QUERY
                 AppCredentials_CL
                | where TimeGenerated > ago(2d)
                | where DaysUntilExpiration <= 7
                | summarize arg_max(TimeGenerated, *) by AppName
                | extend ResourceName = AppName, ResourceId = strcat("apps/", AppName)
      QUERY
      severity     = 2
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "AppLink"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = true
    },

    ########################################## NSG Deletion ###########################################################
    resourcedeletion_nsg = {
      display_name = "Deletion of Network Security Group (NSG)"
      description  = "Resource Deletion in NSG"
      query        = <<-QUERY
AzureActivity
| where OperationNameValue == "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/DELETE"
| summarize arg_max(TimeGenerated , *) by _ResourceId
| extend P = parse_json(Properties)
| extend ResourceId = tolower(_ResourceId), ResourceName = tostring(P.resource)
      QUERY
      severity     = 2
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = false
    },

    ########################################## NSG Security Rule Deletion ###########################################################
    resourcedeletion_nsg_securityrule = {
      display_name = "Deletion of NSG Security Rule"
      description  = "Resource Deletion in NSG Security Rule"
      query        = <<-QUERY
AzureActivity
| where OperationNameValue == "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/DELETE"
| summarize arg_max(TimeGenerated , *) by _ResourceId
| extend P = parse_json(Properties)
| extend ResourceId = tolower(_ResourceId), ResourceName = tostring(P.resource)
      QUERY
      severity     = 2
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = false
    },

    ########################################## Log Analytics Workspace Deletion ###########################################################
    resourcedeletion_loganalytics = {
      display_name = "Resource Deletion of Log Analytics workspace"
      description  = "Resource Deletion of Log Analytics workspace"
      query        = <<-QUERY
AzureActivity
| where OperationNameValue == "MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/DELETE"
| summarize arg_max(TimeGenerated , *) by _ResourceId
| extend P = parse_json(Properties)
| extend ResourceId = tolower(_ResourceId), ResourceName = tostring(P.resource)
      QUERY
      severity     = 2
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = false
    },

    ########################################## Route Table Deletion ###########################################################
    resourcedeletion_routetable = {
      display_name = "Resource Deletion in Route Table"
      description  = "Resource Deletion in Route Table"
      query        = <<-QUERY
AzureActivity
| where OperationNameValue == "MICROSOFT.NETWORK/ROUTETABLES/DELETE"
| summarize arg_max(TimeGenerated , *) by _ResourceId
| extend P = parse_json(Properties)
| extend ResourceId = tolower(_ResourceId), ResourceName = tostring(P.resource)
      QUERY
      severity     = 2
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = false
    },

    ########################################## Storage Account Deletion ###########################################################
    resourcedeletion_storageaccount = {
      display_name = "Deletion of Storage Account"
      description  = "Deletion of Storage Account"
      query        = <<-QUERY
AzureActivity
| where OperationNameValue == "MICROSOFT.STORAGE/STORAGEACCOUNTS/DELETE"
| extend ResourceName = tostring(parse_json(Properties).resource)
| summarize arg_max(TimeGenerated, *) by ResourceId = _ResourceId
      QUERY
      severity     = 3
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = false
    },

    ########################################## Service Health Impacted Resources ###########################################################
    servicehealth_impacted_resources = {
      display_name = "Service Health Impacted Resources"
      description  = "Service Health Impacted Resources"
      query        = <<-QUERY
arg("").servicehealthresources
| where type == "microsoft.resourcehealth/events/impactedresources"
| extend 
    TrackingId = split(split(id, "/events/", 1)[0], "/impactedResources", 0)[0],
    P = parse_json(properties)
| extend 
    ResourceGroup = tostring(P.resourceGroup), 
    ResourceName = tostring(P.resourceName),
    ResourceId = tostring(P.targetResourceId),
    Region = tostring(P.targetRegion),
    ResourceType = tostring(P.targetResourceType)
      QUERY
      severity     = 1
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "Region"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceType"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = true
    },

    ########################################## VM High CPU Usage ###########################################################
    vm_high_avg_cpu_usage = {
      display_name = "High CPU load"
      description  = "CPU usage exceeded threshold on VM"
      query        = <<-QUERY
     arg("").resources
        | where tags.Monitored == true
        | where tags contains "AlertThreshold-CPU"
        | mv-expand bagexpansion=array tags limit 400
        | extend tagName = tags[0], tagValue = tags[1] 
        | where tagName == "AlertThreshold-CPU"
        | project ResourceId=tolower(id), name, resourceGroup, tagName, tagValue
        | join ( 
            InsightsMetrics
                | where Name == "UtilizationPercentage"
                | where TimeGenerated > ago(15m)
                | summarize ['% Processor']=avg(Val) by ResourceId = tolower(_ResourceId)
                )
            on ResourceId
        | where ['% Processor'] > tagValue
        | project ['% Processor'], ResourceId, ResourceName = name, ResourceGroup = resourceGroup, tagValue
      QUERY
      severity     = 2
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = true
    },

    ########################################## VM High Memory Usage ###########################################################
    vm_high_memoryusage = {
      display_name = "High memory usage"
      description  = "Memory usage exceeded threshold on VM"
      query        = <<-QUERY
               arg("").resources
        | where tags.Monitored == true
        | where tags contains "AlertThreshold-RAM"
        | mv-expand bagexpansion=array tags limit 400
        | extend tagName = tags[0], tagValue = tags[1]
        | where tagName == "AlertThreshold-RAM"
        | project ResourceId=tolower(id), name, resourceGroup, tagName, tagValue
        | join ( 
            InsightsMetrics
                | where Namespace == "Memory" and Name == "AvailableMB"
                | extend memorySizeMB = todouble(parse_json(Tags).["vm.azm.ms/memorySizeMB"]) 
                | extend PercentageBytesinUse = Val/memorySizeMB*100
                | where TimeGenerated > ago(15m)
                | summarize ['% Used Memory']=avg(PercentageBytesinUse) by ResourceId = tolower(_ResourceId)
                )
            on ResourceId
        | where ['% Used Memory'] > tagValue
        | project ['% Used Memory'], ResourceId, ResourceName = name, ResourceGroup = resourceGroup, tagValue
      QUERY
      severity     = 2
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = true
    },

    ########################################## VM Disk Space Percentage ###########################################################
    vm_diskspace_percentage = {
      display_name = "Disk Utilization percentage threshold exceeded"
      description  = "Disk space usage exceeded threshold on VM"
      query        = <<-QUERY
             arg("").resources
            | where tags.Monitored == true
            | where tags contains "AlertThreshold-DiskCritical"
            | mv-expand bagexpansion=array tags limit 400
            | extend tagName = tags[0], tagValue = tags[1]
            | where tagName == "AlertThreshold-DiskCritical"
            | project ResourceId=tolower(id), name, resourceGroup, tagValue
            | extend thresholdArray = split(tagValue, ";")
            | mv-expand thresholdArray limit 400
            | extend mountIdThresholdPair = split(thresholdArray, ":")
            | extend mountId = tostring(mountIdThresholdPair[0]), thresholdValue = todouble(mountIdThresholdPair[1])
            | join (
                InsightsMetrics
                | where Name == "FreeSpacePercentage"
                | where TimeGenerated > ago(15m)
                | extend mountId = trim_end(":",tostring(parse_json(Tags)['vm.azm.ms/mountId']))
                | summarize ['% FreeSpace']=round(avg(Val),2) by ResourceId = tolower(_ResourceId), mountId
            ) on ResourceId, mountId
            | where ['% FreeSpace'] < thresholdValue
            | project ['% FreeSpace'], ResourceId, ResourceName = name, ResourceGroup = resourceGroup, mountId, thresholdValue
      QUERY
      severity     = 2
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = true
    },

    ########################################## App Service Plan High CPU Usage ###########################################################
    app_service_plan_high_avg_cpu_usage = {
      display_name = "App service - High CPU load"
      description  = "CPU usage exceeded threshold on App service Plan"
      query        = <<-QUERY
                    arg("").resources
          | where tags.Monitored == true
          | mv-expand bagexpansion=array tags limit 400
          | extend tagName = tags[0], tagValue = tags[1] 
          | where tagName == "AlertThreshold-CPU"
          | project ResourceId=tolower(id), name, resourceGroup, tagName, tagValue
          | join kind=inner( 
              AzureMetrics
                | where TimeGenerated > ago(15m)
                | where ResourceProvider ==  "MICROSOFT.WEB"
                | where MetricName == "CpuPercentage"
                | summarize AggregatedValue = avg(Average) by ResourceId = tolower(_ResourceId)
                    )
                on ResourceId
                    | where AggregatedValue > tagValue
                    | project AggregatedValue, ResourceId, ResourceName = name, ResourceGroup = resourceGroup, tagValue
      QUERY
      severity     = 2
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = true
    },

    ########################################## Azure Backup Action Failed ###########################################################
    azurebackup_action_failed = {
      display_name = "Azure Backup Action Failed"
      description  = "Azure Backup Action Failed"
      query        = <<-QUERY
AzureActivity   
| where Caller == "Microsoft.RecoveryServices"   
| where OperationNameValue  contains "backup/action"
| where ActivityStatusValue == "Failed"  
| extend P = parse_json(Properties)
| extend ResourceId = tolower(_ResourceId), ResourceName = tostring(P.resource)
| summarize arg_max(TimeGenerated, *) by _ResourceId
      QUERY
      severity     = 1
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = false
    },
    #
    vpn_tunnel_disconnected = {
      display_name = "VPN Tunnel Disconnected"
      description  = "VPN Tunnel Disconnected"
      query        = <<-QUERY
AzureDiagnostics
| where Category == "TunnelDiagnosticLog" and OperationName  == "TunnelDisconnected"
| extend ResourceId = tolower(_ResourceId), ResourceName = Resource
|summarize arg_max(TimeGenerated, *) by _ResourceId
      QUERY
      severity     = 1
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      auto_mitigation_enabled = false
    },

    ########################################## ExpressRoute Availability ###########################################################
    expressroute_availability = {
      display_name = "ExpressRoute ARP / BPG Availability below threshold"
      description  = "ExpressRoute ARP / BPG Availability below threshold"
      query        = <<-QUERY
AzureMetrics 
| where ResourceId contains "EXPRESSROUTECIRCUITS"
|where MetricName == "ArpAvailability" or MetricName == "BgpAvailability"
| summarize AggregatedValue = avg(Average) by bin(TimeGenerated, 5m), ResourceId, ResourceName = Resource, MetricName, ResourceGroup

      QUERY
      severity     = 1
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "MetricName"
          operator = "Include"
          values   = ["*"]
        }
      ]
      time_aggregation_method = "Average"
      metric_measure_column   = "AggregatedValue"
      operator                = "LessThan"
      threshold               = var.expressroute_availability_threshold //default 80%
      auto_mitigation_enabled = true
    },
    ########################################## Firewall Health Below Threshold ###########################################################
    firewall_health_below_threshold = {
      display_name = "Firewall Health is below 90% threshold"
      description  = "Firewall Health is below 90% threshold"
      query        = <<-QUERY
AzureMetrics
| where MetricName == "FirewallHealth"
| summarize AggregatedValue = avg(Average) by bin(TimeGenerated,5m), ResourceId = tolower(ResourceId), ResourceGroup, ResourceName = Resource
QUERY
      severity     = 1
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      time_aggregation_method = "Average"
      window_size             = "15m"
      metric_measure_column   = "AggregatedValue"
      operator                = "LessThan"
      threshold               = 90
      auto_mitigation_enabled = true
    },

    storage_account_availability_below_threshold = {
      display_name = "Storage Account Availability is below 100% threshold"
      description  = "Storage Account Availability is below 100% threshold"
      query        = <<-QUERY
AzureMetrics
| where ResourceProvider == "MICROSOFT.STORAGE"
| where MetricName == "Availability"
| summarize AggregatedValue = avg(Average) by bin(TimeGenerated,5m), ResourceId = tolower(ResourceId), ResourceGroup, ResourceName = Resource

QUERY
      severity     = 1
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      time_aggregation_method = "Average"
      metric_measure_column   = "AggregatedValue"
      operator                = "LessThan"
      threshold               = 100
      auto_mitigation_enabled = false
    },
    ########################################## Key vault Availability Below Threshold ###########################################################key
    keyvault_availability_below_threshold = {
      display_name = "Key vault Availability is below 100% threshold"
      description  = "Key vault Availability is below 100% threshold"
      query        = <<-QUERY
AzureMetrics
| where ResourceProvider == "MICROSOFT.KEYVAULT"
| where MetricName == "Availability"
| summarize AggregatedValue = avg(Average) by bin(TimeGenerated,5m), ResourceId = tolower(ResourceId), ResourceGroup, ResourceName = Resource

QUERY
      severity     = 1
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      time_aggregation_method = "Average"
      metric_measure_column   = "AggregatedValue"
      operator                = "LessThan"
      threshold               = 1 #key vault availability is reported as decimal, so 100% is 1, 99% is 0.99, etc.
      auto_mitigation_enabled = false
    },
    ########################################## Load Balancer Availability Below Threshold ###########################################################key
    loadbalancer_availability_below_threshold = {
      display_name = "Load Balancer Availability is below 90 % threshold"
      description  = "Load Balancer Availability is below 90 % threshold"
      query        = <<-QUERY
AzureMetrics
| where ResourceProvider == "MICROSOFT.NETWORK"
| where MetricName == "DipAvailability"
| summarize AggregatedValue = avg(Average) by bin(TimeGenerated,5m), ResourceId = tolower(ResourceId), ResourceGroup, ResourceName = Resource

QUERY
      severity     = 1
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      time_aggregation_method = "Average"
      metric_measure_column   = "AggregatedValue"
      operator                = "LessThan"
      threshold               = 90
      auto_mitigation_enabled = false
    },

    ########################################## Public IP is under DDoS attack ###########################################################key
    vnet_pip_is_under_ddos_attack = {
      display_name = "VNET / Public IP is under DDoS attack"
      description  = "VNET / Public IP is under DDoS attack"
      query        = <<-QUERY
      AzureMetrics
      | where MetricName == "IfUnderDDoSAttack"
      | summarize AggregatedValue = max(Maximum) by bin(TimeGenerated, 5m), ResourceId = tolower(ResourceId), ResourceGroup, ResourceName = Resource
      QUERY
      severity     = 1
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      time_aggregation_method = "Maximum"
      metric_measure_column   = "AggregatedValue"
      operator                = "GreaterThan"
      threshold               = 0
      auto_mitigation_enabled = false
    },

    ########################################## App service health check below threshold ###########################################################
    app_service_health_check_below_threshold = {
      display_name = "App service health check is below threshold"
      description  = "App service health check is below threshold"
      query        = <<-QUERY
     AzureMetrics
| where ResourceProvider == "MICROSOFT.WEB"
| where MetricName == "HealthCheckStatus"
| summarize AggregatedValue = avg(Average) by bin(TimeGenerated, 5m), ResourceId = tolower(ResourceId), ResourceGroup, ResourceName = Resource

QUERY
      severity     = 1
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      time_aggregation_method = "Average"
      metric_measure_column   = "AggregatedValue"
      operator                = "LessThan"
      threshold               = 100
      auto_mitigation_enabled = false
    },

    ########################################## Sql database availability below threshold ###########################################################
    sql_database_availability_below_threshold = {
      display_name = "SQL Database Availability is below threshold"
      description  = "SQL Database Availability is below 100% threshold"
      query        = <<-QUERY
AzureMetrics
| where ResourceProvider == "MICROSOFT.SQL"
| where MetricName == "availability"
| summarize AggregatedValue = avg(Average) by bin(TimeGenerated, 5m), ResourceId = tolower(ResourceId), ResourceGroup, ResourceName = Resource
  QUERY
      severity     = 1
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      time_aggregation_method = "Average"
      metric_measure_column   = "AggregatedValue"
      operator                = "LessThan"
      threshold               = 100
      auto_mitigation_enabled = false
    },
    vm_heartbeat_missing = {
      display_name = "VM Heartbeat Missing"
      description  = "VM Heartbeat Missing"
      query        = <<-QUERY
Heartbeat
| summarize TimeGenerated=max(TimeGenerated) by Computer, ResourceId= tolower(_ResourceId), ResourceGroup
| extend Duration = datetime_diff('minute',now(),TimeGenerated), ResourceName = Computer
| summarize AggregatedValue = arg_min(Duration,*) by bin(TimeGenerated,5m), ResourceId
      QUERY
      severity     = 2
      dimensions = [
        {
          name     = "ResourceName"
          operator = "Include"
          values   = ["*"]
        },
        {
          name     = "ResourceGroup"
          operator = "Include"
          values   = ["*"]
        }
      ]
      time_aggregation_method = "Average"
      window_duration         = "PT15M"
      metric_measure_column   = "AggregatedValue"
      operator                = "GreaterThan"
      threshold               = 10 //default 10 minutes of no heartbeat will trigger alert
      auto_mitigation_enabled = true
    }
  }
}
