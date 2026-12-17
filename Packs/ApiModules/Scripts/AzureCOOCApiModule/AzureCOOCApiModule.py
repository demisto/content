import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

from CommonServerUserPython import *  # noqa

from MicrosoftApiModule import *  # noqa: E402
from COOCApiModule import *  # noqa: E402
from requests.exceptions import ConnectionError, Timeout
from enum import Enum
from typing import ClassVar
import datetime as dt
import urllib.parse
from urllib.parse import parse_qs, urlparse

""" CONSTANTS """

BLOB_SERVICE_PREFIX = "blob.core.windows.net"
STORAGE_DATE_FORMAT = "%a, %d %b %Y %H:%M:%S GMT"
API_VERSION = "2022-09-01"
# Azure Storage data-plane (Blob service) REST API version, used for both the x-ms-version
# request header and the SAS token signed version (sv) so the two always stay in sync.
STORAGE_API_VERSION = "2023-11-03"

GRANT_BY_CONNECTION = {
    "Device Code": DEVICE_CODE,
    "Authorization Code": AUTHORIZATION_CODE,
    "Client Credentials": CLIENT_CREDENTIALS,
}
SCOPE_BY_CONNECTION = {
    "Device Code": "https://management.azure.com/user_impersonation offline_access user.read",
    "Authorization Code": "https://management.azure.com/.default",
    "Client Credentials": "https://management.azure.com/.default",
}
DEFAULT_SCOPE = "https://management.azure.com/.default"
DEFAULT_RESOURCE = "https://management.azure.com/"
STORAGE_SCOPE = "https://storage.azure.com/.default"
STORAGE_RESOURCE = "https://storage.azure.com/"
DEFAULT_AZURE_AD_ENDPOINT = "https://login.microsoftonline.com"


# The permissions of the commands that existed before @AzureIntegration.register. Frozen: do not add entries here.
# New commands declare their permissions in @AzureIntegration.register(..., permissions=[...]) instead.
LEGACY_COMMAND_PERMISSIONS: dict[str, list[str]] = {
    "azure-acr-disable-anonymous-pull-quick-action": [
        "Microsoft.ContainerRegistry/registries/read",
        "Microsoft.ContainerRegistry/registries/write",
    ],
    "azure-acr-disable-authentication-as-arm-quick-action": [
        "Microsoft.ContainerRegistry/registries/read",
        "Microsoft.ContainerRegistry/registries/write",
    ],
    "azure-acr-disable-public-private-access-quick-action": [
        "Microsoft.ContainerRegistry/registries/read",
        "Microsoft.ContainerRegistry/registries/write",
    ],
    "azure-acr-update": ["Microsoft.ContainerRegistry/registries/read", "Microsoft.ContainerRegistry/registries/write"],
    "azure-aks-managed-cluster-addon-update": [
        "Microsoft.ContainerService/managedClusters/read",
        "Microsoft.ContainerService/managedClusters/write",
    ],
    "azure-aks-managed-clusters-list": ["Microsoft.ContainerService/managedClusters/read"],
    "azure-application-gateway-waf-policies-list": ["Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/read"],
    "azure-application-gateway-waf-policy-create-or-update": [
        "Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/write"
    ],
    "azure-application-gateway-waf-policy-delete": ["Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/delete"],
    "azure-application-gateway-waf-policy-get": ["Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/read"],
    "azure-appservice-webapp-auth-settings-update": ["Microsoft.Web/sites/config/read", "Microsoft.Web/sites/config/write"],
    "azure-appservice-webapp-auth-settings-update-quick-action": [
        "Microsoft.Web/sites/config/read",
        "Microsoft.Web/sites/config/write",
    ],
    "azure-appservice-webapp-config-disable-remote-debugging-quick-action": [
        "Microsoft.Web/sites/config/read",
        "Microsoft.Web/sites/config/write",
    ],
    "azure-appservice-webapp-config-update": ["Microsoft.Web/sites/config/read", "Microsoft.Web/sites/config/write"],
    "azure-appservice-webapp-config-update-http2-quick-action": [
        "Microsoft.Web/sites/config/read",
        "Microsoft.Web/sites/config/write",
    ],
    "azure-appservice-webapp-config-update-min-tls-version-quick-action": [
        "Microsoft.Web/sites/config/read",
        "Microsoft.Web/sites/config/write",
    ],
    "azure-appservice-webapp-update": ["Microsoft.Web/sites/read", "Microsoft.Web/sites/write"],
    "azure-appservice-webapp-update-quick-action": ["Microsoft.Web/sites/read", "Microsoft.Web/sites/write"],
    "azure-billing-budgets-list": ["Microsoft.Consumption/budgets/read"],
    "azure-billing-forecast-list": ["Microsoft.CostManagement/forecast/read"],
    "azure-billing-usage-list": ["Microsoft.Consumption/usageDetails/read"],
    "azure-compute-disk-update": ["Microsoft.Compute/disks/read", "Microsoft.Compute/disks/write"],
    "azure-compute-disk-update-data-access-ad-quick-action": ["Microsoft.Compute/disks/read", "Microsoft.Compute/disks/write"],
    "azure-compute-vm-create": ["Microsoft.Compute/virtualMachines/write"],
    "azure-compute-vm-delete": [
        "Microsoft.Compute/virtualMachines/deallocate/action",
        "Microsoft.Compute/virtualMachines/delete",
    ],
    "azure-compute-vm-get": ["Microsoft.Compute/virtualMachines/read"],
    "azure-compute-vm-list": ["Microsoft.Compute/virtualMachines/read"],
    "azure-compute-vm-power-off": ["Microsoft.Compute/virtualMachines/poweroff/action", "Microsoft.Compute/virtualMachines/read"],
    "azure-compute-vm-start": ["Microsoft.Compute/virtualMachines/read", "Microsoft.Compute/virtualMachines/start/action"],
    "azure-cosmos-db-disable-key-quick-action": [
        "Microsoft.DocumentDB/databaseAccounts/read",
        "Microsoft.DocumentDB/databaseAccounts/write",
    ],
    "azure-cosmos-db-update": ["Microsoft.DocumentDB/databaseAccounts/read", "Microsoft.DocumentDB/databaseAccounts/write"],
    "azure-cosmosdb-db-account-update": [
        "Microsoft.DocumentDB/databaseAccounts/read",
        "Microsoft.DocumentDB/databaseAccounts/write",
    ],
    "azure-cr-disable-anonymous-pull-quick-action": [
        "Microsoft.ContainerRegistry/registries/read",
        "Microsoft.ContainerRegistry/registries/write",
    ],
    "azure-cr-disable-authentication-as-arm-quick-action": [
        "Microsoft.ContainerRegistry/registries/read",
        "Microsoft.ContainerRegistry/registries/write",
    ],
    "azure-cr-disable-public-private-access-quick-action": [
        "Microsoft.ContainerRegistry/registries/read",
        "Microsoft.ContainerRegistry/registries/write",
    ],
    "azure-cr-registry-update": ["Microsoft.ContainerRegistry/registries/read", "Microsoft.ContainerRegistry/registries/write"],
    "azure-disable-public-n-private-access-vm-disk-quick-action": [
        "Microsoft.Compute/disks/read",
        "Microsoft.Compute/disks/write",
    ],
    "azure-disable-public-private-access-vm-disk-quick-action": ["Microsoft.Compute/disks/read", "Microsoft.Compute/disks/write"],
    "azure-disk-set-data-access-ad-quick-action": ["Microsoft.Compute/disks/read", "Microsoft.Compute/disks/write"],
    "azure-disk-update": ["Microsoft.Compute/disks/read", "Microsoft.Compute/disks/write"],
    "azure-dns-cname-record-set-delete": ["Microsoft.Network/dnszones/CNAME/delete"],
    "azure-dns-cname-record-set-get": ["Microsoft.Network/dnszones/CNAME/read"],
    "azure-dns-zones-list": ["Microsoft.Network/dnszones/read"],
    "azure-firewall-get": ["Microsoft.Network/azureFirewalls/read"],
    "azure-firewall-list": ["Microsoft.Network/azureFirewalls/read"],
    "azure-firewall-network-rule-create": [
        "Microsoft.Network/azureFirewalls/read",
        "Microsoft.Network/azureFirewalls/write",
        "Microsoft.Network/firewallPolicies/join/action",
    ],
    "azure-firewall-network-rule-delete": [
        "Microsoft.Network/azureFirewalls/read",
        "Microsoft.Network/azureFirewalls/write",
        "Microsoft.Network/firewallPolicies/join/action",
    ],
    "azure-firewall-network-rule-update": [
        "Microsoft.Network/azureFirewalls/read",
        "Microsoft.Network/azureFirewalls/write",
        "Microsoft.Network/firewallPolicies/join/action",
    ],
    "azure-firewall-policy-attach": [
        "Microsoft.Network/azureFirewalls/read",
        "Microsoft.Network/azureFirewalls/write",
        "Microsoft.Network/firewallPolicies/join/action",
    ],
    "azure-firewall-policy-detach": [
        "Microsoft.Network/azureFirewalls/read",
        "Microsoft.Network/azureFirewalls/write",
        "Microsoft.Network/firewallPolicies/join/action",
    ],
    "azure-firewall-rule-collection-groups-create": [
        "Microsoft.Network/azureFirewalls/read",
        "Microsoft.Network/azureFirewalls/write",
        "Microsoft.Network/firewallPolicies/join/action",
    ],
    "azure-firewall-rule-collection-groups-delete": [
        "Microsoft.Network/azureFirewalls/read",
        "Microsoft.Network/azureFirewalls/write",
        "Microsoft.Network/firewallPolicies/join/action",
    ],
    "azure-firewall-rule-collection-groups-update": [
        "Microsoft.Network/azureFirewalls/read",
        "Microsoft.Network/azureFirewalls/write",
        "Microsoft.Network/firewallPolicies/join/action",
    ],
    "azure-firewall-rule-get": [
        "Microsoft.Network/azureFirewalls/read",
        "Microsoft.Network/firewallPolicies/ruleCollectionGroups/read",
    ],
    "azure-firewall-rules-list": [
        "Microsoft.Network/azureFirewalls/read",
        "Microsoft.Network/firewallPolicies/ruleCollectionGroups/read",
    ],
    "azure-firewall-service-tags-information-list": ["Microsoft.Network/locations/serviceTagDetails/read"],
    "azure-front-door-policies-list": ["Microsoft.Network/FrontDoorWebApplicationFirewallPolicies/read"],
    "azure-front-door-policy-create-or-update": ["Microsoft.Network/FrontDoorWebApplicationFirewallPolicies/write"],
    "azure-front-door-policy-delete": ["Microsoft.Network/FrontDoorWebApplicationFirewallPolicies/delete"],
    "azure-front-door-policy-get": ["Microsoft.Network/FrontDoorWebApplicationFirewallPolicies/read"],
    "azure-function-app-set-min-tls-version-quick-action": [
        "Microsoft.Web/sites/config/read",
        "Microsoft.Web/sites/config/write",
    ],
    "azure-key-vault-purge-and-soft-delete-enable-quick-action": [
        "Microsoft.KeyVault/vaults/read",
        "Microsoft.KeyVault/vaults/write",
    ],
    "azure-key-vault-update": ["Microsoft.KeyVault/vaults/read", "Microsoft.KeyVault/vaults/write"],
    "azure-keyvault-vault-update": ["Microsoft.KeyVault/vaults/read", "Microsoft.KeyVault/vaults/write"],
    "azure-log-analytics-saved-search-create-update": [
        "Microsoft.OperationalInsights/workspaces/savedSearches/read",
        "Microsoft.OperationalInsights/workspaces/savedSearches/write",
    ],
    "azure-log-analytics-saved-search-delete": ["Microsoft.OperationalInsights/workspaces/savedSearches/delete"],
    "azure-log-analytics-saved-search-get": ["Microsoft.OperationalInsights/workspaces/savedSearches/read"],
    "azure-log-analytics-saved-searches-list": ["Microsoft.OperationalInsights/workspaces/savedSearches/read"],
    "azure-log-analytics-table-delete": ["Microsoft.OperationalInsights/workspaces/tables/delete"],
    "azure-log-analytics-table-get": ["Microsoft.OperationalInsights/workspaces/tables/read"],
    "azure-log-analytics-table-run": [
        "Microsoft.OperationalInsights/workspaces/query/read",
        "Microsoft.OperationalInsights/workspaces/searchJobs/write",
        "Microsoft.OperationalInsights/workspaces/tables/read",
        "Microsoft.OperationalInsights/workspaces/tables/write",
    ],
    "azure-log-analytics-workspaces-list": ["Microsoft.OperationalInsights/workspaces/read"],
    "azure-monitor-log-profile-update": ["Microsoft.Insights/logprofiles/read", "Microsoft.Insights/logprofiles/write"],
    "azure-monitor-log-retention-period-quick-action": [
        "Microsoft.Insights/logprofiles/read",
        "Microsoft.Insights/logprofiles/write",
    ],
    "azure-mysql-flexible-server-param-set": [
        "Microsoft.DBforMySQL/flexibleServers/configurations/read",
        "Microsoft.DBforMySQL/flexibleServers/configurations/write",
    ],
    "azure-mysql-set-secure-transport-quick-action": [
        "Microsoft.DBforMySQL/flexibleServers/configurations/read",
        "Microsoft.DBforMySQL/flexibleServers/configurations/write",
    ],
    "azure-network-disable-storage-account-access-quick-action": [
        "Microsoft.Storage/storageAccounts/read",
        "Microsoft.Storage/storageAccounts/write",
    ],
    "azure-nsg-network-interfaces-list": ["Microsoft.Network/networkInterfaces/read"],
    "azure-nsg-public-ip-addresses-list": ["Microsoft.Network/publicIPAddresses/read"],
    "azure-nsg-resource-group-list": ["Microsoft.Resources/subscriptions/resourceGroups/read"],
    "azure-nsg-security-groups-list": ["Microsoft.Network/networkSecurityGroups/read"],
    "azure-nsg-security-rule-create": [
        "Microsoft.Network/networkSecurityGroups/securityRules/read",
        "Microsoft.Network/networkSecurityGroups/securityRules/write",
    ],
    "azure-nsg-security-rule-delete": ["Microsoft.Network/networkSecurityGroups/securityRules/delete"],
    "azure-nsg-security-rule-delete-quick-action": ["Microsoft.Network/networkSecurityGroups/securityRules/delete"],
    "azure-nsg-security-rule-get": ["Microsoft.Network/networkSecurityGroups/securityRules/read"],
    "azure-nsg-security-rule-update": [
        "Microsoft.Network/networkSecurityGroups/securityRules/read",
        "Microsoft.Network/networkSecurityGroups/securityRules/write",
    ],
    "azure-nsg-security-rules-list": ["Microsoft.Network/networkSecurityGroups/securityRules/read"],
    "azure-policy-assignment-create": [
        "Microsoft.Authorization/policyAssignments/read",
        "Microsoft.Authorization/policyAssignments/write",
    ],
    "azure-policy-assignment-create-quick-action": [
        "Microsoft.Authorization/policyAssignments/read",
        "Microsoft.Authorization/policyAssignments/write",
    ],
    "azure-postgres-config-set": [
        "Microsoft.DBforPostgreSQL/servers/configurations/read",
        "Microsoft.DBforPostgreSQL/servers/configurations/write",
    ],
    "azure-postgres-config-set-checkpoint-logging-quick-action": [
        "Microsoft.DBforPostgreSQL/servers/configurations/read",
        "Microsoft.DBforPostgreSQL/servers/configurations/write",
    ],
    "azure-postgres-config-set-connection-throttling-quick-action": [
        "Microsoft.DBforPostgreSQL/servers/configurations/read",
        "Microsoft.DBforPostgreSQL/servers/configurations/write",
    ],
    "azure-postgres-config-set-disconnection-logging-quick-action": [
        "Microsoft.DBforPostgreSQL/servers/configurations/read",
        "Microsoft.DBforPostgreSQL/servers/configurations/write",
    ],
    "azure-postgres-config-set-log-retention-period-quick-action": [
        "Microsoft.DBforPostgreSQL/servers/configurations/read",
        "Microsoft.DBforPostgreSQL/servers/configurations/write",
    ],
    "azure-postgres-config-set-session-connection-logging-quick-action": [
        "Microsoft.DBforPostgreSQL/servers/configurations/read",
        "Microsoft.DBforPostgreSQL/servers/configurations/write",
    ],
    "azure-postgres-config-set-statement-logging-quick-action": [
        "Microsoft.DBforPostgreSQL/servers/configurations/read",
        "Microsoft.DBforPostgreSQL/servers/configurations/write",
    ],
    "azure-postgres-flexible-server-configuration-update": ["Microsoft.DBforPostgreSQL/flexibleServers/configurations/write"],
    "azure-postgres-flexible-server-set-checkpoint-logging-quick-action": [
        "Microsoft.DBforPostgreSQL/flexibleServers/configurations/write"
    ],
    "azure-postgres-flexible-server-set-connection-throttling-quick-action": [
        "Microsoft.DBforPostgreSQL/flexibleServers/configurations/write"
    ],
    "azure-postgres-flexible-server-set-disconnection-logging-quick-action": [
        "Microsoft.DBforPostgreSQL/flexibleServers/configurations/write"
    ],
    "azure-postgres-flexible-server-set-log-retention-period-quick-action": [
        "Microsoft.DBforPostgreSQL/flexibleServers/configurations/write"
    ],
    "azure-postgres-flexible-server-set-secure-transport-quick-action": [
        "Microsoft.DBforPostgreSQL/flexibleServers/configurations/write"
    ],
    "azure-postgres-flexible-server-set-session-connection-logging-quick-action": [
        "Microsoft.DBforPostgreSQL/flexibleServers/configurations/write"
    ],
    "azure-postgres-flexible-server-set-statement-logging-quick-action": [
        "Microsoft.DBforPostgreSQL/flexibleServers/configurations/write"
    ],
    "azure-postgres-server-update": ["Microsoft.DBforPostgreSQL/servers/read", "Microsoft.DBforPostgreSQL/servers/write"],
    "azure-postgres-server-update-ssl-enforcement-quick-action": [
        "Microsoft.DBforPostgreSQL/servers/read",
        "Microsoft.DBforPostgreSQL/servers/write",
    ],
    "azure-rg-list-operations": ["Microsoft.ResourceGraph/operations/read"],
    "azure-rg-operations-list": ["Microsoft.ResourceGraph/operations/read"],
    "azure-rg-query": ["Microsoft.ResourceGraph/resources/read"],
    "azure-rm-resource-groups-list": ["Microsoft.Resources/subscriptions/resourceGroups/read"],
    "azure-set-function-app-http-version2-0-quick-action": [
        "Microsoft.Web/sites/config/read",
        "Microsoft.Web/sites/config/write",
    ],
    "azure-set-storage-account-https-only-quick-action": [
        "Microsoft.Storage/storageAccounts/read",
        "Microsoft.Storage/storageAccounts/write",
    ],
    "azure-sql-db-threat-policy-update": [
        "Microsoft.Sql/servers/databases/securityAlertPolicies/read",
        "Microsoft.Sql/servers/databases/securityAlertPolicies/write",
    ],
    "azure-sql-db-threat-policy-update-quick-action": [
        "Microsoft.Sql/servers/databases/securityAlertPolicies/read",
        "Microsoft.Sql/servers/databases/securityAlertPolicies/write",
    ],
    "azure-sql-db-transparent-data-encryption-enable-tde-quick-action": [
        "Microsoft.Sql/servers/databases/transparentDataEncryption/read",
        "Microsoft.Sql/servers/databases/transparentDataEncryption/write",
    ],
    "azure-sql-db-transparent-data-encryption-set": [
        "Microsoft.Sql/servers/databases/transparentDataEncryption/read",
        "Microsoft.Sql/servers/databases/transparentDataEncryption/write",
    ],
    "azure-sqldb-audit-policy-create-update": [
        "Microsoft.Sql/servers/databases/auditingSettings/read",
        "Microsoft.Sql/servers/databases/auditingSettings/write",
    ],
    "azure-sqldb-databases-list": ["Microsoft.Sql/servers/databases/read", "Microsoft.Sql/servers/read"],
    "azure-sqldb-firewall-rule-create-update": ["Microsoft.Sql/servers/firewallRules/write"],
    "azure-sqldb-firewall-rule-delete": ["Microsoft.Sql/servers/firewallRules/delete"],
    "azure-sqldb-firewall-rule-replace": ["Microsoft.Sql/servers/firewallRules/write"],
    "azure-sqldb-firewall-rules-list": ["Microsoft.Sql/servers/firewallRules/read"],
    "azure-sqldb-security-alert-policy-create": [
        "Microsoft.Sql/servers/databases/securityAlertPolicies/read",
        "Microsoft.Sql/servers/databases/securityAlertPolicies/write",
    ],
    "azure-sqldb-security-alert-policy-update": [
        "Microsoft.Sql/servers/databases/securityAlertPolicies/read",
        "Microsoft.Sql/servers/databases/securityAlertPolicies/write",
    ],
    "azure-sqldb-server-auditing-settings-list": [
        "Microsoft.Sql/servers/databases/auditingSettings/read",
        "Microsoft.Sql/servers/databases/read",
    ],
    "azure-sqldb-servers-list": ["Microsoft.Sql/servers/read"],
    "azure-storage-account-update": ["Microsoft.Storage/storageAccounts/read", "Microsoft.Storage/storageAccounts/write"],
    "azure-storage-accounts-list": ["Microsoft.Storage/storageAccounts/read"],
    "azure-storage-allow-access-quick-action": [
        "Microsoft.Storage/storageAccounts/read",
        "Microsoft.Storage/storageAccounts/write",
    ],
    "azure-storage-blob-container-update": ["Microsoft.Storage/storageAccounts/blobServices/containers/write"],
    "azure-storage-blob-containers-list": ["Microsoft.Storage/storageAccounts/blobServices/containers/read"],
    "azure-storage-blob-containers-update": ["Microsoft.Storage/storageAccounts/blobServices/containers/write"],
    "azure-storage-blob-create": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write"],
    "azure-storage-blob-delete": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete"],
    "azure-storage-blob-enable-soft-delete-quick-action": [
        "Microsoft.Storage/storageAccounts/blobServices/read",
        "Microsoft.Storage/storageAccounts/blobServices/write",
    ],
    "azure-storage-blob-get": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"],
    "azure-storage-blob-property-get": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"],
    "azure-storage-blob-property-set": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write"],
    "azure-storage-blob-service-properties-get": ["Microsoft.Storage/storageAccounts/blobServices/read"],
    "azure-storage-blob-service-properties-set": [
        "Microsoft.Storage/storageAccounts/blobServices/read",
        "Microsoft.Storage/storageAccounts/blobServices/write",
    ],
    "azure-storage-blob-service-property-get": ["Microsoft.Storage/storageAccounts/blobServices/read"],
    "azure-storage-blob-service-property-set": [
        "Microsoft.Storage/storageAccounts/blobServices/read",
        "Microsoft.Storage/storageAccounts/blobServices/write",
    ],
    "azure-storage-blob-soft-deletion-enable-quick-action": [
        "Microsoft.Storage/storageAccounts/blobServices/read",
        "Microsoft.Storage/storageAccounts/blobServices/write",
    ],
    "azure-storage-blob-tag-get": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/tags/read"],
    "azure-storage-blob-tag-set": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/tags/write"],
    "azure-storage-blob-update": [
        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write",
    ],
    "azure-storage-blobs-list": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"],
    "azure-storage-container-blob-create": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write"],
    "azure-storage-container-blob-get": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"],
    "azure-storage-container-blob-property-get": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"],
    "azure-storage-container-blob-property-set": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write"],
    "azure-storage-container-blob-tag-get": ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/tags/read"],
    "azure-storage-container-blob-tag-set": [
        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/tags/read",
        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/tags/write",
    ],
    "azure-storage-container-create": ["Microsoft.Storage/storageAccounts/blobServices/containers/write"],
    "azure-storage-container-delete": ["Microsoft.Storage/storageAccounts/blobServices/containers/delete"],
    "azure-storage-container-property-get": ["Microsoft.Storage/storageAccounts/blobServices/containers/read"],
    "azure-storage-container-public-access-block": ["Microsoft.Storage/storageAccounts/blobServices/containers/setAcl/action"],
    "azure-storage-containers-list": ["Microsoft.Storage/storageAccounts/blobServices/containers/read"],
    "azure-storage-disable-cross-tenant-replication-quick-action": [
        "Microsoft.Storage/storageAccounts/read",
        "Microsoft.Storage/storageAccounts/write",
    ],
    "azure-storage-disable-storage-account-public-access-quick-action": [
        "Microsoft.Storage/storageAccounts/read",
        "Microsoft.Storage/storageAccounts/write",
    ],
    "azure-storage-fileshare-content-list": [
        "Microsoft.Storage/storageAccounts/fileServices/fileshares/files/read",
        "Microsoft.Storage/storageAccounts/fileServices/readFileBackupSemantics/action",
    ],
    "azure-storage-fileshare-create": ["Microsoft.Storage/storageAccounts/fileServices/shares/write"],
    "azure-storage-fileshare-delete": ["Microsoft.Storage/storageAccounts/fileServices/shares/delete"],
    "azure-storage-fileshare-directory-create": [
        "Microsoft.Storage/storageAccounts/fileServices/fileshares/files/write",
        "Microsoft.Storage/storageAccounts/fileServices/writeFileBackupSemantics/action",
    ],
    "azure-storage-fileshare-directory-delete": [
        "Microsoft.Storage/storageAccounts/fileServices/fileshares/files/delete",
        "Microsoft.Storage/storageAccounts/fileServices/writeFileBackupSemantics/action",
    ],
    "azure-storage-fileshare-file-create": [
        "Microsoft.Storage/storageAccounts/fileServices/fileshares/files/write",
        "Microsoft.Storage/storageAccounts/fileServices/writeFileBackupSemantics/action",
    ],
    "azure-storage-fileshare-file-delete": [
        "Microsoft.Storage/storageAccounts/fileServices/fileshares/files/delete",
        "Microsoft.Storage/storageAccounts/fileServices/writeFileBackupSemantics/action",
    ],
    "azure-storage-fileshare-file-get": [
        "Microsoft.Storage/storageAccounts/fileServices/fileshares/files/read",
        "Microsoft.Storage/storageAccounts/fileServices/readFileBackupSemantics/action",
    ],
    "azure-storage-fileshares-list": ["Microsoft.Storage/storageAccounts/fileServices/shares/read"],
    "azure-storage-table-create": ["Microsoft.Storage/storageAccounts/tableServices/tables/write"],
    "azure-storage-table-delete": ["Microsoft.Storage/storageAccounts/tableServices/tables/delete"],
    "azure-storage-table-entity-delete": ["Microsoft.Storage/storageAccounts/tableServices/tables/entities/delete"],
    "azure-storage-table-entity-insert": ["Microsoft.Storage/storageAccounts/tableServices/tables/entities/write"],
    "azure-storage-table-entity-query": ["Microsoft.Storage/storageAccounts/tableServices/tables/entities/read"],
    "azure-storage-table-entity-replace": ["Microsoft.Storage/storageAccounts/tableServices/tables/entities/write"],
    "azure-storage-table-entity-update": ["Microsoft.Storage/storageAccounts/tableServices/tables/entities/write"],
    "azure-vm-instance-details-get": ["Microsoft.Compute/virtualMachines/read"],
    "azure-vm-instance-power-off": [
        "Microsoft.Compute/virtualMachines/poweroff/action",
        "Microsoft.Compute/virtualMachines/read",
    ],
    "azure-vm-instance-start": ["Microsoft.Compute/virtualMachines/read", "Microsoft.Compute/virtualMachines/start/action"],
    "azure-vm-network-interface-details-get": ["Microsoft.Network/networkInterfaces/read"],
    "azure-vm-public-ip-details-get": ["Microsoft.Network/publicIPAddresses/read"],
    "azure-vn-firewall-policy-create": ["Microsoft.Network/firewallPolicies/read", "Microsoft.Network/firewallPolicies/write"],
    "azure-vn-firewall-policy-delete": ["Microsoft.Network/firewallPolicies/delete"],
    "azure-vn-firewall-policy-get": ["Microsoft.Network/firewallPolicies/read"],
    "azure-vn-firewall-policy-list": ["Microsoft.Network/firewallPolicies/read"],
    "azure-vn-firewall-policy-network-rule-create": [
        "Microsoft.Network/firewallPolicies/ruleCollectionGroups/read",
        "Microsoft.Network/firewallPolicies/ruleCollectionGroups/write",
    ],
    "azure-vn-firewall-policy-network-rule-delete": [
        "Microsoft.Network/firewallPolicies/ruleCollectionGroups/read",
        "Microsoft.Network/firewallPolicies/ruleCollectionGroups/write",
    ],
    "azure-vn-firewall-policy-network-rule-update": [
        "Microsoft.Network/firewallPolicies/ruleCollectionGroups/read",
        "Microsoft.Network/firewallPolicies/ruleCollectionGroups/write",
    ],
    "azure-vn-firewall-policy-rule-collection-groups-create": [
        "Microsoft.Network/firewallPolicies/ruleCollectionGroups/read",
        "Microsoft.Network/firewallPolicies/ruleCollectionGroups/write",
    ],
    "azure-vn-firewall-policy-rule-collection-groups-delete": [
        "Microsoft.Network/firewallPolicies/ruleCollectionGroups/delete",
        "Microsoft.Network/firewallPolicies/ruleCollectionGroups/read",
    ],
    "azure-vn-firewall-policy-rule-collection-groups-list": ["Microsoft.Network/firewallPolicies/ruleCollectionGroups/read"],
    "azure-vn-firewall-policy-rule-collection-groups-update": [
        "Microsoft.Network/firewallPolicies/ruleCollectionGroups/read",
        "Microsoft.Network/firewallPolicies/ruleCollectionGroups/write",
    ],
    "azure-vn-firewall-policy-update": ["Microsoft.Network/firewallPolicies/read", "Microsoft.Network/firewallPolicies/write"],
    "azure-vn-ip-group-create": ["Microsoft.Network/ipGroups/read", "Microsoft.Network/ipGroups/write"],
    "azure-vn-ip-group-delete": ["Microsoft.Network/ipGroups/delete"],
    "azure-vn-ip-group-get": ["Microsoft.Network/ipGroups/read"],
    "azure-vn-ip-group-update": ["Microsoft.Network/ipGroups/read", "Microsoft.Network/ipGroups/write"],
    "azure-vn-ip-groups-list": ["Microsoft.Network/ipGroups/read"],
    "azure-vn-network-interface-create": [
        "Microsoft.Network/networkInterfaces/write",
        "Microsoft.Network/networkSecurityGroups/join/action",
        "Microsoft.Network/virtualNetworks/subnets/join/action",
    ],
    "azure-vn-network-interface-get": ["Microsoft.Network/networkInterfaces/read"],
    "azure-vn-network-interface-update": [
        "Microsoft.Network/loadBalancers/backendAddressPools/join/action",
        "Microsoft.Network/networkInterfaces/read",
        "Microsoft.Network/networkInterfaces/write",
        "Microsoft.Network/networkSecurityGroups/join/action",
        "Microsoft.Network/publicIPAddresses/join/action",
        "Microsoft.Network/virtualNetworks/subnets/join/action",
    ],
    "azure-vn-network-interfaces-list": ["Microsoft.Network/networkInterfaces/read"],
    "azure-vn-public-ip-address-get": ["Microsoft.Network/publicIPAddresses/read"],
    "azure-vn-public-ip-addresses-list": ["Microsoft.Network/publicIPAddresses/read"],
    "azure-vn-security-group-create": ["Microsoft.Network/networkSecurityGroups/write"],
    "azure-vn-security-groups-list": ["Microsoft.Network/networkSecurityGroups/read"],
    "azure-vn-security-rule-create": [
        "Microsoft.Network/networkSecurityGroups/securityRules/read",
        "Microsoft.Network/networkSecurityGroups/securityRules/write",
    ],
    "azure-vn-security-rule-delete": ["Microsoft.Network/networkSecurityGroups/securityRules/delete"],
    "azure-vn-security-rule-get": ["Microsoft.Network/networkSecurityGroups/securityRules/read"],
    "azure-vn-security-rule-update": [
        "Microsoft.Network/networkSecurityGroups/securityRules/read",
        "Microsoft.Network/networkSecurityGroups/securityRules/write",
    ],
    "azure-vn-security-rules-list": ["Microsoft.Network/networkSecurityGroups/securityRules/read"],
    "azure-vn-virtual-networks-list": ["Microsoft.Network/virtualNetworks/read"],
    "azure-webapp-assign-managed-identity-quick-action": ["Microsoft.Web/sites/read", "Microsoft.Web/sites/write"],
    "azure-webapp-auth-update": ["Microsoft.Web/sites/config/read", "Microsoft.Web/sites/config/write"],
    "azure-webapp-auth-update-quick-action": ["Microsoft.Web/sites/config/read", "Microsoft.Web/sites/config/write"],
    "azure-webapp-config-set": ["Microsoft.Web/sites/config/read", "Microsoft.Web/sites/config/write"],
    "azure-webapp-disable-remote-debugging-quick-action": ["Microsoft.Web/sites/config/read", "Microsoft.Web/sites/config/write"],
    "azure-webapp-enable-client-cert-quick-action": ["Microsoft.Web/sites/read", "Microsoft.Web/sites/write"],
    "azure-webapp-set-http2-quick-action": ["Microsoft.Web/sites/config/read", "Microsoft.Web/sites/config/write"],
    "azure-webapp-set-min-tls-version-quick-action": ["Microsoft.Web/sites/config/read", "Microsoft.Web/sites/config/write"],
    "azure-webapp-set-webapp-to-https-only-quick-action": ["Microsoft.Web/sites/read", "Microsoft.Web/sites/write"],
    "azure-webapp-update": ["Microsoft.Web/sites/read", "Microsoft.Web/sites/write"],
    "azure-webapp-update-assign-managed-identity-quick-action": ["Microsoft.Web/sites/read", "Microsoft.Web/sites/write"],
}

# The single permissions store: command name -> the Azure role permissions it needs. It starts with the legacy
# commands, and @AzureIntegration.register adds each new command (see AzureIntegration.add_command_permissions).
COMMAND_PERMISSIONS: dict[str, list[str]] = dict(LEGACY_COMMAND_PERMISSIONS)

PREFIX_URL_AZURE = "https://management.azure.com/subscriptions/"
PREFIX_URL_MS_GRAPH = "https://graph.microsoft.com/v1.0"
PERMISSIONS_VERSION = "2022-04-01"

# Commands decorated with @polling_function. The decorator requires the command arguments to be passed as the
# first positional argument, so AzureIntegration dispatches these commands differently from the regular ones.
POLLING_COMMANDS = {
    "azure-vn-ip-group-create",
    "azure-vn-ip-group-update",
    "azure-firewall-rule-collection-groups-create",
    "azure-firewall-rule-collection-groups-update",
    "azure-firewall-rule-collection-groups-delete",
    "azure-firewall-network-rule-create",
    "azure-firewall-network-rule-update",
    "azure-firewall-network-rule-delete",
    "azure-vn-firewall-policy-rule-collection-groups-create",
    "azure-vn-firewall-policy-rule-collection-groups-update",
    "azure-vn-firewall-policy-rule-collection-groups-delete",
    "azure-vn-firewall-policy-network-rule-create",
    "azure-vn-firewall-policy-network-rule-update",
    "azure-vn-firewall-policy-network-rule-delete",
    "azure-log-analytics-table-run",
}

# The following commands require the storage scope, token and resource (see AzureIntegration.is_storage_command).
STORAGE_SPECIAL_COMMANDS = [
    "azure-storage-blob-property-get",
    "azure-storage-blob-property-set",
    "azure-storage-blob-tag-get",
    "azure-storage-blob-create",
    "azure-storage-blob-get",
    "azure-storage-blob-tag-set",
    "azure-storage-table-create",
    "azure-storage-table-delete",
    "azure-storage-table-entity-insert",
    "azure-storage-table-entity-update",
    "azure-storage-table-entity-replace",
    "azure-storage-table-entity-query",
    "azure-storage-table-entity-delete",
    "azure-storage-blobs-list",
    "azure-storage-blob-update",
    "azure-storage-blob-delete",
    # File share DATA-PLANE commands (file.core.windows.net) require the storage scope/resource.
    # The share-level commands (create/delete/list) use the Microsoft.Storage ARM control plane
    # and therefore stay on the default management scope, so they are intentionally excluded here.
    "azure-storage-fileshare-content-list",
    "azure-storage-fileshare-directory-create",
    "azure-storage-fileshare-directory-delete",
    "azure-storage-fileshare-file-create",
    "azure-storage-fileshare-file-get",
    "azure-storage-fileshare-file-delete",
]

# Auth-helper commands establish or reset authentication and therefore must not require the
# Authorization code, which is only obtained by first running azure-generate-login-url. Requiring
# it here would create a chicken-and-egg block on the command whose purpose is to produce the code.
AUTH_HELPER_COMMANDS = {
    "azure-generate-login-url",
    "azure-auth-start",
    "azure-auth-complete",
    "azure-auth-reset",
    "azure-auth-test",
}


class TokenScope:
    STORAGE = "STORAGE"
    GRAPH = "GRAPH"
    NETWORK = "NETWORK"
    COMPUTE = "COMPUTE"
    VAULT = "VAULT"
    CONTAINER_REGISTRY = "CONTAINER_REGISTRY"
    DATABASE = "DATABASE"
    COSMOS = "COSMOS"
    DATA_LAKE_1 = "DATA_LAKE_1"
    DATA_LAKE_2 = "DATA_LAKE_2"
    SIGNALR = "SIGNALR"
    EVENT_HUBS = "EVENT_HUBS"
    SERVICE_BUS = "SERVICE_BUS"
    MONITOR = "MONITOR"
    DIGITAL_TWINS = "DIGITAL_TWINS"
    COGNITIVE_SERVICES = "COGNITIVE_SERVICES"
    SYNAPSE_ANALYTICS = "SYNAPSE_ANALYTICS"
    ML = "ML"
    NONE = "NONE"
    DEFAULT = "DEFAULT"
    SEARCH = "SEARCH"
    WORKSPACE_MEMBERSHIP = "WORKSPACE_MEMBERSHIP"
    WORKSPACE_GROUP = "WORKSPACE_GROUP"
    WORKSPACE_USER = "WORKSPACE_USER"
    WORKSPACE_DOMAIN = "WORKSPACE_DOMAIN"
    WORKSPACE_CUSTOMER = "WORKSPACE_CUSTOMER"


class AzureServices(str, Enum):
    """Azure services. ``AzureIntegration._resolve_service`` maps a command to its service, and
    ``AzureIntegration.service_client_classes`` maps a service to its client class."""

    STORAGE = "storage"
    NETWORK = "network"
    COMPUTE = "compute"
    SQL = "sql"
    POSTGRES = "postgres"
    MYSQL = "mysql"
    APP_SERVICE = "appservice"
    KEY_VAULT = "keyvault"
    CONTAINER_REGISTRY = "containerregistry"
    AKS = "aks"
    COSMOS_DB = "cosmosdb"
    MONITOR = "monitor"
    LOG_ANALYTICS = "loganalytics"
    POLICY = "policy"
    BILLING = "billing"
    RESOURCE_MANAGER = "resourcemanager"


# The second word of the command name (azure-<prefix>-...) -> its service.
SERVICE_PREFIX_MAP: dict[str, AzureServices] = {
    "storage": AzureServices.STORAGE,
    "vn": AzureServices.NETWORK,
    "nsg": AzureServices.NETWORK,
    "firewall": AzureServices.NETWORK,
    "network": AzureServices.NETWORK,
    "application": AzureServices.NETWORK,  # azure-application-gateway-waf-...
    "front": AzureServices.NETWORK,  # azure-front-door-...
    "dns": AzureServices.NETWORK,
    "compute": AzureServices.COMPUTE,
    "vm": AzureServices.COMPUTE,
    "disk": AzureServices.COMPUTE,
    "sql": AzureServices.SQL,
    "sqldb": AzureServices.SQL,
    "postgres": AzureServices.POSTGRES,
    "mysql": AzureServices.MYSQL,
    "appservice": AzureServices.APP_SERVICE,
    "webapp": AzureServices.APP_SERVICE,
    "function": AzureServices.APP_SERVICE,
    "key": AzureServices.KEY_VAULT,
    "keyvault": AzureServices.KEY_VAULT,
    "acr": AzureServices.CONTAINER_REGISTRY,
    "cr": AzureServices.CONTAINER_REGISTRY,
    "aks": AzureServices.AKS,
    "cosmos": AzureServices.COSMOS_DB,
    "cosmosdb": AzureServices.COSMOS_DB,
    "monitor": AzureServices.MONITOR,
    "log": AzureServices.LOG_ANALYTICS,
    "policy": AzureServices.POLICY,
    "billing": AzureServices.BILLING,
    "rg": AzureServices.RESOURCE_MANAGER,
    "rm": AzureServices.RESOURCE_MANAGER,
}

# Commands whose service can't be derived from the command name. test-module and the auth helper commands
# only validate authentication, so they use the Resource Manager API.
COMMAND_SERVICE_MAP: dict[str, AzureServices] = {
    "test-module": AzureServices.RESOURCE_MANAGER,
    **{command: AzureServices.RESOURCE_MANAGER for command in AUTH_HELPER_COMMANDS},
    "azure-set-function-app-http-version2-0-quick-action": AzureServices.APP_SERVICE,
    "azure-set-storage-account-https-only-quick-action": AzureServices.STORAGE,
    "azure-network-disable-storage-account-access-quick-action": AzureServices.STORAGE,
    "azure-disable-public-private-access-vm-disk-quick-action": AzureServices.COMPUTE,
    "azure-disable-public-n-private-access-vm-disk-quick-action": AzureServices.COMPUTE,
}


""" PERMISSION HELPERS """


def find_missing_permissions(command_name: str, error_msg: str) -> list[str]:
    """
    Find the permissions named in a permission error, using ``COMMAND_PERMISSIONS`` (the single permissions store).

    The permissions of ``command_name`` are checked first. If none of them appear in the error, the permissions of
    all the commands are checked (for example for ``test-module``, which has no entry).

    Args:
        command_name (str): The name of the command that failed.
        error_msg (str): The permission error message.

    Returns:
        list[str]: The permissions named in the error, or ``["N/A"]`` when none is named.
    """
    error_msg = error_msg.lower()
    command_permissions = COMMAND_PERMISSIONS.get(command_name, [])
    all_permissions = dict.fromkeys(permission for permissions in COMMAND_PERMISSIONS.values() for permission in permissions)
    for candidates in (command_permissions, all_permissions):
        found = [permission for permission in candidates if permission.lower() in error_msg]
        if found:
            demisto.debug(f"[Azure] Found missing permissions for {command_name}: {found}")
            return found
    return ["N/A"]


""" CLIENT CLASS """


class AzureBaseClient:
    """Azure HTTP client core: authentication, ``http_request`` and ``handle_azure_error``.

    - **Marketplace path** (Cortex XSOAR / Cortex XSIAM): ``MicrosoftClient`` authenticates with the
      configured ``connection_type``.
    - **Cortex Platform path** (``connector_id`` is set): ``headers`` carry a CTS bearer token and requests go
      through ``BaseClient``.

    Integrations subclass it with their resource request methods (Azure: ``AzureClient``) and set the
    subclass as ``client_class`` on their ``AzureIntegration`` subclass.
    """

    def __init__(
        self,
        app_id: str = "",
        subscription_id: str = "",
        resource_group_name: str = "",
        verify: bool = False,
        proxy: bool = False,
        tenant_id: str | None = None,
        enc_key: str | None = None,
        resource: str | None = None,
        scope: str | None = None,
        headers: dict | None = {},
        connection_type: str = "Client Credentials",
        azure_ad_endpoint: str = "https://login.microsoftonline.com",
        auth_code: str | None = None,
        redirect_uri: str | None = None,
        managed_identities_client_id: str | None = None,
        connector_id: str | None = None,
    ):
        self.connection_type = connection_type
        # The Cortex Platform path (a connector ID is present) sends requests with the CTS bearer `headers`
        # through BaseClient. Otherwise MicrosoftClient authenticates with the configured connection type.
        self.connector_id = connector_id
        if not connector_id:
            is_device_code = "Device Code" in connection_type
            # Managed Identities authenticate against the IMDS endpoint, not an AAD token endpoint,
            # so they must not receive a token_retrieval_url.
            is_managed_identities = "Managed Identities" in connection_type
            token_retrieval_url: str | None
            ms_scope: str | None
            ms_resource: str | None
            if is_device_code:
                # Use the configured tenant when available so single-tenant apps get a tenant-scoped
                # authority. Fall back to the "organizations" endpoint only for multi-tenant apps with
                # no configured tenant; otherwise Microsoft returns "No tenant-identifying information
                # found in either the request or implied by any provided credentials".
                tenant_segment = tenant_id or "organizations"
                token_retrieval_url = urllib.parse.urljoin(azure_ad_endpoint, f"{tenant_segment}/oauth2/v2.0/token")
                # Use the per-command resource (management or storage) as the single source of truth,
                # then derive the matching Device Code delegated scope from it (space-delimited form,
                # unlike the `.default` form used by the other flows). This keeps storage-container
                # commands storage-scoped under Device Code auth instead of always management-scoped.
                ms_resource = (resource or DEFAULT_RESOURCE).rstrip("/")
                ms_scope = f"{ms_resource}/user_impersonation offline_access user.read"
            else:
                # Build the token authority from the configured Azure AD endpoint so that Client Credentials
                # and Authorization Code flows target the correct cloud (e.g. US Gov login.microsoftonline.us).
                # Without this, MicrosoftClient falls back to the commercial login.microsoftonline.com authority
                # while the scope/resource point to a national cloud, which Microsoft rejects with
                # "Confidential Client is not supported in Cross Cloud request".
                token_retrieval_url = (
                    None
                    if is_managed_identities
                    else urllib.parse.urljoin(azure_ad_endpoint, f"{tenant_id or ''}/oauth2/v2.0/token")
                )
                ms_scope = scope
                # The Client Credentials and Authorization Code flows use the v2.0 token endpoint, which
                # authorizes via the `.default` scope and rejects the v1.0 `resource` parameter. Sending both
                # results in "invalid_target: The resource parameter provided in the request doesn't match with
                # the requested scopes". Only Device Code (v1.0-style) uses `resource`.
                ms_resource = None
            ms_client_args = assign_params(
                self_deployed=True,
                auth_id=app_id,
                token_retrieval_url=token_retrieval_url,
                grant_type=GRANT_BY_CONNECTION.get(connection_type),
                base_url=f"{PREFIX_URL_AZURE}",
                verify=verify,
                proxy=proxy,
                resource=ms_resource,
                scope=ms_scope,
                azure_ad_endpoint=azure_ad_endpoint,
                tenant_id=tenant_id,
                enc_key=enc_key,
                auth_code=auth_code,
                redirect_uri=redirect_uri,
                managed_identities_client_id=managed_identities_client_id,
                managed_identities_resource_uri=(resource or DEFAULT_RESOURCE).rstrip("/")
                if is_managed_identities
                else (ms_resource or Resources.management_azure),
                command_prefix="azure",
                ok_codes=(200, 201, 202, 204),
            )
            self.ms_client = MicrosoftClient(**ms_client_args)
        else:
            base_client_args = assign_params(
                base_url=f"{PREFIX_URL_AZURE}", verify=os.environ.get("EGRESSPROXY_CA_PATH"), proxy=proxy, headers=headers
            )
            self.base_client = BaseClient(**base_client_args)

        self.subscription_id = subscription_id
        self.resource_group_name = resource_group_name
        self.headers = headers

    def http_request(
        self,
        method: str,
        url_suffix: str | None = None,
        full_url: str | None = None,
        params: dict[str, Any] | None = None,
        resp_type: str = "json",
        json_data: dict | None = None,
        data: dict | bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> requests.Response | dict[str, Any]:
        if not params:
            params = {}
        if not self.headers:
            self.headers = {}
        # A paginated `full_url` (an Azure `nextLink`) already carries its own `api-version` in its query
        # string. Injecting the default here would send the parameter twice, and ARM joins the two values
        # into one invalid version (e.g. "2025-09-01,2022-09-01"), failing the request with InvalidResourceType.
        url_has_api_version = bool(full_url) and "api-version" in parse_qs(urlparse(full_url or "").query)
        if not params.get("api-version") and not url_has_api_version and "x-ms-version" not in self.headers:
            params["api-version"] = API_VERSION

        proxies = {"http": os.environ.get("CRTX_HTTP_PROXY"), "https": os.environ.get("CRTX_HTTP_PROXY")}

        if self.connector_id:
            self.headers |= {"x-caller-id": get_proxydome_token()}
            return self.base_client._http_request(  # type: ignore[misc]
                method=method,
                url_suffix=url_suffix,
                full_url=full_url,
                json_data=json_data,
                params=params,
                resp_type=resp_type,
                headers=self.headers | (headers or {}),
                ok_codes=(200, 201, 202, 204, 206),
                proxies=proxies,
                data=data,
            )

        # self.headers holds headers set on the client (e.g. the storage x-ms-version and x-ms-date headers).
        request_headers = self.headers | (headers or {})
        return self.ms_client.http_request(
            method=method,
            url_suffix=url_suffix,
            full_url=full_url,
            json_data=json_data,
            params=params,
            resp_type=resp_type,
            headers=request_headers or None,
        )

    def handle_azure_error(
        self,
        e: Exception,
        resource_name: str,
        resource_type: str,
        api_function_name: str,
        subscription_id: str = None,
        resource_group_name: str = None,
    ) -> None:
        """
        Standardized error handling for Azure API calls

        Args:
            e: The exception that was raised
            resource_name: Name of the resource that caused the error
            resource_type: Type of the resource (e.g., 'Security Rule', 'Storage Account')
            api_function_name: The client method name. Kept for the existing callers and logging; the missing
                permissions are looked up by the current command name in ``COMMAND_PERMISSIONS``.
            subscription_id: Azure subscription ID (optional, for better error messages)
            resource_group_name: Resource group name (optional, for better error messages)

        Raises:
            ValueError: For 404 (not found) errors
            DemistoException: For permission errors and other API errors
        """
        error_msg = str(e).lower()
        demisto.debug(
            f"[Azure] API error for {subscription_id=} {error_msg=} {resource_type} '{resource_name}': {type(e).__name__}"
        )

        if "404" in error_msg or "not found" in error_msg:
            error_details = f'{resource_type} "{resource_name}"'
            if subscription_id and resource_group_name:
                error_details += f' under subscription ID "{subscription_id}" and resource group "{resource_group_name}"'
            elif subscription_id:
                error_details += f' under subscription ID "{subscription_id}"'
            raise ValueError(f"{error_details} was not found. {str(e)}")

        elif ("403" in error_msg or "forbidden" in error_msg) or ("401" in error_msg or "unauthorized" in error_msg):
            demisto.debug(f"[Azure] Permission error, trying to find the missing permission. {e=}")
            found_permission = find_missing_permissions(demisto.command(), error_msg)

            error_entries = [{"account_id": subscription_id, "message": error_msg, "name": perm} for perm in found_permission]

            demisto.debug(f"[Azure] Calling return_multiple_permissions_error function with {error_entries=}")
            return_multiple_permissions_error(error_entries)

        elif "400" in error_msg or "bad request" in error_msg:
            if "intercepted by proxydome" in error_msg:
                raise DemistoException(f'Request for {resource_type} "{resource_name}" was intercepted by proxydome.')

            raise DemistoException(f'Invalid request for {resource_type} "{resource_name}". {str(e)}')

        else:
            # Re-raise the original exception for any other errors
            raise DemistoException(f'Failed to access {resource_type} "{resource_name}": {str(e)}')

    def storage_container_set_headers(self, custom_headers: dict = {}, api_version: str = STORAGE_API_VERSION):
        """
        Set the headers for the storage container request.
        Args:
            custom_headers (dict, optional): Custom headers to be added to the request.
            api_version (str, optional): The storage data-plane REST API version sent in the x-ms-version header.
                Defaults to STORAGE_API_VERSION.
        """
        request_headers = {
            "x-ms-version": api_version,
            "x-ms-date": dt.datetime.utcnow().strftime(STORAGE_DATE_FORMAT),
        }
        if self.headers:
            self.headers |= request_headers
        else:
            self.headers = request_headers

        if custom_headers:
            self.headers |= custom_headers

        demisto.debug(f"[Azure] Request headers: {self.headers.keys()}")


""" AUTH AND GOV HELPERS """


def switch_to_gov_account() -> None:
    global BLOB_SERVICE_PREFIX
    global SCOPE_BY_CONNECTION
    global DEFAULT_SCOPE
    global DEFAULT_RESOURCE
    global PREFIX_URL_AZURE
    global PREFIX_URL_MS_GRAPH

    BLOB_SERVICE_PREFIX = "blob.core.usgovcloudapi.net"
    SCOPE_BY_CONNECTION = {
        "Device Code": "https://management.usgovcloudapi.net/user_impersonation offline_access user.read",
        "Authorization Code": "https://management.usgovcloudapi.net/.default",
        "Client Credentials": "https://management.usgovcloudapi.net/.default",
    }
    DEFAULT_SCOPE = "https://management.usgovcloudapi.net/.default"
    DEFAULT_RESOURCE = "https://management.usgovcloudapi.net/"
    PREFIX_URL_AZURE = "https://management.usgovcloudapi.net/subscriptions/"
    PREFIX_URL_MS_GRAPH = "https://graph.microsoft.us/v1.0"


""" INTEGRATION CLASS """


class AzureIntegration(CloudIntegration):
    """COOC Azure implementation of ``CloudIntegration``.

    - **Marketplace path** (Cortex XSOAR / Cortex XSIAM): ``MicrosoftClient`` authenticates with the
      configured ``auth_type``.
    - **Cortex Platform path**: fetches a CTS access token for the ``subscription_id`` with the token
      scope of the command.

    Like AWS and GCP, ``get_client()`` returns the service client for the current command. The service is
    resolved from the command name (see ``_resolve_service``), and its client class is taken from
    ``service_client_classes``, falling back to ``client_class``. Integrations subclass ``AzureIntegration``
    and set these to their ``AzureBaseClient`` subclasses with the resource request methods (Azure:
    ``AzureClient`` for all services, until it is split into per-service clients).

    - **Registered commands** (``@AzureIntegration.register``): ``(client, args)``, or ``(args, client)``
      when registered with ``polling=True``.
    - **Existing commands** (``commands_mapping``): ``(client=, params=, args=)``, or
      ``(args, client=, params=)`` for ``POLLING_COMMANDS``.
    - **Auth helper commands** (``AUTH_HELPER_COMMANDS``) are handled by ``execute_auth_command``.

    The Gov endpoints are selected once per execution by ``switch_to_gov_account_if_needed``.
    """

    cloud_type = CloudTypes.AZURE.value
    account_id_arg = "subscription_id"
    uses_proxy_env = True
    polling_commands = frozenset(POLLING_COMMANDS)
    # service -> its client class. Services without an entry use client_class.
    service_client_classes: ClassVar[dict[AzureServices, type[AzureBaseClient]]] = {}
    client_class: ClassVar[type[AzureBaseClient]] = AzureBaseClient

    @classmethod
    def register(
        cls, command_name: str, polling: bool = False, permissions: list[str] | None = None, storage: bool = False
    ) -> Callable:
        """``CloudIntegration.register`` with ``storage``: pass ``storage=True`` for a storage data-plane
        command whose name has no ``storage-container`` (it is added to ``STORAGE_SPECIAL_COMMANDS``).

        Args:
            command_name: The integration command name, as defined in the integration YAML.
            polling: Whether the handler is a polling command that takes ``args`` first.
            permissions: The Azure role permissions the command needs.
            storage: Whether the command uses the storage data-plane scope, token and resource.

        Returns:
            A decorator that registers the handler and returns it unchanged.
        """
        if storage and command_name not in STORAGE_SPECIAL_COMMANDS:
            STORAGE_SPECIAL_COMMANDS.append(command_name)
        return super().register(command_name, polling=polling, permissions=permissions)

    @classmethod
    def add_command_permissions(cls, command_name: str, permissions: list[str]) -> None:
        """Set the permissions of a command in ``COMMAND_PERMISSIONS`` (in place), the single permissions store.

        Called by ``register`` for new commands. The existing commands are loaded from ``LEGACY_COMMAND_PERMISSIONS``.

        Args:
            command_name: The command name.
            permissions: The Azure role permissions the command needs.
        """
        COMMAND_PERMISSIONS[command_name] = list(permissions)

    def __init__(self, command: str, args: dict, params: dict) -> None:
        super().__init__(command, args, params)
        self.azure_ad_endpoint: str = params.get("azure_ad_endpoint") or DEFAULT_AZURE_AD_ENDPOINT

    def get_client(self) -> AzureBaseClient:
        """Build the client for the service of ``self.command``.

        Returns:
            The client of the Azure service resolved from ``self.command``.
        """
        return self.get_service_client(self._resolve_service(self.command))

    def get_service_client(self, service: AzureServices) -> AzureBaseClient:
        """Build the client of ``service`` (``service_client_classes``, falling back to ``client_class``).

        The scope and resource are those of the current command (storage data-plane or management, see
        ``is_storage_command``), since the commands of one service can use both APIs. On the Cortex Platform
        path a CTS token is fetched for the token scope of the command. On the marketplace path the mandatory
        parameters of the configured auth type are validated, and ``MicrosoftClient`` handles authentication.

        Args:
            service: The Azure service to build the client for.

        Returns:
            An instance of ``service_client_classes[service]``, or of ``client_class`` when the service has no own class.

        Raises:
            DemistoException: If the CTS token is missing or mandatory auth parameters are not configured.
        """
        client_scope, token_scopes = self.get_command_and_token_scopes(self.command)
        connection_type = self.params.get("auth_type") or "Client Credentials"
        headers: dict = {}
        # The Cortex Platform (COOC) path is selected when a connector ID is present. There, the CTS
        # token flow (get_cloud_credentials -> demisto._platformAPICall) handles authentication.
        # On Cortex XSOAR / Cortex XSIAM (version < 3.0) there is no connector, so authentication is done
        # by MicrosoftClient using the configured auth_type.
        if self.connector_id:
            if not self.account_id:
                raise DemistoException(
                    "No subscription_id was provided. Please provide a subscription_id either in the instance "
                    "configuration or as a command argument."
                )
            token = self.get_credentials(scopes=token_scopes).get("access_token")
            if not token:
                raise DemistoException("Failed to retrieve AZURE access token - token is missing from credentials")
            headers = self._bearer_headers(token)
            demisto.debug("[Azure] Using CTS.")
        else:
            # Marketplace path: ensure all mandatory parameters for the selected auth type are configured
            # before attempting any API call.
            self.validate_auth_params(self.params, connection_type, self.command)
        client_class = self.service_client_classes.get(service, self.client_class)
        return client_class(
            app_id=self.params.get("app_id", ""),
            subscription_id=self.params.get("subscription_id", ""),
            resource_group_name=self.params.get("resource_group_name", ""),
            verify=not self.params.get("insecure", False),
            proxy=self.params.get("proxy", False),
            tenant_id=self.params.get("tenant_id"),
            enc_key=(self.params.get("credentials") or {}).get("password"),
            resource=self.get_command_resource(self.command),
            scope=client_scope,
            headers=headers,
            connection_type=connection_type,
            azure_ad_endpoint=self.azure_ad_endpoint,
            auth_code=(self.params.get("auth_code", {}) or {}).get("password"),
            redirect_uri=self.params.get("redirect_uri"),
            managed_identities_client_id=get_azure_managed_identities_client_id(self.params),
            connector_id=self.connector_id,
        )

    def is_gov_account(self, account_id: Optional[str] = None) -> bool:
        """Return whether an account of this connector is an Azure US Government cloud account.

        Checks the account's cloud partition via the onboarding API (``iter_accounts``). Account pages are
        fetched only until the account is found. If the accounts cannot be fetched, the error is returned with
        ``return_error`` and the execution ends, so a Gov account never sends its requests to the commercial endpoints.

        Args:
            account_id: The subscription to check. Defaults to ``self.account_id``. When empty, the first
                account of the connector is checked (the account that ``run_health_check`` checks).

        Returns:
            ``True`` if the account's cloud partition is ``"GOV"``. ``False`` otherwise, or if no connector ID
            is available.
        """
        if not self.connector_id:
            return False

        account_id = self.account_id if account_id is None else account_id
        try:
            relevant_account = self._find_account(account_id)
        except Exception as e:
            return_error(f"Failed to fetch the accounts of connector {self.connector_id}: {e}", error=e)

        if not relevant_account:
            demisto.debug(f"[Azure] No account matching {account_id=} was found for {self.connector_id=}.")
            return False

        if account_cloud_partition := relevant_account.get("cloud_partition", ""):
            demisto.debug(f"[Azure] The found {account_cloud_partition=}")
            return account_cloud_partition.upper() == "GOV"

        demisto.debug(f"[Azure] No cloud partition information for account_id: {account_id}, {relevant_account=}.")
        return False

    def switch_to_gov_account_if_needed(self, account_id: Optional[str] = None) -> None:
        """Switch the Azure endpoints to the US Government cloud for Gov accounts.

        - **Cortex Platform path**: the cloud partition of the account (``is_gov_account(account_id)``).
        - **Marketplace path**: a non-commercial ``azure_ad_endpoint`` parameter.

        Args:
            account_id: Passed to ``is_gov_account``. Defaults to ``self.account_id``; empty checks the first
                account of the connector.
        """
        if self.connector_id:
            is_gov = self.is_gov_account(account_id)
        else:
            is_gov = self.azure_ad_endpoint.rstrip("/") != DEFAULT_AZURE_AD_ENDPOINT
        if is_gov:
            demisto.debug(f"[Azure] Gov account ({self.connector_id=}, {self.azure_ad_endpoint=}); switching to Gov account.")
            switch_to_gov_account()

    def run_health_check(self) -> str | CommandResults:
        """Run the COOC health check (Cortex Platform path) against the Gov or commercial endpoints.

        The health check runs on the first account of the connector, so the Gov decision is made for
        that account (``account_id=""``) and not for the ``subscription_id`` parameter.

        Returns:
            ``"ok"`` if the account is healthy, otherwise a ``CommandResults`` with the error details.
        """
        self.switch_to_gov_account_if_needed(account_id="")
        demisto.debug(f"[Azure] Running health check for connector ID: {self.connector_id}")
        return super().run_health_check()

    def health_check(self, credentials: dict, account_id: str, connector_id: str) -> HealthCheckError | None:
        """Test connectivity to Azure for one subscription with pre-fetched CTS credentials.

        Args:
            credentials: CTS credentials for ``account_id``.
            account_id: The Azure subscription ID to check.
            connector_id: The Cortex connector ID.

        Returns:
            ``None`` if successful, otherwise a ``HealthCheckError``.
        """
        if not account_id:
            return HealthCheckError(
                account_id=account_id,
                connector_id=connector_id,
                message="Missing Subscription ID for Azure integration",
                error_type=ErrorType.INTERNAL_ERROR,
            )
        token = credentials.get("access_token")
        if not token:
            return HealthCheckError(
                account_id=account_id,
                connector_id=connector_id,
                message="Failed to authenticate with Azure",
                error_type=ErrorType.CONNECTIVITY_ERROR,
            )
        try:
            demisto.debug("[Azure] Using token-based credentials for health check")
            self._test_connectivity(
                AzureBaseClient(subscription_id=account_id, headers=self._bearer_headers(token), connector_id=connector_id)
            )
        except Exception as e:
            return HealthCheckError(
                account_id=account_id,
                connector_id=connector_id,
                message=f"Failed to connect to Azure: {str(e)}",
                error_type=ErrorType.CONNECTIVITY_ERROR,
            )
        return None

    def test_module(self) -> str:
        """Test connectivity and authentication on the marketplace path (Test button).

        Returns:
            ``"ok"`` if the connection succeeded.

        Raises:
            DemistoException: For the Device Code auth type, which cannot be validated by the Test button.
        """
        self.switch_to_gov_account_if_needed()
        return self._test_connectivity(self.get_client())

    def execute_command(self, commands_mapping: dict) -> Any:
        """Select the Gov endpoints, then run auth helper commands here and all other commands through the base flow.

        Args:
            commands_mapping: Dict mapping existing command names to their handlers.

        Returns:
            The result of the command handler.
        """
        self.switch_to_gov_account_if_needed()
        if self.command in AUTH_HELPER_COMMANDS:
            return self.execute_auth_command()
        return super().execute_command(commands_mapping)

    def execute_mapped_command(self, handler: Callable) -> Any:
        """Call an existing command: ``(args, client=, params=)`` for ``POLLING_COMMANDS``,
        ``(client=, params=, args=)`` otherwise.

        Args:
            handler: The ``commands_mapping`` handler of ``self.command``.

        Returns:
            The result of the handler.
        """
        client = self.get_client()
        if self.is_polling_command():
            # Polling commands are decorated with @polling_function and therefore take args as their first
            # positional argument instead of receiving it as a keyword argument.
            return handler(self.args, client=client, params=self.params)
        return handler(client=client, params=self.params, args=self.args)

    def execute_auth_command(self) -> CommandResults | str:
        """Run a marketplace auth helper command (``AUTH_HELPER_COMMANDS``).

        ``azure-auth-reset`` runs without building a client. The other commands use the ``MicrosoftClient``
        of the client, which exists only on the marketplace path.

        Returns:
            The result of the auth helper command.

        Raises:
            DemistoException: On the Cortex Platform path, where these commands are not applicable.
        """
        if self.command == "azure-auth-reset":
            return reset_auth()

        ms_client = self._get_ms_client(self.get_client())
        if self.command == "azure-generate-login-url":
            return generate_login_url(ms_client, self.azure_ad_endpoint)
        if self.command == "azure-auth-start":
            return CommandResults(readable_output=ms_client.start_auth("!azure-auth-complete"))
        if self.command == "azure-auth-complete":
            ms_client.get_access_token()
            return "Authorization completed successfully."
        # azure-auth-test: if authentication fails, MicrosoftApiModule raises an error.
        ms_client.get_access_token()
        return "Success!"

    # ------------------------------------------------------------------
    # Azure-specific helpers
    # ------------------------------------------------------------------

    def _find_account(self, account_id: str) -> dict:
        """Find a connector account. Stops fetching account pages as soon as the account is found.

        Args:
            account_id: The subscription ID to find. When empty, the first account of the connector is returned.

        Returns:
            The account dict, or ``{}`` if no account matches.
        """
        return next(
            (account for account in self.iter_accounts() if not account_id or account.get("account_id") == account_id),
            {},
        )

    @staticmethod
    def is_storage_command(command: str) -> bool:
        """Check whether ``command`` uses the storage scope, token and resource instead of the management ones.

        Some 'azure-storage-blob' commands (such as azure-storage-blob-service-properties-get) use the management
        API, so only 'storage-container' commands and ``STORAGE_SPECIAL_COMMANDS`` are storage commands.

        Args:
            command: The integration command name.

        Returns:
            ``True`` for storage data-plane commands, otherwise ``False``.
        """
        return "storage-container" in command or command in STORAGE_SPECIAL_COMMANDS

    @staticmethod
    def _resolve_service(command: str) -> AzureServices:
        """Resolve the Azure service for ``command``.

        Uses ``COMMAND_SERVICE_MAP`` first, then maps the second word of ``azure-<prefix>-...`` through
        ``SERVICE_PREFIX_MAP``.

        Args:
            command: The integration command name.

        Returns:
            The Azure service of ``command``.

        Raises:
            NotImplementedError: If no service can be resolved for ``command``.
        """
        if command in COMMAND_SERVICE_MAP:
            return COMMAND_SERVICE_MAP[command]
        prefix = command.split("-")[1] if command.count("-") >= 1 else ""
        if prefix not in SERVICE_PREFIX_MAP:
            raise NotImplementedError(f"Command '{command}' is not implemented: no Azure service is mapped to it.")
        return SERVICE_PREFIX_MAP[prefix]

    @staticmethod
    def get_command_and_token_scopes(command: str) -> tuple[str, list[str]]:
        """Get the client scope and the CTS token scopes of ``command`` (storage or default).

        Args:
            command: The integration command name.

        Returns:
            A ``(client_scope, token_scopes)`` tuple.
        """
        if AzureIntegration.is_storage_command(command):
            return STORAGE_SCOPE, [TokenScope.STORAGE]
        return DEFAULT_SCOPE, [TokenScope.DEFAULT]

    @staticmethod
    def get_command_resource(command: str) -> str:
        """Get the resource of ``command`` (storage or the default management resource).

        Args:
            command: The integration command name.

        Returns:
            The resource URL of the command.
        """
        return STORAGE_RESOURCE if AzureIntegration.is_storage_command(command) else DEFAULT_RESOURCE

    @staticmethod
    def validate_auth_params(params: dict, connection_type: str, command: str = "") -> None:
        """Validate that all mandatory parameters for the selected authentication type are configured.

        This runs only on the Cortex XSOAR / Cortex XSIAM (marketplace) path.

        The mandatory parameters per authentication type are:
            - Client Credentials:     Application ID, Tenant ID, Client Secret, Default Subscription ID
            - Device Code:            Application ID, Default Subscription ID
            - Authorization Code:     Application ID, Application redirect URI, Authorization code,
                                      Default Subscription ID
            - Azure Managed Identities: Azure Managed Identities Client ID, Default Subscription ID

        The Authorization code is not required for auth-helper commands (e.g. azure-generate-login-url),
        since those commands are used to obtain/establish authentication before a code exists.

        Args:
            params: Integration configuration parameters.
            connection_type: The configured authentication type (``auth_type``).
            command: The command being executed, used to skip the Authorization code for auth helper commands.

        Raises:
            DemistoException: If one or more mandatory parameters for the selected auth type are missing.
        """
        app_id = params.get("app_id")
        subscription_id = params.get("subscription_id")
        authorization_code_required: dict[str, Any] = {
            "Application ID": app_id,
            "Application redirect URI": params.get("redirect_uri"),
            "Default Subscription ID": subscription_id,
        }
        # Only demand the Authorization code itself when the caller is an actual data command, not an
        # auth-helper command such as azure-generate-login-url that is run to obtain the code.
        if command not in AUTH_HELPER_COMMANDS:
            authorization_code_required["Authorization code"] = (params.get("auth_code") or {}).get("password")

        required_by_auth_type: dict[str, dict[str, Any]] = {
            "Client Credentials": {
                "Application ID": app_id,
                "Tenant ID": params.get("tenant_id"),
                "Client Secret": (params.get("credentials") or {}).get("password"),
                "Default Subscription ID": subscription_id,
            },
            "Device Code": {
                "Application ID": app_id,
                "Default Subscription ID": subscription_id,
            },
            "Authorization Code": authorization_code_required,
            "Azure Managed Identities": {
                "Azure Managed Identities Client ID": get_azure_managed_identities_client_id(params),
                "Default Subscription ID": subscription_id,
            },
        }

        required_params = required_by_auth_type.get(connection_type, {})
        missing = [display_name for display_name, value in required_params.items() if not value]
        if missing:
            raise DemistoException(
                f"Missing required parameter(s) for the '{connection_type}' authentication type: "
                f"{', '.join(missing)}. Configure these in the integration instance and try again."
            )

    @staticmethod
    def _bearer_headers(token: str) -> dict:
        """Build the request headers for a CTS access token (Cortex Platform path).

        Args:
            token: The CTS access token.

        Returns:
            The ``Authorization``, ``Content-Type`` and ``Accept`` headers.
        """
        return {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json"}

    @staticmethod
    def _get_ms_client(client: AzureBaseClient) -> "MicrosoftClient":
        """Get the ``MicrosoftClient`` of ``client``, used by the marketplace auth helper commands.

        Args:
            client: The Azure client built by ``get_client``.

        Returns:
            The ``MicrosoftClient`` of ``client``.

        Raises:
            DemistoException: On the Cortex Platform path, where authentication is handled by the connector.
        """
        ms_client = getattr(client, "ms_client", None)
        if ms_client is None:
            raise DemistoException(
                "This command is supported only on Cortex XSOAR and Cortex XSIAM. On the Cortex Platform, "
                "authentication is handled automatically and does not require these auth commands."
            )
        return ms_client

    @staticmethod
    def _test_connectivity(client: AzureBaseClient) -> str:
        """Send a lightweight request with ``client`` to validate connectivity and authentication.

        Args:
            client: The Azure client to test.

        Returns:
            ``"ok"`` if the request succeeded.

        Raises:
            DemistoException: For the Device Code auth type, which cannot be validated without the auth commands.
            Exception: If the Azure endpoint cannot be reached, or the request fails.
        """
        if "Device Code" in client.connection_type:
            raise DemistoException(
                "When using the Device Code authentication type, the Test button cannot validate the "
                "connection. Save the instance, run the `!azure-auth-start` and `!azure-auth-complete` "
                "commands to log in, and then run the `!azure-auth-test` command to validate the connection. "
                "For more details, see the Detailed Instructions (?) Help section in the integration configuration."
            )
        try:
            if "Azure Managed Identities" in client.connection_type:
                # The roleAssignments call requires the Microsoft.Authorization/roleAssignments/read
                # permission, which a Managed Identity often lacks even when it can run other commands.
                # Validate the connection with a lightweight resource-groups list call, which only requires
                # the baseline Microsoft.Resources/subscriptions/resourceGroups/read permission.
                client.http_request(
                    method="GET",
                    full_url=f"{PREFIX_URL_AZURE}{client.subscription_id}/resourcegroups",
                    params={"$top": "1"},
                )
            else:
                client.http_request(
                    method="GET",
                    full_url=f"{PREFIX_URL_AZURE}{client.subscription_id}/providers/Microsoft.Authorization/roleAssignments",
                    params={"api-version": PERMISSIONS_VERSION},
                )
        except (ConnectionError, Timeout) as conn_err:
            raise Exception("Connectivity Error: Cannot reach Azure endpoint") from conn_err
        return "ok"
