import ast
import copy
import json
import re
from pathlib import Path
from unittest.mock import MagicMock, patch

import demistomock as demisto
import pytest
import yaml
import Azure
from Azure import (
    AzureClient,
    format_rule,
    update_security_rule_command,
    storage_account_update_command,
    storage_blob_service_properties_set_command,
    create_policy_assignment_command,
    set_postgres_config_command,
    set_webapp_config_command,
    update_webapp_auth_command,
    mysql_flexible_server_param_set_command,
    postgres_flexible_server_configuration_update_command,
    POSTGRES_FLEXIBLE_API_VERSION,
    monitor_log_profile_update_command,
    disk_update_command,
    webapp_update_command,
    acr_update_command,
    update_key_vault_command,
    sql_db_threat_policy_update_command,
    sql_db_tde_set_command,
    aks_clusters_list_command,
    aks_cluster_addon_update_command,
    cosmosdb_update_command,
    remove_member_from_group_command,
    remove_member_from_role,
    postgres_server_update_command,
    extract_azure_resource_info,
    WEBAPP_API_VERSION,
    FLEXIBLE_API_VERSION,
    CommandResults,
    DemistoException,
    API_VERSION,
    NSG_API_VERSION,
    PUBLIC_IP_API_VERSION,
    BLOB_SERVICE_API_VERSION,
    RESOURCE_GROUPS_API_VERSION,
    SCOPE_BY_CONNECTION,
    PREFIX_URL_AZURE,
    storage_container_property_get_command,
    storage_container_create_command,
    storage_container_delete_command,
    storage_container_blob_get_command,
    storage_container_blob_tag_get_command,
    storage_container_blob_property_get_command,
    storage_container_blob_tag_set_command,
    storage_container_blob_property_set_command,
    storage_container_block_public_access_command,
    DEFAULT_RESOURCE,
    DEFAULT_SCOPE,
    TokenScope,
    STORAGE_RESOURCE,
    STORAGE_SCOPE,
    STORAGE_DATE_FORMAT,
    create_set_tags_request_body,
    nsg_security_rules_list_command,
    sql_servers_list_command,
    sql_db_list_command,
    sql_db_server_auditing_settings_list_command,
    sql_db_audit_policy_create_update_command,
    sql_db_threat_policy_create_update_command,
    sql_firewall_rules_list_command,
    sql_firewall_rule_create_update_command,
    sql_firewall_rule_delete_command,
    sql_firewall_rule_replace_command,
)
from MicrosoftApiModule import Resources
from requests import Response
from requests.structures import CaseInsensitiveDict
from COOCApiModule import CloudTypes
from AzureCOOCApiModule import AzureIntegration


def get_azure_client(params: dict, args: dict, command: str) -> AzureClient:
    """Build the Azure client for ``command`` the same way ``main()`` does, via ``AzureIntegration.get_client``.

    ``Azure.AzureClient`` is looked up at call time, so tests can patch it with ``mocker.patch("Azure.AzureClient")``.
    """

    class PatchableAzureIntegration(Azure.AzureCOOCIntegration):
        client_class = Azure.AzureClient

    return PatchableAzureIntegration(command, args, params).get_client()


INTEGRATION_DIR = Path(__file__).parent
YML_PATH = INTEGRATION_DIR / "Azure.yml"
PY_PATH = INTEGRATION_DIR / "Azure.py"


@pytest.fixture
def mock_params():
    return {
        "app_id": "test_app_id",
        "subscription_id": "test_subscription_id",
        "resource_group_name": "test_resource_group",
        "insecure": False,
        "proxy": False,
        "auth_type": "Client Credentials",
        "tenant_id": "test_tenant_id",
        "credentials": {"password": "test_enc_key"},
    }


@pytest.fixture
def client(mocker, mock_params):
    mocker.patch("MicrosoftApiModule.MicrosoftClient.http_request")
    mocker.patch("MicrosoftApiModule.MicrosoftClient.get_access_token")
    return AzureClient(
        app_id=mock_params.get("app_id", ""),
        subscription_id=mock_params.get("subscription_id", ""),
        resource_group_name=mock_params.get("resource_group_name", ""),
        verify=not mock_params.get("insecure", False),
        proxy=mock_params.get("proxy", False),
        tenant_id=mock_params.get("tenant_id"),
        enc_key=mock_params.get("credentials", {}).get("password"),
        headers={},
    )


def util_load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.loads(f.read())


def test_update_security_rule_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update a security rule.
    When: The update_security_rule_command function is called with valid parameters.
    Then: The function should return the updated rule information in the expected format.
    """

    # Prepare mock responses
    rule_response = {
        "name": "test-rule",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-sg/"
        "securityRules/test-rule",
        "properties": {
            "protocol": "Tcp",
            "sourcePortRange": "*",
            "destinationPortRange": "443",
            "sourceAddressPrefix": "Internet",
            "destinationAddressPrefix": "10.0.0.0/24",
            "access": "Allow",
            "priority": 100,
            "direction": "Inbound",
            "description": "Test rule",
        },
    }

    mocker.patch.object(client, "get_rule", return_value=rule_response)
    mocker.patch.object(client, "create_or_update_rule", return_value=rule_response)
    mocker.patch("Azure.demisto.command", return_value="azure-vn-security-rule-update")

    # Call the function
    args = {
        "security_group_name": "test-sg",
        "security_rule_name": "test-rule",
        "action": "Allow",
        "direction": "Inbound",
        "protocol": "Tcp",
        "source": "Internet",
        "destination": "10.0.0.0/24",
        "destination_ports": "443",
        "priority": "100",
        "description": "Test rule",
        "access": "Allow",
    }

    result = update_security_rule_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == "Azure.VirtualNetworks.SecurityRules"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "test-rule"
    assert result.outputs.get("properties", {}).get("access") == "Allow"


def test_update_security_rule_command_deprecated(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update a security rule using the deprecated command.
    When: The update_security_rule_command function is called with the deprecated command name.
    Then: The function should return the updated rule information with the deprecated prefix.
    """

    # Prepare mock responses
    access = "Allow"
    rule_response = {
        "name": "test-rule",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-sg/"
        "securityRules/test-rule",
        "properties": {
            "protocol": "Tcp",
            "sourcePortRange": "*",
            "destinationPortRange": "443",
            "sourceAddressPrefix": "Internet",
            "destinationAddressPrefix": "10.0.0.0/24",
            "access": access,
            "priority": 100,
            "direction": "Inbound",
            "description": "Test rule",
        },
    }

    mocker.patch.object(client, "get_rule", return_value=rule_response)
    mocker.patch.object(client, "create_or_update_rule", return_value=rule_response)
    mocker.patch("Azure.demisto.command", return_value="azure-nsg-security-rule-update")

    # Call the function
    args = {
        "security_group_name": "test-sg",
        "security_rule_name": "test-rule",
        "action": "Allow",
        "direction": "Inbound",
        "protocol": "Tcp",
        "source": "Internet",
        "destination": "10.0.0.0/24",
        "destination_ports": "443",
        "priority": "100",
        "description": "Test rule",
        "access": access,
    }

    result = update_security_rule_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == "Azure.NSGRule"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "test-rule"
    assert result.outputs.get("access") == access


def test_storage_account_update_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update a storage account.
    When: The storage_account_update_command function is called with valid parameters.
    Then: The function should return the updated storage account information in the expected format.
    """
    # Prepare mock response
    storage_response = {
        "name": "teststorage",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Storage/storageAccounts/teststorage",
        "properties": {
            "networkAcls": {"bypass": "AzureServices", "defaultAction": "Deny"},
            "allowCrossTenantReplication": False,
            "supportsHttpsTrafficOnly": True,
        },
    }

    # Create a mock response object without using MagicMock
    class MockResponse:
        def __init__(self, json_data, text):
            self._json_data = json_data
            self.text = text

        def json(self):
            return self._json_data

    mock_response = MockResponse(storage_response, json.dumps(storage_response))

    mocker.patch.object(client, "storage_account_update_request", return_value=mock_response)

    # Call the function
    args = {
        "account_name": "teststorage",
        "sku": "Standard_LRS",
        "kind": "StorageV2",
        "location": "eastus",
        "network_ruleset_bypass": "AzureServices",
        "network_ruleset_default_action": "Deny",
        "allow_cross_tenant_replication": "false",
        "supports_https_traffic_only": "true",
    }

    result = storage_account_update_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == "Azure.Storage.StorageAccounts"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "teststorage"
    assert result.outputs["properties"]["supportsHttpsTrafficOnly"] is True


def test_storage_blob_service_properties_set_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to set blob service properties.
    When: The storage_blob_service_properties_set_command function is called with valid parameters.
    Then: The function should return the updated blob service properties in the expected format.
    """

    # Prepare mock response
    properties_response = {
        "name": "default",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Storage/storageAccounts/teststorage/blobServices/\
            default",
        "properties": {"deleteRetentionPolicy": {"enabled": True, "days": 7}},
    }

    mocker.patch.object(client, "storage_blob_service_properties_set_request", return_value=properties_response)
    mocker.patch("Azure.demisto.command", return_value="azure-storage-blob-service-properties-set")

    # Call the function
    args = {"account_name": "teststorage", "delete_rentention_policy_enabled": "true", "delete_rentention_policy_days": "7"}

    result = storage_blob_service_properties_set_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == "Azure.StorageAccountBlobServiceProperties"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "default"
    assert result.outputs["properties"]["deleteRetentionPolicy"]["enabled"] is True
    assert result.outputs["properties"]["deleteRetentionPolicy"]["days"] == 7


def test_create_policy_assignment_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to create a policy assignment.
    When: The create_policy_assignment_command function is called with valid parameters.
    Then: The function should return the created policy assignment in the expected format.
    """

    # Prepare mock response
    policy_response = {
        "name": "test-policy",
        "id": "/subscriptions/sub-id/providers/Microsoft.Authorization/policyAssignments/test-policy",
        "properties": {
            "policyDefinitionId": "/providers/Microsoft.Authorization/policyDefinitions/policy-def-id",
            "displayName": "Test Policy",
            "description": "Test policy description",
            "parameters": {},
        },
    }

    mocker.patch.object(client, "create_policy_assignment", return_value=policy_response)

    # Call the function
    args = {
        "name": "test-policy",
        "scope": "sub-id",
        "policy_definition_id": "/providers/Microsoft.Authorization/policyDefinitions/policy-def-id",
        "display_name": "Test Policy",
        "description": "Test policy description",
        "parameters": "{}",
    }

    result = create_policy_assignment_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == "Azure.Policy.PolicyAssignments"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "test-policy"
    assert result.outputs["properties"]["displayName"] == "Test Policy"


def test_set_postgres_config_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to set PostgreSQL configurations.
    When: The set_postgres_config_command function is called with valid parameters.
    Then: The function should return a success message.
    """

    # Prepare mock
    mocker.patch.object(client, "set_postgres_config", return_value=None)

    # Call the function
    args = {"server_name": "test-postgres", "configuration_name": "log_checkpoints", "source": "user-override", "value": "on"}

    result = set_postgres_config_command(client, mock_params, args)

    # Verify results
    assert "Updated the configuration log_checkpoints of the server test-postgres" in result.readable_output


@pytest.mark.parametrize(
    "command, expected_prefix",
    [
        ("azure-webapp-config-set", "Azure.WebAppConfig"),
        ("azure-webapp-set-http2-quick-action", "Azure.WebAppConfig"),
        ("azure-set-function-app-http-version2-0-quick-action", "Azure.WebAppConfig"),
        ("azure-webapp-disable-remote-debugging-quick-action", "Azure.WebAppConfig"),
        ("azure-webapp-set-min-tls-version-quick-action", "Azure.WebAppConfig"),
        ("azure-function-app-set-min-tls-version-quick-action", "Azure.WebAppConfig"),
        ("azure-appservice-webapp-config-update", "Azure.AppService.WebAppConfiguration"),
        ("azure-appservice-webapp-config-update-http2-quick-action", "Azure.AppService.WebAppConfiguration"),
        ("azure-appservice-webapp-config-disable-remote-debugging-quick-action", "Azure.AppService.WebAppConfiguration"),
        ("azure-appservice-webapp-config-update-min-tls-version-quick-action", "Azure.AppService.WebAppConfiguration"),
    ],
)
def test_set_webapp_config_command(mocker, client, mock_params, command, expected_prefix):
    """
    Given: An Azure client and a request to set WebApp configurations.
    When: The set_webapp_config_command function is called with valid parameters.
    Then: The function should return the updated WebApp configurations in the expected format.
    """

    # Prepare mock response
    webapp_response = {
        "name": "test-webapp",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Web/sites/test-webapp",
        "properties": {"http20Enabled": True, "remoteDebuggingEnabled": False, "minTlsVersion": "1.2"},
    }

    mocker.patch.object(client, "set_webapp_config", return_value=webapp_response)
    mocker.patch.object(demisto, "command", return_value=command)

    # Call the function
    args = {"name": "test-webapp", "http20_enabled": "true", "remote_debugging_enabled": "false", "min_tls_version": "1.2"}

    result = set_webapp_config_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == expected_prefix
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "test-webapp"
    assert result.outputs["properties"]["http20Enabled"] is True


@pytest.mark.parametrize(
    "command, expected_prefix",
    [
        ("azure-webapp-auth-update", "Azure.WebAppAuth"),
        ("azure-webapp-auth-update-quick-action", "Azure.WebAppAuth"),
        ("azure-appservice-webapp-auth-settings-update", "Azure.AppService.WebAppAuthSettings"),
        ("azure-appservice-webapp-auth-settings-update-quick-action", "Azure.AppService.WebAppAuthSettings"),
    ],
)
def test_update_webapp_auth_command(mocker, client, mock_params, command, expected_prefix):
    """
    Given: An Azure client and a request to update WebApp authentication settings.
    When: The update_webapp_auth_command function is called with valid parameters.
    Then: The function should return the updated WebApp authentication settings in the expected format.
    """

    # Prepare mock responses
    current_auth = {
        "name": "authsettings",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Web/sites/test-webapp/config/authsettings",
        "properties": {"enabled": False},
    }

    updated_auth = {
        "name": "authsettings",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Web/sites/test-webapp/config/authsettings",
        "properties": {"enabled": True},
    }

    mocker.patch.object(client, "get_webapp_auth", return_value=current_auth)
    mocker.patch.object(client, "update_webapp_auth", return_value=updated_auth)
    mocker.patch.object(demisto, "command", return_value=command)

    # Call the function
    args = {"name": "test-webapp", "enabled": "true"}

    result = update_webapp_auth_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == expected_prefix
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "authsettings"
    assert result.outputs["properties"]["enabled"] is True


def test_mysql_flexible_server_param_set_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to set MySQL flexible server parameters.
    When: The mysql_flexible_server_param_set_command function is called with valid parameters.
    Then: The function should return a success message.
    """

    # Prepare mock
    mocker.patch.object(client, "flexible_server_param_set", return_value=None)

    # Call the function
    args = {
        "server_name": "test-mysql",
        "configuration_name": "require_secure_transport",
        "source": "user-override",
        "value": "ON",
    }

    result = mysql_flexible_server_param_set_command(client, mock_params, args)

    # Verify results
    assert "Updated the configuration require_secure_transport of the server test-mysql" in result.readable_output


def test_monitor_log_profile_update_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update monitor log profile.
    When: The monitor_log_profile_update_command function is called with valid parameters.
    Then: The function should return the updated log profile in the expected format.
    """

    # Prepare mock responses
    current_profile = {
        "name": "test-profile",
        "id": "/subscriptions/sub-id/providers/Microsoft.Insights/logprofiles/test-profile",
        "location": "eastus",
        "properties": {"retentionPolicy": {"enabled": False, "days": 0}},
    }
    updated_profile = {
        "name": "test-profile",
        "id": "/subscriptions/sub-id/providers/Microsoft.Insights/logprofiles/test-profile",
        "location": "westus",
        "properties": {"retentionPolicy": {"enabled": True, "days": 30}},
    }

    mocker.patch.object(client, "get_monitor_log_profile", return_value=current_profile)
    mocker.patch.object(client, "monitor_log_profile_update", return_value=updated_profile)

    # Call the function
    args = {
        "log_profile_name": "test-profile",
        "location": "westus",
        "subscription_id": "sub-id",
        "retention_policy_days": "30",
        "retention_policy_enabled": "true",
    }

    result = monitor_log_profile_update_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == "Azure.Monitor.LogProfiles"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "test-profile"
    assert result.outputs["location"] == "westus"
    assert result.outputs["properties"]["retentionPolicy"]["enabled"] is True
    assert result.outputs["properties"]["retentionPolicy"]["days"] == 30


@pytest.mark.parametrize(
    "command, expected_prefix",
    [
        ("azure-disk-update", "Azure.Disk"),
        ("azure-disk-set-data-access-ad-quick-action", "Azure.Disk"),
        ("azure-disable-public-private-access-vm-disk-quick-action", "Azure.Disk"),
        ("azure-compute-disk-update", "Azure.Compute.Disks"),
        ("azure-disable-public-n-private-access-vm-disk-quick-action", "Azure.Compute.Disks"),
        ("azure-compute-disk-update-data-access-ad-quick-action", "Azure.Compute.Disks"),
    ],
)
def test_disk_update_command(mocker, client, mock_params, command, expected_prefix):
    """
    Given: An Azure client and a request to update disk properties.
    When: The disk_update_command function is called with valid parameters.
    Then: The function should return the updated disk properties in the expected format.
    """

    # Prepare mock response
    disk_response = {
        "name": "test-disk",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Compute/disks/test-disk",
        "properties": {
            "publicNetworkAccess": "Disabled",
            "networkAccessPolicy": "DenyAll",
            "dataAccessAuthMode": "AzureActiveDirectory",
        },
    }

    mocker.patch.object(client, "disk_update", return_value=disk_response)
    mocker.patch.object(demisto, "command", return_value=command)

    # Call the function
    args = {
        "disk_name": "test-disk",
        "public_network_access": "Disabled",
        "network_access_policy": "DenyAll",
        "data_access_auth_mode": "AzureActiveDirectory",
    }

    result = disk_update_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == expected_prefix
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "test-disk"
    assert result.outputs["properties"]["publicNetworkAccess"] == "Disabled"
    assert result.outputs["properties"]["networkAccessPolicy"] == "DenyAll"
    assert result.outputs["properties"]["dataAccessAuthMode"] == "AzureActiveDirectory"


@pytest.mark.parametrize(
    "command, expected_prefix",
    [
        ("azure-webapp-update", "Azure.WebApp"),
        ("azure-webapp-assign-managed-identity-quick-action", "Azure.WebApp"),
        ("azure-webapp-update-assign-managed-identity-quick-action", "Azure.WebApp"),
        ("azure-appservice-webapp-update", "Azure.AppService.WebApp"),
        ("azure-appservice-webapp-update-quick-action", "Azure.AppService.WebApp"),
    ],
)
def test_webapp_update_command(mocker, client, mock_params, command, expected_prefix):
    """
    Given: An Azure client and a request to update webapp properties.
    When: The webapp_update_command function is called with valid parameters.
    Then: The function should return the updated webapp properties in the expected format.
    """

    # Prepare mock response
    webapp_response = {
        "name": "test-webapp",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Web/sites/test-webapp",
        "identity": {"type": "SystemAssigned"},
        "properties": {"httpsOnly": True, "clientCertEnabled": True},
    }

    mocker.patch.object(client, "webapp_update", return_value=webapp_response)
    mocker.patch.object(demisto, "command", return_value=command)

    # Call the function
    args = {"name": "test-webapp", "identity_type": "SystemAssigned", "https_only": "true", "client_cert_enabled": "true"}

    result = webapp_update_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == expected_prefix
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "test-webapp"
    assert result.outputs["identity"]["type"] == "SystemAssigned"
    assert result.outputs["properties"]["httpsOnly"] is True
    assert result.outputs["properties"]["clientCertEnabled"] is True


@pytest.mark.parametrize(
    "command, expected_prefix",
    [
        ("azure-acr-update", "Azure.ACR"),
        ("azure-acr-disable-public-private-access-quick-action", "Azure.ACR"),
        ("azure-acr-disable-authentication-as-arm-quick-action", "Azure.ACR"),
        ("azure-acr-disable-anonymous-pull-quick-action", "Azure.ACR"),
        ("azure-cr-registry-update", "Azure.ContainerRegistry.Registries"),
        ("azure-cr-disable-public-private-access-quick-action", "Azure.ContainerRegistry.Registries"),
        ("azure-cr-disable-anonymous-pull-quick-action", "Azure.ContainerRegistry.Registries"),
        ("azure-cr-disable-authentication-as-arm-quick-action", "Azure.ContainerRegistry.Registries"),
    ],
)
def test_acr_update_command(mocker, client, mock_params, command, expected_prefix):
    """
    Given: An Azure client and a request to update Azure Container Registry properties.
    When: The acr_update_command function is called with valid parameters.
    Then: The function should return the updated ACR properties in the expected format.
    """

    # Prepare mock response
    acr_response = {
        "name": "testregistry",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.ContainerRegistry/registries/testregistry",
        "properties": {
            "publicNetworkAccess": "Disabled",
            "anonymousPullEnabled": False,
            "policies": {"exportPolicy": {"status": "disabled"}, "azureADAuthenticationAsArmPolicy": {"status": "enabled"}},
        },
    }

    mocker.patch.object(client, "acr_update", return_value=acr_response)
    mocker.patch.object(demisto, "command", return_value=command)

    # Call the function
    args = {
        "registry_name": "testregistry",
        "allow_exports": "disabled",
        "public_network_access": "Disabled",
        "anonymous_pull_enabled": "false",
        "authentication_as_arm_policy": "enabled",
    }

    result = acr_update_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == expected_prefix
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "testregistry"
    assert result.outputs["properties"]["publicNetworkAccess"] == "Disabled"
    assert result.outputs["properties"]["anonymousPullEnabled"] is False
    assert result.outputs["properties"]["policies"]["exportPolicy"]["status"] == "disabled"
    assert result.outputs["properties"]["policies"]["azureADAuthenticationAsArmPolicy"]["status"] == "enabled"


def test_postgres_server_update_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update PostgreSQL server properties.
    When: The postgres_server_update_command function is called with valid parameters.
    Then: The function should successfully call the server update method.
    """

    # Prepare mock response
    postgres_response = {
        "name": "test-postgres",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.DBforPostgreSQL/servers/test-postgres",
        "properties": {"sslEnforcement": "Enabled"},
    }

    mocker.patch.object(client, "postgres_server_update", return_value=postgres_response)

    # Call the function
    args = {"server_name": "test-postgres", "ssl_enforcement": "Enabled"}

    # This command doesn't have a return value to test, just ensure it calls the client method
    postgres_server_update_command(client, mock_params, args)

    # Verify the client's method was called with the correct parameters
    client.postgres_server_update.assert_called_once_with(
        mock_params.get("subscription_id"), mock_params.get("resource_group_name"), "test-postgres", "Enabled"
    )


def test_update_key_vault_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update Key Vault properties.
    When: The update_key_vault_command function is called with valid parameters.
    Then: The function should return the updated Key Vault properties in the expected format.
    """

    # Prepare mock response
    keyvault_response = {
        "name": "test-keyvault",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.KeyVault/vaults/test-keyvault",
        "properties": {"enableSoftDelete": True, "enablePurgeProtection": True},
    }

    mocker.patch.object(client, "update_key_vault_request", return_value=keyvault_response)

    # Call the function
    args = {"vault_name": "test-keyvault", "enable_soft_delete": "true", "enable_purge_protection": "true"}

    result = update_key_vault_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == "Azure.KeyVault.Vault"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "test-keyvault"
    assert result.outputs["properties"]["enableSoftDelete"] is True
    assert result.outputs["properties"]["enablePurgeProtection"] is True


def test_update_key_vault_command_deprecated(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update Key Vault properties using the deprecated command.
    When: The update_key_vault_command function is called with the deprecated command name.
    Then: The function should return the updated Key Vault properties with the deprecated prefix.
    """

    # Prepare mock response
    keyvault_response = {
        "name": "test-keyvault",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.KeyVault/vaults/test-keyvault",
        "properties": {"enableSoftDelete": True, "enablePurgeProtection": True},
    }

    mocker.patch.object(client, "update_key_vault_request", return_value=keyvault_response)
    mocker.patch("Azure.demisto.command", return_value="azure-key-vault-update")

    # Call the function
    args = {"vault_name": "test-keyvault", "enable_soft_delete": "true", "enable_purge_protection": "true"}

    result = update_key_vault_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == "Azure.KeyVault"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "test-keyvault"
    assert result.outputs["properties"]["enableSoftDelete"] is True
    assert result.outputs["properties"]["enablePurgeProtection"] is True


def test_sql_db_threat_policy_update_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update SQL database threat policy.
    When: The sql_db_threat_policy_update_command function is called with valid parameters.
    Then: The function should return the updated threat policy in the expected format.
    """

    # Prepare mock responses
    current_policy = {
        "name": "default",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Sql/servers/test-server/databases/test-db/"
        "securityAlertPolicies/default",
        "properties": {"emailAccountAdmins": False},
    }

    updated_policy = {
        "name": "default",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Sql/servers/test-server/databases/test-db/"
        "securityAlertPolicies/default",
        "properties": {"emailAccountAdmins": True},
    }

    mocker.patch.object(client, "sql_db_threat_policy_get", return_value=current_policy)
    mocker.patch.object(client, "sql_db_threat_policy_update", return_value=updated_policy)

    # Call the function
    args = {"server_name": "test-server", "db_name": "test-db", "email_account_admins_enabled": "true"}

    result = sql_db_threat_policy_update_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == "Azure.SqlDB.SecurityAlertPolicies"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "default"
    assert result.outputs["properties"]["emailAccountAdmins"] is True


def test_sql_db_threat_policy_update_command_deprecated(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update SQL database threat policy using the deprecated command.
    When: The sql_db_threat_policy_update_command function is called with the deprecated command name.
    Then: The function should return the updated threat policy with the deprecated prefix.
    """

    # Prepare mock responses
    current_policy = {
        "name": "default",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Sql/servers/test-server/databases/test-db/"
        "securityAlertPolicies/default",
        "properties": {"emailAccountAdmins": False},
    }

    updated_policy = {
        "name": "default",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Sql/servers/test-server/databases/test-db/"
        "securityAlertPolicies/default",
        "properties": {"emailAccountAdmins": True},
    }

    mocker.patch.object(client, "sql_db_threat_policy_get", return_value=current_policy)
    mocker.patch.object(client, "sql_db_threat_policy_update", return_value=updated_policy)
    mocker.patch("Azure.demisto.command", return_value="azure-sql-db-threat-policy-update")

    # Call the function
    args = {"server_name": "test-server", "db_name": "test-db", "email_account_admins_enabled": "true"}

    result = sql_db_threat_policy_update_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == "Azure.SqlDBThreatPolicy"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "default"
    assert result.outputs["properties"]["emailAccountAdmins"] is True


def test_sql_db_threat_policy_update_command_not_found(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update SQL database threat policy for a non-existent database.
    When: The sql_db_threat_policy_update_command function is called with invalid parameters.
    Then: The function should handle the error case properly.
    """

    # Mock a realistic 404 error response
    def mock_get_threat_policy(*args, **kwargs):
        # Simulate what the actual Azure API would return
        raise DemistoException("Resource not found - Database 'test-db' does not exist on server 'test-server'")

    mocker.patch.object(client, "sql_db_threat_policy_get", side_effect=mock_get_threat_policy)

    # Call the function
    args = {"server_name": "test-server", "db_name": "test-db", "email_account_admins_enabled": "true"}

    # Test that the function handles the exception appropriately
    with pytest.raises(DemistoException) as excinfo:
        sql_db_threat_policy_update_command(client, mock_params, args)

    # Verify the error message contains expected information
    assert "test-db" in str(excinfo.value)
    assert "test-server" in str(excinfo.value)


def test_sql_db_tde_set_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to set transparent data encryption for a SQL database.
    When: The sql_db_tde_set_command function is called with valid parameters.
    Then: The function should return a success message.
    """

    # Prepare mock
    mocker.patch.object(client, "sql_db_tde_set", return_value=None)

    # Call the function
    args = {"server_name": "test-server", "db_name": "test-db", "state": "Enabled"}

    result = sql_db_tde_set_command(client, mock_params, args)

    # Verify results
    assert "Updated SQL database test-db of the server test-server" in result.readable_output


def test_sql_servers_list_command(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_servers_list returns a list of servers with a nextLink.
    When: sql_servers_list_command is called without resource_group_name in args or params.
    Then: It returns CommandResults with the servers list, generic title, and the nextLink in outputs.
    """
    raw = {
        "value": [
            {
                "id": "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Sql/servers/integration",
                "name": "integration",
                "location": "eastus",
                "type": "Microsoft.Sql/servers",
                "properties": {"state": "Ready", "version": "12.0"},
            }
        ],
        "nextLink": "https://management.azure.com/next-page-url",
    }
    mocker.patch.object(client, "sql_servers_list", return_value=raw)
    params_no_rg = {k: v for k, v in mock_params.items() if k != "resource_group_name"}

    result = sql_servers_list_command(client=client, params=params_no_rg, args={})

    servers_key = next(k for k in result.outputs if "Servers" in k and "NextLink" not in k)
    assert len(result.outputs[servers_key]) == 1
    assert result.outputs[servers_key][0].get("name") == "integration"
    assert "SQL Servers List" in result.readable_output
    next_link_key = next(k for k in result.outputs if "true" in k)
    assert result.outputs[next_link_key].get("ServersNextToken") == "https://management.azure.com/next-page-url"
    call_kwargs = client.sql_servers_list.call_args[1]
    assert call_kwargs.get("resource_group_name") is None
    assert call_kwargs.get("next_link") is None


def test_sql_servers_list_command_by_resource_group(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_servers_list returns a list of servers.
    When: sql_servers_list_command is called with resource_group_name.
    Then: It passes the resource_group_name to the client and includes it in the table title.
    """
    raw = {"value": [{"id": "/sub/rg/srv", "name": "integration", "properties": {"state": "Ready"}}]}
    mocker.patch.object(client, "sql_servers_list", return_value=raw)

    result = sql_servers_list_command(
        client=client, params=mock_params, args={"resource_group_name": mock_params["resource_group_name"]}
    )

    assert "SQL Servers in resource group" in result.readable_output
    call_kwargs = client.sql_servers_list.call_args[1]
    assert call_kwargs.get("resource_group_name") == mock_params["resource_group_name"]


def test_sql_servers_list_command_empty(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_servers_list returns an empty value list.
    When: sql_servers_list_command is called.
    Then: It returns a no-results readable output with no outputs.
    """
    mocker.patch.object(client, "sql_servers_list", return_value={"value": []})

    result = sql_servers_list_command(client=client, params=mock_params, args={})

    assert "No SQL servers found" in result.readable_output
    assert result.outputs is None


def test_sql_db_list_command(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_db_list returns a list of databases with a nextLink.
    When: sql_db_list_command is called with a server_name.
    Then: It returns CommandResults with the databases list and the nextLink in outputs.
    """
    raw = {
        "value": [
            {
                "id": "/sub/rg/srv/db",
                "name": "integration-db",
                "location": "eastus",
                "type": "Microsoft.Sql/servers/databases",
                "properties": {"status": "Online"},
            }
        ],
        "nextLink": "https://management.azure.com/next-db-page",
    }
    mocker.patch.object(client, "sql_db_list", return_value=raw)

    result = sql_db_list_command(client=client, params=mock_params, args={"server_name": "integration"})

    db_key = next(k for k in result.outputs if "Databases" in k and "NextLink" not in k)
    assert len(result.outputs[db_key]) == 1
    assert result.outputs[db_key][0].get("name") == "integration-db"
    assert "Databases for server integration" in result.readable_output
    next_link_key = next(k for k in result.outputs if "true" in k)
    assert result.outputs[next_link_key].get("DatabasesNextToken") == "https://management.azure.com/next-db-page"


def test_sql_db_list_command_empty(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_db_list returns an empty value list.
    When: sql_db_list_command is called.
    Then: It returns a no-results readable output.
    """
    mocker.patch.object(client, "sql_db_list", return_value={"value": []})

    result = sql_db_list_command(client=client, params=mock_params, args={"server_name": "srv"})

    assert "No databases found" in result.readable_output
    assert not result.outputs


def test_sql_db_audit_policy_list_command(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_db_server_auditing_settings_list returns a list of audit policies with a nextLink.
    When: sql_db_server_auditing_settings_list_command is called with server_name and db_name.
    Then: It returns CommandResults with the audit policies and the nextLink in outputs.
    """
    raw = {
        "value": [
            {
                "id": "/sub/rg/srv/db/auditingSettings/Default",
                "name": "Default",
                "type": "Microsoft.Sql/servers/databases/auditingSettings",
                "properties": {"state": "Enabled", "retentionDays": 0, "isAzureMonitorTargetEnabled": True},
            }
        ],
        "nextLink": "https://management.azure.com/next-audit-page",
    }
    mocker.patch.object(client, "sql_db_server_auditing_settings_list", return_value=raw)

    args = {"server_name": "integration", "db_name": "integration-db"}
    result = sql_db_server_auditing_settings_list_command(client=client, params=mock_params, args=args)

    audit_key = next(k for k in result.outputs if "ServerAuditingSettings" in k and "NextToken" not in k)
    assert len(result.outputs[audit_key]) == 1
    policy = result.outputs[audit_key][0]
    assert policy.get("type") == "Microsoft.Sql/servers/databases/auditingSettings"
    # properties are no longer flattened — they remain nested under 'properties'
    assert policy.get("properties", {}).get("state") == "Enabled"
    assert "Database Audit Settings" in result.readable_output
    next_link_key = next(k for k in result.outputs if "true" in k)
    assert result.outputs[next_link_key].get("ServerAuditingSettingsNextToken") == "https://management.azure.com/next-audit-page"


def test_sql_db_audit_policy_list_command_empty(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_db_server_auditing_settings_list returns an empty value list.
    When: sql_db_server_auditing_settings_list_command is called.
    Then: It returns a no-results readable output.
    """
    mocker.patch.object(client, "sql_db_server_auditing_settings_list", return_value={"value": []})

    result = sql_db_server_auditing_settings_list_command(
        client=client, params=mock_params, args={"server_name": "srv", "db_name": "db"}
    )

    assert "No audit policies found" in result.readable_output
    assert not result.outputs


def test_sql_db_audit_policy_create_update_command(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_db_audit_policy_create_update returns an updated policy.
    When: sql_db_audit_policy_create_update_command is called with state=Enabled.
    Then: It returns CommandResults with the updated policy and the correct outputs prefix.
    """
    raw = {
        "id": "/sub/rg/srv/db/auditingSettings/default",
        "name": "default",
        "type": "Microsoft.Sql/servers/databases/auditingSettings",
        "properties": {"state": "Enabled", "retentionDays": 5, "isAzureMonitorTargetEnabled": True},
    }
    mocker.patch.object(client, "sql_db_audit_policy_create_update", return_value=raw)

    args = {
        "server_name": "integration",
        "db_name": "integration-db",
        "state": "Enabled",
        "retention_days": "5",
        "is_azure_monitor_target_enabled": "true",
    }
    result = sql_db_audit_policy_create_update_command(client=client, params=mock_params, args=args)

    assert result.outputs_prefix == "Azure.SqlDB.ServerAuditingSettings"
    assert result.outputs_key_field == "id"
    assert "Create Or Update Database Auditing Settings" in result.readable_output
    call_kwargs = client.sql_db_audit_policy_create_update.call_args[1]
    assert call_kwargs["state"] == "Enabled"
    assert call_kwargs["server_name"] == "integration"
    assert call_kwargs["db_name"] == "integration-db"
    # Verify casted arguments: retention_days str→int, is_azure_monitor_target_enabled str→bool
    assert call_kwargs["retention_days"] == 5
    assert isinstance(call_kwargs["retention_days"], int)
    assert call_kwargs["is_azure_monitor_target_enabled"] is True
    assert isinstance(call_kwargs["is_azure_monitor_target_enabled"], bool)


def test_sql_db_threat_policy_create_update_command(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_db_threat_policy_update returns an updated policy.
    When: sql_db_threat_policy_create_update_command is called with state=Enabled.
    Then: It returns CommandResults with the updated policy and the correct outputs prefix,
          and the body passed to sql_db_threat_policy_update contains the correct properties.
    """
    raw = {
        "id": "/sub/rg/srv/db/securityAlertPolicies/default",
        "name": "default",
        "type": "Microsoft.Sql/servers/databases/securityAlertPolicies",
        "properties": {"state": "Enabled", "retentionDays": 5, "emailAddresses": ["test1@test.com"]},
    }
    mocker.patch.object(client, "sql_db_threat_policy_update", return_value=raw)

    args = {
        "server_name": "integration",
        "db_name": "integration-db",
        "state": "Enabled",
        "retention_days": "5",
        "email_addresses": "test1@test.com",
        "email_account_admins": "true",
    }
    result = sql_db_threat_policy_create_update_command(client=client, params=mock_params, args=args)

    assert result.outputs_prefix == "Azure.SqlDB.SecurityAlertPolicies"
    assert result.outputs_key_field == "id"
    assert "Create Or Update Database Threat Detection Policies" in result.readable_output
    call_kwargs = client.sql_db_threat_policy_update.call_args[1]
    props = call_kwargs["current"]["properties"]
    assert props["state"] == "Enabled"
    assert props["emailAddresses"] == ["test1@test.com"]
    # Verify casted arguments: retentionDays str→int, emailAccountAdmins str→bool
    assert props["retentionDays"] == 5
    assert isinstance(props["retentionDays"], int)
    assert props["emailAccountAdmins"] is True
    assert isinstance(props["emailAccountAdmins"], bool)


def test_sql_db_threat_policy_create_update_command_none_alerts(mocker, client, mock_params):
    """
    Given: An AzureClient and disabled_alerts set to 'None'.
    When: sql_db_threat_policy_create_update_command is called.
    Then: The disabledAlerts in the body passed to sql_db_threat_policy_update is [''] (empty string sentinel).
    """
    mocker.patch.object(client, "sql_db_threat_policy_update", return_value={"id": "x", "properties": {}})

    args = {"server_name": "srv", "db_name": "db", "state": "Enabled", "disabled_alerts": "None"}
    sql_db_threat_policy_create_update_command(client=client, params=mock_params, args=args)

    call_kwargs = client.sql_db_threat_policy_update.call_args[1]
    assert call_kwargs["current"]["properties"]["disabledAlerts"] == [""]


def test_sql_firewall_rule_list_command(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_firewall_rules_list returns a list of firewall rules with a nextLink.
    When: sql_firewall_rules_list_command is called without a specific rule name.
    Then: It returns CommandResults with all rules and the nextLink in outputs.
    """
    raw = {
        "value": [
            {
                "id": "/sub/rg/srv/fw/AllowAll",
                "name": "AllowAllWindowsAzureIps",
                "type": "Microsoft.Sql/servers/firewallRules",
                "properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "0.0.0.0"},
            },
            {
                "id": "/sub/rg/srv/fw/test-rule",
                "name": "test-rule",
                "type": "Microsoft.Sql/servers/firewallRules",
                "properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "0.0.0.0"},
            },
        ],
        "nextLink": "https://management.azure.com/next-fw-page",
    }
    mocker.patch.object(client, "sql_firewall_rules_list", return_value=raw)

    result = sql_firewall_rules_list_command(client=client, params=mock_params, args={"server_name": "integration"})

    fw_key = next(k for k in result.outputs if "FirewallRule" in k and "NextLink" not in k)
    assert len(result.outputs[fw_key]) == 2
    assert result.outputs[fw_key][0].get("name") == "AllowAllWindowsAzureIps"
    assert "Firewall Rules" in result.readable_output
    next_link_key = next(k for k in result.outputs if "true" in k)
    assert result.outputs[next_link_key].get("FirewallRulesNextToken") == "https://management.azure.com/next-fw-page"
    call_kwargs = client.sql_firewall_rules_list.call_args[1]
    assert call_kwargs.get("firewall_rule_name") is None
    assert call_kwargs.get("next_link") is None


def test_sql_firewall_rule_list_command_single_rule(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_firewall_rules_list returns a single firewall rule object.
    When: sql_firewall_rules_list_command is called with a specific firewall_rule_name.
    Then: It returns CommandResults with exactly one rule (no nextLink in outputs).
    """
    raw = {
        "id": "/sub/rg/srv/fw/test-rule",
        "name": "test-rule",
        "type": "Microsoft.Sql/servers/firewallRules",
        "properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "0.0.0.0"},
    }
    mocker.patch.object(client, "sql_firewall_rules_list", return_value=raw)

    args = {"server_name": "integration", "firewall_rule_name": "test-rule"}
    result = sql_firewall_rules_list_command(client=client, params=mock_params, args=args)

    # Single-rule path: uses outputs_prefix + outputs_key_field; outputs is the single rule dict
    assert result.outputs_prefix == "Azure.SqlDB.FirewallRules"
    assert result.outputs_key_field == "id"
    assert isinstance(result.outputs, dict)
    assert result.outputs.get("name") == "test-rule"
    call_kwargs = client.sql_firewall_rules_list.call_args[1]
    assert call_kwargs.get("firewall_rule_name") == "test-rule"


def test_sql_firewall_rule_list_command_empty(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_firewall_rules_list returns an empty value list.
    When: sql_firewall_rules_list_command is called.
    Then: It returns a no-results readable output.
    """
    mocker.patch.object(client, "sql_firewall_rules_list", return_value={"value": []})

    result = sql_firewall_rules_list_command(client=client, params=mock_params, args={"server_name": "srv"})

    assert "No firewall rules were found" in result.readable_output
    assert not result.outputs


def test_sql_firewall_rule_create_update_command(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_firewall_rule_create_update returns the created rule.
    When: sql_firewall_rule_create_update_command is called with all required args.
    Then: It returns CommandResults with a success message and the rule in outputs.
    """
    raw = {
        "id": "/sub/rg/srv/fw/new-rule",
        "name": "new-rule",
        "type": "Microsoft.Sql/servers/firewallRules",
        "properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "0.0.0.0"},
    }
    mocker.patch.object(client, "sql_firewall_rule_create_update", return_value=raw)

    args = {
        "server_name": "integration",
        "firewall_rule_name": "new-rule",
        "start_ip_address": "0.0.0.0",
        "end_ip_address": "0.0.0.0",
    }
    result = sql_firewall_rule_create_update_command(client=client, params=mock_params, args=args)

    assert "Successfully updated the firewall rule new-rule" in result.readable_output
    assert result.outputs_prefix == "Azure.SqlDB.FirewallRules"
    call_kwargs = client.sql_firewall_rule_create_update.call_args[1]
    assert call_kwargs["firewall_rule_name"] == "new-rule"
    assert call_kwargs["start_ip_address"] == "0.0.0.0"
    assert call_kwargs["end_ip_address"] == "0.0.0.0"


def test_sql_firewall_rule_delete_command(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_firewall_rule_delete succeeds.
    When: sql_firewall_rule_delete_command is called with server_name and firewall_rule_name.
    Then: It returns a success readable output confirming deletion.
    """
    mocker.patch.object(client, "sql_firewall_rule_delete", return_value=None)

    args = {"server_name": "integration", "firewall_rule_name": "test-rule"}
    result = sql_firewall_rule_delete_command(client=client, params=mock_params, args=args)

    assert "The firewall rule test-rule has been successfully deleted" in result.readable_output
    client.sql_firewall_rule_delete.assert_called_once_with(
        server_name="integration",
        subscription_id=mock_params["subscription_id"],
        resource_group_name=mock_params["resource_group_name"],
        firewall_rule_name="test-rule",
    )


def test_sql_firewall_rule_replace_command(mocker, client, mock_params):
    """
    Given: An AzureClient whose sql_firewall_rule_replace returns the updated rules.
    When: sql_firewall_rule_replace_command is called with rule name and IP addresses.
    Then: It returns a success message and the rules in outputs.
    """
    raw = {
        "values": [
            {
                "id": "/sub/rg/srv/fw/replaced-rule",
                "name": "replaced-rule",
                "properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "0.0.0.0"},
            }
        ]
    }
    mocker.patch.object(client, "sql_firewall_rule_replace", return_value=raw)

    args = {
        "server_name": "integration",
        "firewall_rule_name": "replaced-rule",
        "start_ip_address": "0.0.0.0",
        "end_ip_address": "0.0.0.0",
    }
    result = sql_firewall_rule_replace_command(client=client, params=mock_params, args=args)

    assert "Successfully updated the firewall rules" in result.readable_output
    assert result.outputs_prefix == "Azure.SqlDB.FirewallRules"
    call_kwargs = client.sql_firewall_rule_replace.call_args[1]
    assert call_kwargs["firewall_rule_name"] == "replaced-rule"
    assert call_kwargs["start_ip_address"] == "0.0.0.0"
    assert call_kwargs["end_ip_address"] == "0.0.0.0"
    assert call_kwargs["request_body"] is None


def test_sql_firewall_rule_replace_command_with_entry_id(mocker, client, mock_params, tmp_path):
    """
    Given: An AzureClient and an entry_id pointing to a JSON file.
    When: sql_firewall_rule_replace_command is called with entry_id.
    Then: The request body is taken from the file and passed to the client.
    """
    fw_rules_content = json.dumps(
        {"values": [{"name": "test-rule", "properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "0.0.0.0"}}]}
    )
    tmp_file = tmp_path / "fw_rules.json"
    tmp_file.write_text(fw_rules_content, encoding="utf-8")

    raw = {"values": [{"id": "/sub/rg/srv/fw/test-rule", "name": "test-rule"}]}
    mocker.patch.object(client, "sql_firewall_rule_replace", return_value=raw)
    mocker.patch("Azure.demisto.getFilePath", return_value={"path": str(tmp_file)})

    args = {"server_name": "integration", "entry_id": "123456"}
    result = sql_firewall_rule_replace_command(client=client, params=mock_params, args=args)

    assert "Successfully updated the firewall rules" in result.readable_output
    call_kwargs = client.sql_firewall_rule_replace.call_args[1]
    assert call_kwargs["request_body"] is not None
    assert "values" in call_kwargs["request_body"]


@pytest.mark.parametrize(
    "extra_arg",
    [
        {"firewall_rule_name": "replaced-rule"},
        {"start_ip_address": "0.0.0.0"},
        {"end_ip_address": "0.0.0.0"},
    ],
)
def test_sql_firewall_rule_replace_command_entry_id_with_other_args(mocker, client, mock_params, extra_arg):
    """
    Given: An entry_id together with one of firewall_rule_name / start_ip_address / end_ip_address.
    When: sql_firewall_rule_replace_command is called.
    Then: A DemistoException is raised.
    """
    args = {"server_name": "integration", "entry_id": "123456", **extra_arg}
    with pytest.raises(DemistoException) as exc:
        sql_firewall_rule_replace_command(client=client, params=mock_params, args=args)
    assert "When 'entry_id' is provided" in str(exc.value)


def test_sql_firewall_rule_replace_command_missing_required_args(mocker, client, mock_params):
    """
    Given: No entry_id and missing rule arguments.
    When: sql_firewall_rule_replace_command is called.
    Then: A DemistoException is raised.
    """
    args = {"server_name": "integration", "firewall_rule_name": "replaced-rule"}
    with pytest.raises(DemistoException) as exc:
        sql_firewall_rule_replace_command(client=client, params=mock_params, args=args)
    assert "Either 'entry_id' must be provided" in str(exc.value)


def test_sql_firewall_rule_replace_command_invalid_entry_id(mocker, client, mock_params):
    """
    Given: An entry_id that does not exist (getFilePath returns an empty dict).
    When: sql_firewall_rule_replace_command is called with that entry_id.
    Then: A DemistoException is raised with a clear message.
    """
    mocker.patch("Azure.demisto.getFilePath", return_value={})

    args = {"server_name": "integration", "entry_id": "nonexistent@123"}
    with pytest.raises(DemistoException) as exc:
        sql_firewall_rule_replace_command(client=client, params=mock_params, args=args)
    assert "Could not find a file for entry_id" in str(exc.value)


def test_aks_clusters_list_command(mocker, client, mock_params):
    """
    Given: An Azure client whose aks_clusters_list returns a list of managed clusters with a nextLink.
    When: The aks_clusters_list_command function is called.
    Then: The function returns CommandResults with the clusters keyed by id and the next-token nested output.
    """
    from CommonServerPython import CommandResults

    api_response = util_load_json("test_data/aks_clusters_list_response.json")
    api_response["nextLink"] = "mock_next_link"
    mocker.patch.object(client, "aks_clusters_list", return_value=api_response)

    args = {"subscription_id": "mock_subscription_id"}
    result = aks_clusters_list_command(client, mock_params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs["Azure.AKS.ManagedCluster(val.id && val.id == obj.id)"] == api_response.get("value")
    assert result.outputs["Azure.AKS(true)"] == {"ManagedClusterNextToken": "mock_next_link"}


def test_aks_clusters_list_command_pagination(mocker, client, mock_params):
    """
    Given: An Azure client and a next_token argument for pagination.
    When: The aks_clusters_list_command function is called with next_token.
    Then: The next_token is forwarded to the client method.
    """
    api_response = util_load_json("test_data/aks_clusters_list_response.json")
    mock_list = mocker.patch.object(client, "aks_clusters_list", return_value=api_response)

    args = {"subscription_id": "mock_subscription_id", "next_token": "mock_next_link"}
    aks_clusters_list_command(client, mock_params, args)

    assert mock_list.call_args.kwargs["next_token"] == "mock_next_link"


def test_aks_clusters_list_command_no_results(mocker, client, mock_params):
    """
    Given: An Azure client whose aks_clusters_list returns an empty cluster list.
    When: The aks_clusters_list_command function is called.
    Then: The function returns a "no clusters found" readable output and clears the next token in context.
    """
    from CommonServerPython import CommandResults

    mocker.patch.object(client, "aks_clusters_list", return_value={"value": []})

    args = {"subscription_id": "mock_subscription_id"}
    result = aks_clusters_list_command(client, mock_params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs == {"Azure.AKS(true)": {"ManagedClusterNextToken": None}}
    assert result.readable_output == "No AKS managed clusters were found."


def test_aks_clusters_list_command_empty_page_with_next_link(mocker, client, mock_params):
    """
    Given: An Azure client whose aks_clusters_list returns an empty page that still has a nextLink.
    When: The aks_clusters_list_command function is called.
    Then: The next token is surfaced in context so the user can continue paging, despite the empty page.
    """
    mocker.patch.object(client, "aks_clusters_list", return_value={"value": [], "nextLink": "mock_next_link"})

    result = aks_clusters_list_command(client, mock_params, {"subscription_id": "mock_subscription_id"})

    assert result.outputs == {"Azure.AKS(true)": {"ManagedClusterNextToken": "mock_next_link"}}
    assert result.readable_output == "No AKS managed clusters were found."


def test_aks_cluster_addon_update_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update a managed cluster addon with monitoring enabled.
    When: The aks_cluster_addon_update_command function is called with valid snake_case args.
    Then: The client method is invoked with the parsed boolean args and a success message is returned.
    """
    mock_update = mocker.patch.object(client, "aks_cluster_addon_update", return_value=None)

    args = {
        "resource_name": "mock_cluster_name",
        "location": "eastus",
        "monitoring_agent_enabled": "true",
        "subscription_id": "mock_subscription_id",
        "resource_group_name": "mock_resource_group",
    }
    result = aks_cluster_addon_update_command(client, mock_params, args)

    mock_update.assert_called_once()
    call_kwargs = mock_update.call_args.kwargs
    assert call_kwargs["resource_name"] == "mock_cluster_name"
    assert call_kwargs["monitoring_agent_enabled"] is True
    assert call_kwargs["http_application_routing_enabled"] is None
    assert result.readable_output == "The request to update the managed cluster was sent successfully."


def test_aks_cluster_addon_update_command_http_routing(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update a managed cluster with HTTP application routing enabled.
    When: The aks_cluster_addon_update_command function is called with http_application_routing_enabled set.
    Then: The client method is invoked with the parsed boolean and monitoring left as None.
    """
    mock_update = mocker.patch.object(client, "aks_cluster_addon_update", return_value=None)

    args = {
        "resource_name": "mock_cluster_name",
        "location": "eastus",
        "http_application_routing_enabled": "false",
        "subscription_id": "mock_subscription_id",
        "resource_group_name": "mock_resource_group",
    }
    result = aks_cluster_addon_update_command(client, mock_params, args)

    mock_update.assert_called_once()
    call_kwargs = mock_update.call_args.kwargs
    assert call_kwargs["http_application_routing_enabled"] is False
    assert call_kwargs["monitoring_agent_enabled"] is None
    assert call_kwargs["monitoring_resource_name"] is None
    assert result.readable_output == "The request to update the managed cluster was sent successfully."


def test_azure_client_aks_clusters_list(mocker, client):
    """
    Given: An Azure client and a subscription ID.
    When: The aks_clusters_list method is called.
    Then: The function makes a GET call to the managed clusters URL with the AKS api-version.
    """
    mock_response = {"value": [{"id": "mock_cluster_id", "name": "mock_cluster"}]}
    mocker.patch.object(client, "http_request", return_value=mock_response)

    result = client.aks_clusters_list(subscription_id="mock_subscription_id")

    expected_url = f"{PREFIX_URL_AZURE}mock_subscription_id/providers/Microsoft.ContainerService/managedClusters"
    client.http_request.assert_called_once()
    call_args = client.http_request.call_args
    assert call_args[0][0] == "GET"
    assert call_args[1]["full_url"] == expected_url
    assert "api-version" in call_args[1]["params"]
    assert result == mock_response


def test_azure_client_aks_clusters_list_error(mocker, client):
    """
    Given: An Azure client whose http_request raises an error.
    When: The aks_clusters_list method is called.
    Then: The error is routed through handle_azure_error.
    """
    mocker.patch.object(client, "http_request", side_effect=Exception("403 Forbidden"))
    mock_handle = mocker.patch.object(client, "handle_azure_error")

    client.aks_clusters_list(subscription_id="mock_subscription_id")

    mock_handle.assert_called_once()
    assert mock_handle.call_args.kwargs["api_function_name"] == "aks_clusters_list"
    assert mock_handle.call_args.kwargs["subscription_id"] == "mock_subscription_id"


def test_azure_client_aks_cluster_get(mocker, client):
    """
    Given: An Azure client and cluster identifiers.
    When: The aks_cluster_get method is called.
    Then: The function makes a GET call to the managed cluster URL with the AKS api-version.
    """
    mock_response = {"id": "mock_cluster_id", "name": "mock_cluster"}
    mocker.patch.object(client, "http_request", return_value=mock_response)

    result = client.aks_cluster_get(
        subscription_id="mock_subscription_id",
        resource_group_name="mock_resource_group",
        resource_name="mock_cluster",
    )

    expected_url = (
        f"{PREFIX_URL_AZURE}mock_subscription_id/resourceGroups/mock_resource_group"
        "/providers/Microsoft.ContainerService/managedClusters/mock_cluster"
    )
    client.http_request.assert_called_once()
    call_args = client.http_request.call_args
    assert call_args[0][0] == "GET"
    assert call_args[1]["full_url"] == expected_url
    assert "api-version" in call_args[1]["params"]
    assert result == mock_response


def test_azure_client_aks_cluster_get_error(mocker, client):
    """
    Given: An Azure client whose http_request raises an error.
    When: The aks_cluster_get method is called.
    Then: The error is routed through handle_azure_error with the resource details.
    """
    mocker.patch.object(client, "http_request", side_effect=Exception("404 Not Found"))
    mock_handle = mocker.patch.object(client, "handle_azure_error")

    client.aks_cluster_get(
        subscription_id="mock_subscription_id",
        resource_group_name="mock_resource_group",
        resource_name="mock_cluster",
    )

    mock_handle.assert_called_once()
    assert mock_handle.call_args.kwargs["api_function_name"] == "aks_cluster_get"
    assert mock_handle.call_args.kwargs["resource_name"] == "mock_cluster"


def test_azure_client_aks_cluster_addon_update_http_routing(mocker, client):
    """
    Given: An Azure client, an HTTP application routing update, and an existing cluster with other properties.
    When: The aks_cluster_addon_update method is called with http_application_routing_enabled.
    Then: The cluster is fetched first (read-modify-write), the PUT body contains the httpApplicationRouting
          addon profile, and the cluster's existing properties are preserved.
    """
    mocker.patch.object(client, "http_request", return_value={})
    mocker.patch.object(
        client,
        "aks_cluster_get",
        return_value={"properties": {"kubernetesVersion": "1.27.0", "addonProfiles": {"omsagent": {"enabled": True}}}},
    )

    client.aks_cluster_addon_update(
        subscription_id="mock_subscription_id",
        resource_group_name="mock_resource_group",
        resource_name="mock_cluster",
        location="eastus",
        http_application_routing_enabled=True,
    )

    client.aks_cluster_get.assert_called_once_with("mock_subscription_id", "mock_resource_group", "mock_cluster")
    call_args = client.http_request.call_args
    assert call_args[0][0] == "PUT"
    json_data = call_args[1]["json_data"]
    assert json_data["location"] == "eastus"
    # Existing, unmanaged properties must be preserved by the read-modify-write.
    assert json_data["properties"]["kubernetesVersion"] == "1.27.0"
    addon_profiles = json_data["properties"]["addonProfiles"]
    assert addon_profiles["httpApplicationRouting"] == {"enabled": True}
    # The pre-existing omsagent addon must be preserved, not wiped.
    assert addon_profiles["omsagent"] == {"enabled": True}


def test_azure_client_aks_cluster_addon_update_monitoring_with_resource(mocker, client):
    """
    Given: An Azure client and a monitoring update that specifies a monitoring workspace name.
    When: The aks_cluster_addon_update method is called with monitoring_resource_name.
    Then: The cluster is still fetched (read-modify-write) and the omsagent profile is built with the
          constructed Log Analytics workspace resource ID derived from monitoring_resource_name.
    """
    mocker.patch.object(client, "http_request", return_value={})
    mock_get = mocker.patch.object(client, "aks_cluster_get", return_value={"properties": {}})

    client.aks_cluster_addon_update(
        subscription_id="mock_subscription_id",
        resource_group_name="mock_resource_group",
        resource_name="mock_cluster",
        location="eastus",
        monitoring_agent_enabled=True,
        monitoring_resource_name="mock_workspace",
    )

    mock_get.assert_called_once_with("mock_subscription_id", "mock_resource_group", "mock_cluster")
    omsagent = client.http_request.call_args[1]["json_data"]["properties"]["addonProfiles"]["omsagent"]
    assert omsagent["enabled"] is True
    workspace_id = omsagent["config"]["logAnalyticsWorkspaceResourceID"]
    assert "mock_subscription_id" in workspace_id
    assert workspace_id.endswith("mock_workspace")


def test_azure_client_aks_cluster_addon_update_monitoring_without_resource(mocker, client):
    """
    Given: An Azure client and a monitoring update with no workspace name provided.
    When: The aks_cluster_addon_update method is called without monitoring_resource_name.
    Then: The existing workspace resource ID is read from the cluster via aks_cluster_get.
    """
    mocker.patch.object(client, "http_request", return_value={})
    mocker.patch.object(
        client,
        "aks_cluster_get",
        return_value={
            "properties": {
                "addonProfiles": {"omsagent": {"config": {"logAnalyticsWorkspaceResourceID": "mock_existing_workspace_id"}}}
            }
        },
    )

    client.aks_cluster_addon_update(
        subscription_id="mock_subscription_id",
        resource_group_name="mock_resource_group",
        resource_name="mock_cluster",
        location="eastus",
        monitoring_agent_enabled=True,
    )

    client.aks_cluster_get.assert_called_once_with("mock_subscription_id", "mock_resource_group", "mock_cluster")
    omsagent = client.http_request.call_args[1]["json_data"]["properties"]["addonProfiles"]["omsagent"]
    assert omsagent["config"]["logAnalyticsWorkspaceResourceID"] == "mock_existing_workspace_id"


def test_azure_client_aks_cluster_addon_update_error(mocker, client):
    """
    Given: An Azure client whose http_request raises an error.
    When: The aks_cluster_addon_update method is called.
    Then: The error is routed through handle_azure_error.
    """
    mocker.patch.object(client, "http_request", side_effect=Exception("400 Bad Request"))
    mocker.patch.object(client, "aks_cluster_get", return_value={"properties": {}})
    mock_handle = mocker.patch.object(client, "handle_azure_error")

    client.aks_cluster_addon_update(
        subscription_id="mock_subscription_id",
        resource_group_name="mock_resource_group",
        resource_name="mock_cluster",
        location="eastus",
        http_application_routing_enabled=True,
    )

    mock_handle.assert_called_once()
    assert mock_handle.call_args.kwargs["api_function_name"] == "aks_cluster_addon_update"
    assert mock_handle.call_args.kwargs["resource_name"] == "mock_cluster"


def test_azure_client_aks_cluster_addon_update_monitoring_no_existing_workspace(mocker, client):
    """
    Given: An Azure client, a monitoring enable request with no workspace name, and a cluster
           that has no existing Log Analytics workspace configured.
    When: The aks_cluster_addon_update method is called.
    Then: A DemistoException is raised prompting for the monitoring_resource_name argument.
    """
    mocker.patch.object(client, "http_request", return_value={})
    mocker.patch.object(client, "aks_cluster_get", return_value={"properties": {}})

    with pytest.raises(DemistoException, match="no Log Analytics workspace is currently configured"):
        client.aks_cluster_addon_update(
            subscription_id="mock_subscription_id",
            resource_group_name="mock_resource_group",
            resource_name="mock_cluster",
            location="eastus",
            monitoring_agent_enabled=True,
        )


def test_cosmosdb_update_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update Cosmos DB settings.
    When: The cosmosdb_update_command function is called with valid parameters.
    Then: The function should return the updated Cosmos DB settings in the expected format.
    """

    # Prepare mock response
    cosmos_response = {
        "name": "test-cosmos",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.DocumentDB/databaseAccounts/test-cosmos",
        "properties": {"disableKeyBasedMetadataWriteAccess": True},
    }

    mocker.patch.object(client, "cosmos_db_update", return_value=cosmos_response)

    # Call the function
    args = {"account_name": "test-cosmos", "disable_key_based_metadata_write_access": "true"}

    result = cosmosdb_update_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == "Azure.CosmosDB.DBAccounts"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "test-cosmos"
    assert result.outputs["properties"]["disableKeyBasedMetadataWriteAccess"] is True


def test_cosmosdb_update_command_deprecated(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update Cosmos DB settings using the deprecated command.
    When: The cosmosdb_update_command function is called with the deprecated command name.
    Then: The function should return the updated Cosmos DB settings with the deprecated prefix.
    """

    # Prepare mock response
    cosmos_response = {
        "name": "test-cosmos",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.DocumentDB/databaseAccounts/test-cosmos",
        "properties": {"disableKeyBasedMetadataWriteAccess": True},
    }

    mocker.patch.object(client, "cosmos_db_update", return_value=cosmos_response)
    mocker.patch("Azure.demisto.command", return_value="azure-cosmos-db-update")

    # Call the function
    args = {"account_name": "test-cosmos", "disable_key_based_metadata_write_access": "true"}

    result = cosmosdb_update_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == "Azure.CosmosDB"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "test-cosmos"
    assert result.outputs["properties"]["disableKeyBasedMetadataWriteAccess"] is True


def test_storage_account_update_command_empty_response(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update a storage account that returns an empty response.
    When: The storage_account_update_command function is called with valid parameters.
    Then: The function should return a message indicating the account will be created shortly.
    """

    # Prepare mock response with empty text
    class MockResponse:
        def __init__(self, text=""):
            self.text = text

    mock_response = MockResponse("")

    mocker.patch.object(client, "storage_account_update_request", return_value=mock_response)

    # Call the function
    args = {"account_name": "teststorage", "sku": "Standard_LRS", "kind": "StorageV2", "location": "eastus"}

    result = storage_account_update_command(client, mock_params, args)

    # Verify results
    assert isinstance(result, str)
    assert "The request was accepted - the account teststorage will be created shortly" in result


def test_update_security_rule_command_rule_not_found(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update a non-existent security rule.
    When: The update_security_rule_command function is called with invalid parameters.
    Then: The function should handle the error case properly by raising a ValueError.
    """

    # Mock a 404 error response by raising a ValueError with 404 in it
    error_message = 'Rule test-rule under subscription ID "test_subscription_id" and resource group "test_resource_group" was\
        not found.'
    mocker.patch.object(client, "get_rule", side_effect=ValueError(error_message))

    # Call the function and expect it to raise the ValueError
    args = {"security_group_name": "test-sg", "security_rule_name": "test-rule"}

    with pytest.raises(ValueError) as e:
        update_security_rule_command(client, mock_params, args)

    # Verify the error message
    assert error_message in str(e.value)


def test_main_function_success(mocker):
    """
    Given: A command and valid parameters.
    When: The main function is called.
    Then: The appropriate command function should be called and results returned.
    """
    from Azure import main

    # Mock demisto functions
    mocker.patch.object(demisto, "command", return_value="azure-storage-account-update")
    mocker.patch.object(
        demisto,
        "params",
        return_value={
            "app_id": "test_app_id",
            "subscription_id": "test_subscription_id",
            "resource_group_name": "test_resource_group",
            "auth_type": "Client Credentials",
            "tenant_id": "test_tenant_id",
            "credentials": {"password": "test_enc_key"},
        },
    )
    mocker.patch.object(
        demisto,
        "args",
        return_value={"account_name": "teststorage", "sku": "Standard_LRS", "kind": "StorageV2", "location": "eastus"},
    )

    # Marketplace path (no connector)
    mocker.patch("COOCApiModule.get_connector_id", return_value=None)

    # Mock return_results (called by CloudIntegration.run)
    mock_return_results = mocker.patch("COOCApiModule.return_results")

    # Mock the client class that main() builds (AzureCOOCIntegration.client_class)
    mock_client = mocker.Mock()
    mocker.patch.object(Azure.AzureCOOCIntegration, "client_class", return_value=mock_client)

    # Replace the handler in COMMANDS_MAPPING with a mock that returns a CommandResults object
    mock_cmd_result = mocker.Mock()
    mock_storage_account_update = mocker.Mock(return_value=mock_cmd_result)
    mocker.patch.dict(Azure.COMMANDS_MAPPING, {"azure-storage-account-update": mock_storage_account_update})

    # Call main function
    main()

    # Verify that storage_account_update_command was called and results returned
    mock_storage_account_update.assert_called_once()
    mock_return_results.assert_called_once_with(mock_cmd_result)


def test_storage_blob_service_properties_set_command_empty_values(mocker, client, mock_params):
    """
    Given: An Azure client and a request to set blob service properties with empty values.
    When: The storage_blob_service_properties_set_command function is called with minimal parameters.
    Then: The function should make the API call with only the specified parameters.
    """

    # Prepare mock response
    properties_response = {
        "name": "default",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Storage/storageAccounts/teststorage/blobServices/\
            default",
        "properties": {},
    }

    mocker.patch.object(client, "storage_blob_service_properties_set_request", return_value=properties_response)
    mocker.patch("Azure.demisto.command", return_value="azure-storage-blob-service-property-set")

    # Call the function with minimal args
    args = {"account_name": "teststorage"}

    result = storage_blob_service_properties_set_command(client, mock_params, args)

    # Verify results
    assert result.outputs_prefix == "Azure.Storage.BlobServices"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "default"

    # Verify client method was called with None values for optional parameters
    client.storage_blob_service_properties_set_request.assert_called_once_with(
        mock_params.get("subscription_id"), mock_params.get("resource_group_name"), "teststorage", None, None
    )


def test_remove_member_from_role(mocker, client):
    """
    Given: An Azure client and arguments for removing a member from a role.
    When: The remove_member_from_role function is called.
    Then: The function should call the client's remove_member_from_role method and return a success message.
    """
    # Mock arguments
    args = {"role_id": "12345678-1234-1234-1234-123456789012", "user_id": "87654321-4321-4321-4321-210987654321"}

    # Mock the client's remove_member_from_role method
    mocker.patch.object(client, "remove_member_from_role")

    # Call the function
    result = remove_member_from_role(client, args)

    # Verify results
    assert isinstance(result, CommandResults)
    assert f"User ID {args['user_id']} has been removed from role {args['role_id']}" in result.readable_output
    client.remove_member_from_role.assert_called_once_with(args["role_id"], args["user_id"])


def test_remove_member_from_group_command(mocker, client):
    """
    Given: An Azure client and arguments for removing a member from a group.
    When: The remove_member_from_group_command function is called.
    Then: The function should call the client's remove_member_from_group method and return a success message.
    """
    # Mock arguments
    args = {"group_id": "11111111-2222-3333-4444-555555555555", "user_id": "87654321-4321-4321-4321-210987654321"}

    # Mock the client's remove_member_from_group method
    mocker.patch.object(client, "remove_member_from_group")

    # Call the function
    result = remove_member_from_group_command(client, args)

    # Verify results
    assert isinstance(result, CommandResults)
    assert f"User {args['user_id']} was removed from the Group \"{args['group_id']}\" successfully." in result.readable_output
    client.remove_member_from_group.assert_called_once_with(args["group_id"], args["user_id"])


def test_get_azure_client_no_token(mocker, mock_params):
    """
    Given: Platform (connector) path where cloud credentials return no token.
    When: The get_azure_client function is called.
    Then: The function should raise an exception about the missing token.
    """
    # Setup mocks
    args = {"subscription_id": "arg_subscription_id"}
    command = "azure-nsg-security-rule-update"

    mocker.patch("COOCApiModule.get_connector_id", return_value="connector-123")  # Platform path
    mocker.patch("COOCApiModule.get_cloud_credentials", return_value={})  # No token

    # Test without credentials and no token
    params = mock_params.copy()
    params["credentials"] = {}

    # Verify exception is raised
    with pytest.raises(DemistoException) as excinfo:
        get_azure_client(params, args, command)

    assert "Failed to retrieve AZURE access token" in str(excinfo.value)


def test_get_azure_client_marketplace_missing_secret(mocker, mock_params):
    """
    Given: Marketplace path (no connector) with the Client Credentials flow and no Client Secret.
    When: The get_azure_client function is called.
    Then: The function should raise a clear DemistoException about the missing Client Secret.
    """
    args = {"subscription_id": "arg_subscription_id"}
    command = "azure-nsg-security-rule-update"

    mocker.patch("COOCApiModule.get_connector_id", return_value=None)  # Marketplace path

    params = mock_params.copy()
    params["credentials"] = {}
    params["auth_type"] = "Client Credentials"

    with pytest.raises(DemistoException) as excinfo:
        get_azure_client(params, args, command)

    assert "Client Secret" in str(excinfo.value)


def test_get_azure_client_with_stored_credentials(mocker, mock_params):
    """
    Given: Marketplace path with a Client Secret configured (Client Credentials flow).
    When: The get_azure_client function is called.
    Then: The function should return an initialized Azure client using the secret without cloud (CTS) authentication.
    """
    # Setup mocks
    args = {"subscription_id": "arg_subscription_id"}
    command = "azure-nsg-security-rule-update"
    mock_client = mocker.Mock()

    mocker.patch("COOCApiModule.get_connector_id", return_value=None)  # Marketplace path
    mock_get_managed = mocker.patch("AzureCOOCApiModule.get_azure_managed_identities_client_id", return_value=None)
    mock_azure_client_constructor = mocker.patch("Azure.AzureClient", return_value=mock_client)

    # Test with credentials (stored credentials path)
    params = mock_params.copy()
    params["credentials"] = {"password": "test_password"}

    # Call the function
    result = get_azure_client(params, args, command)

    # Verify results
    assert result == mock_client

    # Verify AzureClient was instantiated with correct parameters
    mock_azure_client_constructor.assert_called_once_with(
        app_id=params["app_id"],
        subscription_id=params["subscription_id"],
        resource_group_name=params["resource_group_name"],
        verify=not params["insecure"],
        proxy=params["proxy"],
        tenant_id=params["tenant_id"],
        enc_key="test_password",
        resource=Resources.management_azure,
        scope=SCOPE_BY_CONNECTION.get("Client Credentials"),
        headers={},
        connection_type="Client Credentials",
        azure_ad_endpoint="https://login.microsoftonline.com",
        auth_code=None,
        redirect_uri=None,
        managed_identities_client_id=mock_get_managed.return_value,
        connector_id=None,
    )


def test_get_azure_client_with_cloud_credentials_azure_command(mocker, mock_params):
    """
    Given: Platform (connector) path without stored credentials.
    When: The get_azure_client function is called.
    Then: The function should retrieve cloud credentials and return a client with proper headers and scope.
    """
    # Setup mocks
    args = {"subscription_id": "arg_subscription_id"}
    command = "azure-nsg-security-rule-update"
    mock_client = mocker.Mock()
    mock_token = "mock_access_token"

    mocker.patch("COOCApiModule.get_connector_id", return_value="connector-123")  # Platform path
    mock_get_managed = mocker.patch("AzureCOOCApiModule.get_azure_managed_identities_client_id", return_value=None)
    mock_get_cloud_credentials = mocker.patch("COOCApiModule.get_cloud_credentials", return_value={"access_token": mock_token})
    mock_azure_client_constructor = mocker.patch("Azure.AzureClient", return_value=mock_client)

    # Test without stored credentials (cloud credentials path)
    params = mock_params.copy()
    params["credentials"] = {}  # No stored credentials

    # Call the function
    result = get_azure_client(params, args, command)

    # Verify results
    assert result == mock_client

    # Verify cloud credentials were retrieved for the subscription_id argument
    mock_get_cloud_credentials.assert_called_once_with(CloudTypes.AZURE.value, "arg_subscription_id", scopes=["DEFAULT"])

    # Verify AzureClient was instantiated with correct parameters including headers
    expected_headers = {"Authorization": f"Bearer {mock_token}", "Content-Type": "application/json", "Accept": "application/json"}
    mock_azure_client_constructor.assert_called_once_with(
        app_id=params["app_id"],
        subscription_id=params["subscription_id"],
        resource_group_name=params["resource_group_name"],
        verify=not params["insecure"],
        proxy=params["proxy"],
        tenant_id=params["tenant_id"],
        enc_key=None,
        resource=Resources.management_azure,
        scope=SCOPE_BY_CONNECTION.get("Client Credentials"),
        headers=expected_headers,
        connection_type="Client Credentials",
        azure_ad_endpoint="https://login.microsoftonline.com",
        auth_code=None,
        redirect_uri=None,
        managed_identities_client_id=mock_get_managed.return_value,
        connector_id="connector-123",
    )


def test_get_azure_client_no_token_raises_exception(mocker, mock_params):
    """
    Given: Platform (connector) path with cloud credentials that return no token.
    When: The get_azure_client function is called.
    Then: The function should raise a DemistoException about missing token.
    """
    # Setup mocks
    args = {"subscription_id": "arg_subscription_id"}
    command = "azure-nsg-security-rule-update"
    mocker.patch("COOCApiModule.get_connector_id", return_value="connector-123")  # Platform path
    mocker.patch("COOCApiModule.get_cloud_credentials", return_value={})  # No access_token

    # Test without credentials and no token
    params = mock_params.copy()
    params["credentials"] = {}

    # Verify exception is raised
    with pytest.raises(DemistoException) as excinfo:
        get_azure_client(params, args, command)

    assert "Failed to retrieve AZURE access token - token is missing from credentials" in str(excinfo.value)


def test_get_azure_client_insecure_and_proxy_settings(mocker, mock_params):
    """
    Given: Parameters with insecure=True and proxy=True settings.
    When: The get_azure_client function is called.
    Then: The function should pass the correct verify and proxy parameters to AzureClient.
    """
    # Setup mocks
    args = {"subscription_id": "arg_subscription_id"}
    command = "azure-nsg-security-rule-update"
    mock_client = mocker.Mock()

    mocker.patch("COOCApiModule.get_connector_id", return_value=None)  # Marketplace path
    mock_azure_client_constructor = mocker.patch("Azure.AzureClient", return_value=mock_client)

    # Test with insecure and proxy settings
    params = mock_params.copy()
    params["insecure"] = True
    params["proxy"] = True
    params["credentials"] = {"password": "test_password"}

    # Call the function
    result = get_azure_client(params, args, command)

    # Verify results
    assert result == mock_client

    # Verify correct verify and proxy parameters
    call_args = mock_azure_client_constructor.call_args
    assert call_args[1]["verify"] is False  # insecure=True means verify=False
    assert call_args[1]["proxy"] is True


def test_get_azure_client_missing_optional_params(mocker):
    """
    Given: The mandatory Client Credentials params are provided, but the truly optional fields
           (resource_group_name, insecure, proxy) are omitted.
    When: The get_azure_client function is called.
    Then: The function builds the client using default values for the omitted optional fields.
    """
    # Setup mocks
    args = {}
    mock_client = mocker.Mock()
    command = "azure-nsg-security-rule-update"

    mocker.patch("COOCApiModule.get_connector_id", return_value=None)  # Marketplace path
    mock_azure_client_constructor = mocker.patch("Azure.AzureClient", return_value=mock_client)

    # Mandatory params for Client Credentials present; optional fields omitted.
    params = {
        "app_id": "test_app_id",
        "subscription_id": "test_subscription_id",
        "tenant_id": "test_tenant_id",
        "credentials": {"password": "test_password"},
    }

    # Call the function
    result = get_azure_client(params, args, command)

    # Verify results
    assert result == mock_client

    # Verify default values were used for the optional fields
    call_args = mock_azure_client_constructor.call_args
    assert call_args[1]["resource_group_name"] == ""
    assert call_args[1]["verify"] is True  # Default for insecure=False
    assert call_args[1]["proxy"] is False  # Default


def test_format_rule_dict_input(mocker):
    """
    Given: A rule JSON as dictionary and security rule name.
    When: The format_rule function is called.
    Then: The function should format the rule properly and return CommandResults.
    """
    # Prepare test data
    rule_json = {
        "name": "test-rule",
        "id": (
            "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-sg/"
            "securityRules/test-rule"
        ),
        "properties": {
            "protocol": "Tcp",
            "sourcePortRange": "*",
            "destinationPortRange": "443",
            "access": "Allow",
            "priority": 100,
            "direction": "Inbound",
        },
    }
    security_rule_name = "test-rule"

    # Mock tableToMarkdown
    mock_table = mocker.patch("Azure.tableToMarkdown", return_value="Mock Table")

    # Call the function
    result = format_rule(rule_json, security_rule_name)

    # Verify results
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.NSGRule"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "test-rule"
    assert result.outputs["protocol"] == "Tcp"
    assert result.outputs["access"] == "Allow"
    assert "properties" not in result.outputs  # Properties should be flattened

    # Verify tableToMarkdown was called
    mock_table.assert_called_once()


def test_format_rule_list_input(mocker):
    """
    Given: A rule JSON as list and security rule name.
    When: The format_rule function is called.
    Then: The function should format all rules properly and return CommandResults.
    """
    # Prepare test data
    rule_json = [
        {
            "name": "rule1",
            "id": (
                "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-sg/"
                "securityRules/rule1"
            ),
            "properties": {"protocol": "Tcp", "access": "Allow"},
        },
        {
            "name": "rule2",
            "id": (
                "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-sg/"
                "securityRules/rule2"
            ),
            "properties": {"protocol": "Udp", "access": "Deny"},
        },
    ]
    security_rule_name = "test-rules"

    # Mock tableToMarkdown
    mocker.patch("Azure.tableToMarkdown", return_value="Mock Table")

    # Call the function
    result = format_rule(rule_json, security_rule_name)

    # Verify results
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.NSGRule"
    assert result.outputs_key_field == "id"
    assert len(result.outputs) == 2
    assert result.outputs[0]["name"] == "rule1"
    assert result.outputs[0]["protocol"] == "Tcp"
    assert result.outputs[1]["name"] == "rule2"
    assert result.outputs[1]["protocol"] == "Udp"

    # Verify properties were flattened for all rules
    for rule in result.outputs:
        assert "properties" not in rule


def test_azure_client_handle_azure_error_404(mocker, client):
    """
    Given: An Azure client and a 404 error.
    When: The handle_azure_error method is called.
    Then: The function should raise a ValueError with appropriate message.
    """
    # Prepare test data
    error = Exception("404 - Not Found")
    resource_name = "test-resource"
    resource_type = "Storage Account"
    subscription_id = "test-subscription"
    resource_group_name = "test-rg"

    # Verify ValueError is raised for 404 errors
    with pytest.raises(ValueError) as excinfo:
        client.handle_azure_error(
            e=error,
            resource_name=resource_name,
            resource_type=resource_type,
            api_function_name="test",
            subscription_id=subscription_id,
            resource_group_name=resource_group_name,
        )

    assert 'Storage Account "test-resource"' in str(excinfo.value)
    assert 'subscription ID "test-subscription"' in str(excinfo.value)
    assert 'resource group "test-rg"' in str(excinfo.value)
    assert "was not found" in str(excinfo.value)


def test_azure_client_handle_azure_error_using_return_multiple_permissions_error_function(mocker):
    """
    Test the permission lookup logic and return_multiple_permissions_error call in handle_azure_error.

    Tests:
    1. Permission found via API function mapping
    2. Permission found via fallback method
    """
    from Azure import AzureClient

    mock_get_permissions_from_api = mocker.patch("AzureCOOCApiModule.get_permissions_from_api_function_name")
    mock_get_permissions_from_required = mocker.patch("AzureCOOCApiModule.get_permissions_from_required_role_permissions_list")
    mock_return_multiple_permissions_error = mocker.patch("AzureCOOCApiModule.return_multiple_permissions_error")
    client = AzureClient("tenant_id", "client_id", "client_secret")

    # Test case 1: Permission found via API function mapping
    mock_get_permissions_from_api.return_value = ["Microsoft.Network/networkInterfaces/read"]
    mock_get_permissions_from_required.return_value = None
    exception_403 = Exception("403 Forbidden: Access denied")

    client.handle_azure_error(
        e=exception_403,
        resource_name="test-nic",
        resource_type="Network Interface",
        api_function_name="list_networks_interfaces_request",
        subscription_id="sub123",
    )

    mock_get_permissions_from_api.assert_called_with("list_networks_interfaces_request", "403 forbidden: access denied")
    mock_get_permissions_from_required.assert_not_called()

    expected_error_entries = [
        {"account_id": "sub123", "message": "403 forbidden: access denied", "name": "Microsoft.Network/networkInterfaces/read"}
    ]
    mock_return_multiple_permissions_error.assert_called_once_with(expected_error_entries)

    mock_get_permissions_from_api.reset_mock()
    mock_get_permissions_from_required.reset_mock()
    mock_return_multiple_permissions_error.reset_mock()

    # Test case 2: Permission found via fallback method
    mock_get_permissions_from_api.return_value = None
    mock_get_permissions_from_required.return_value = ["Microsoft.Storage/storageAccounts/write"]
    exception_401 = Exception("401 Unauthorized")

    client.handle_azure_error(
        e=exception_401,
        resource_name="test-storage",
        resource_type="Storage Account",
        api_function_name="storage_account_update_request",
        subscription_id="sub456",
    )

    mock_get_permissions_from_api.assert_called_with("storage_account_update_request", "401 unauthorized")
    mock_get_permissions_from_required.assert_called_with("401 unauthorized")
    expected_error_entries = [
        {"account_id": "sub456", "message": "401 unauthorized", "name": "Microsoft.Storage/storageAccounts/write"}
    ]
    mock_return_multiple_permissions_error.assert_called_once_with(expected_error_entries)


def test_azure_client_handle_azure_error_400(mocker, client):
    """
    Given: An Azure client and a 400 error.
    When: The handle_azure_error method is called.
    Then: The function should raise a DemistoException with bad request error message.
    """
    # Prepare test data
    error = Exception("400 - Bad Request")
    resource_name = "test-resource"
    resource_type = "Disk"

    # Verify DemistoException is raised for 400 errors
    with pytest.raises(DemistoException) as excinfo:
        client.handle_azure_error(e=error, resource_name=resource_name, resource_type=resource_type, api_function_name="test")

    assert 'Invalid request for Disk "test-resource"' in str(excinfo.value)


def test_azure_client_handle_azure_error_generic(mocker, client):
    """
    Given: An Azure client and a generic error.
    When: The handle_azure_error method is called.
    Then: The function should raise a DemistoException with the original error.
    """
    # Prepare test data
    error = Exception("Some other error")
    resource_name = "test-resource"
    resource_type = "Virtual Machine"

    # Verify DemistoException is raised for generic errors
    with pytest.raises(DemistoException) as excinfo:
        client.handle_azure_error(e=error, resource_name=resource_name, resource_type=resource_type, api_function_name="test")

    assert 'Failed to access Virtual Machine "test-resource"' in str(excinfo.value)
    assert "Some other error" in str(excinfo.value)


def test_azure_client_http_request_with_headers(mocker, mock_params):
    """
    Given: An Azure client with headers and request parameters.
    When: The http_request method is called.
    Then: The function should make the request with proper headers and proxy settings.
    """
    # Setup mocks
    headers = {"Authorization": "Bearer token", "Content-Type": "application/json"}
    mock_base_client = mocker.Mock()
    mocker.patch("AzureCOOCApiModule.get_proxydome_token", return_value="proxy_token")
    mocker.patch("AzureCOOCApiModule.BaseClient", return_value=mock_base_client)

    # Create client with headers
    client = AzureClient(headers=headers, connector_id="connector-123")

    # Call the function
    client.http_request(method="GET", url_suffix="/test", params={"param1": "value1"})

    # Verify BaseClient was used and proxydome token was added
    expected_headers = headers.copy()
    expected_headers["x-caller-id"] = "proxy_token"

    mock_base_client._http_request.assert_called_once()
    call_args = mock_base_client._http_request.call_args
    assert call_args[1]["headers"] == expected_headers
    assert "proxies" in call_args[1]


def test_azure_client_http_request_without_headers(mocker, mock_params):
    """
    Given: An Azure client without headers.
    When: The http_request method is called.
    Then: The function should use MicrosoftClient for the request.
    """
    # Setup mocks
    mock_ms_client = mocker.Mock()
    mocker.patch("AzureCOOCApiModule.MicrosoftClient", return_value=mock_ms_client)

    # Create client without headers
    client = AzureClient()

    # Call the function
    client.http_request(method="GET", url_suffix="/test")

    # Verify MicrosoftClient was used
    mock_ms_client.http_request.assert_called_once_with(
        method="GET",
        url_suffix="/test",
        full_url=None,
        json_data=None,
        params={"api-version": "2022-09-01"},
        resp_type="json",
        headers=None,
    )


def test_azure_client_http_request_api_version_override(mocker, mock_params):
    """
    Given: An Azure client and request parameters with custom api-version.
    When: The http_request method is called.
    Then: The function should use the provided api-version instead of default.
    """
    # Setup mocks
    mock_ms_client = mocker.Mock()
    mocker.patch("AzureCOOCApiModule.MicrosoftClient", return_value=mock_ms_client)

    # Create client
    client = AzureClient()

    # Call the function with custom api-version
    custom_params = {"api-version": "2023-01-01", "other-param": "value"}
    client.http_request(method="GET", url_suffix="/test", params=custom_params)

    # Verify custom api-version was preserved
    mock_ms_client.http_request.assert_called_once()
    call_args = mock_ms_client.http_request.call_args
    assert call_args[1]["params"]["api-version"] == "2023-01-01"
    assert call_args[1]["params"]["other-param"] == "value"


def test_azure_client_initialization_without_refresh_token(mocker):
    """
    Given: An app_id without a refresh token.
    When: AzureClient is initialized.
    Then: The client should not modify the integration context.
    """
    # Mock integration context functions
    mocker.patch("AzureCOOCApiModule.get_integration_context", return_value={})
    mock_set_context = mocker.patch("AzureCOOCApiModule.set_integration_context")
    mocker.patch("AzureCOOCApiModule.MicrosoftClient")

    # Initialize client without refresh token
    AzureClient(app_id="test_app_id")

    # Verify integration context was not modified
    mock_set_context.assert_not_called()


def test_azure_client_http_request_with_base_client(mocker):
    """
    Given: An Azure client with headers configured.
    When: The http_request method is called.
    Then: The function should use BaseClient with proper headers and proxy settings.
    """
    # Setup mocks
    headers = {"Authorization": "Bearer token", "Content-Type": "application/json"}
    mock_base_client = mocker.Mock()
    mock_base_client._http_request.return_value = {"result": "success"}
    mocker.patch("AzureCOOCApiModule.BaseClient", return_value=mock_base_client)
    mocker.patch("AzureCOOCApiModule.get_proxydome_token", return_value="proxy_token")

    # Create client with headers
    client = AzureClient(headers=headers, connector_id="connector-123")

    # Call the function
    result = client.http_request(method="GET", url_suffix="/test")

    # Verify BaseClient was used with correct parameters
    expected_headers = headers.copy()
    expected_headers["x-caller-id"] = "proxy_token"

    mock_base_client._http_request.assert_called_once()
    call_args = mock_base_client._http_request.call_args
    assert call_args[1]["headers"] == expected_headers
    assert "proxies" in call_args[1]
    assert result == {"result": "success"}


def test_azure_client_http_request_with_microsoft_client(mocker):
    """
    Given: An Azure client without headers configured.
    When: The http_request method is called.
    Then: The function should use MicrosoftClient.
    """
    # Setup mocks
    mock_ms_client = mocker.Mock()
    mock_ms_client.http_request.return_value = {"result": "success"}
    mocker.patch("AzureCOOCApiModule.MicrosoftClient", return_value=mock_ms_client)

    # Create client without headers
    client = AzureClient()

    # Call the function
    result = client.http_request(method="POST", url_suffix="/test", json_data={"key": "value"})

    # Verify MicrosoftClient was used
    mock_ms_client.http_request.assert_called_once_with(
        method="POST",
        url_suffix="/test",
        full_url=None,
        json_data={"key": "value"},
        params={"api-version": "2022-09-01"},
        resp_type="json",
        headers=None,
    )
    assert result == {"result": "success"}


def test_azure_client_http_request_microsoft_client_sends_storage_headers(mocker):
    """
    Given: An Azure client on the marketplace path (no connector ID) with the storage headers set.
    When: The http_request method is called.
    Then: MicrosoftClient receives the storage headers merged with the request headers, and no api-version is added.
    """
    mock_ms_client = mocker.Mock()
    mocker.patch("AzureCOOCApiModule.MicrosoftClient", return_value=mock_ms_client)
    client = AzureClient()
    client.storage_container_set_headers({"x-ms-blob-type": "BlockBlob"})

    client.http_request(method="PUT", full_url="https://account.blob.core.windows.net/container", headers={"Custom": "1"})

    call_kwargs = mock_ms_client.http_request.call_args.kwargs
    assert call_kwargs["headers"]["x-ms-version"] == client.headers["x-ms-version"]
    assert "x-ms-date" in call_kwargs["headers"]
    assert call_kwargs["headers"]["x-ms-blob-type"] == "BlockBlob"
    assert call_kwargs["headers"]["Custom"] == "1"
    assert "api-version" not in call_kwargs["params"]


def test_azure_client_get_rule(mocker, client):
    """
    Given: An Azure client and security rule parameters.
    When: The get_rule method is called.
    Then: The function should make the correct API call.
    """
    # Setup mock response
    mock_response = {
        "name": "test-rule",
        "id": (
            "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-sg/"
            "securityRules/test-rule"
        ),
        "properties": {"access": "Allow", "protocol": "Tcp"},
    }
    mocker.patch.object(client, "http_request", return_value=mock_response)

    # Call the function
    result = client.get_rule("test-sg", "test-rule", "sub-id", "test-rg")

    # Verify correct API call was made
    expected_url = (
        f"{PREFIX_URL_AZURE}sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-sg/"
        "securityRules/test-rule"
    )
    client.http_request.assert_called_once_with("GET", full_url=expected_url, params={"api-version": NSG_API_VERSION})
    assert result == mock_response


@pytest.mark.parametrize(
    "method_name, kwargs, expected_api_version",
    [
        (
            "create_or_update_rule",
            {"security_group": "sg", "rule_name": "r", "properties": {}, "subscription_id": "s", "resource_group_name": "rg"},
            NSG_API_VERSION,
        ),
        (
            "get_rule",
            {"security_group": "sg", "rule_name": "r", "subscription_id": "s", "resource_group_name": "rg"},
            NSG_API_VERSION,
        ),
        (
            "list_security_rules",
            {"subscription_id": "s", "resource_group_name": "rg", "network_security_group_name": "sg"},
            NSG_API_VERSION,
        ),
        ("list_network_security_groups", {"subscription_id": "s", "resource_group_name": "rg"}, NSG_API_VERSION),
        (
            "delete_rule",
            {"security_group_name": "sg", "security_rule_name": "r", "subscription_id": "s", "resource_group_name": "rg"},
            NSG_API_VERSION,
        ),
        ("list_public_ip_addresses_request", {"subscription_id": "s", "resource_group_name": "rg"}, PUBLIC_IP_API_VERSION),
        ("get_all_public_ip_details_request", {"subscription_id": "s"}, PUBLIC_IP_API_VERSION),
        (
            "storage_blob_service_properties_get_request",
            {"account_name": "acc", "resource_group_name": "rg", "subscription_id": "s"},
            BLOB_SERVICE_API_VERSION,
        ),
        (
            "storage_blob_containers_create_update_request",
            {
                "subscription_id": "s",
                "resource_group_name": "rg",
                "args": {"account_name": "acc", "container_name": "c"},
                "method": "PUT",
            },
            BLOB_SERVICE_API_VERSION,
        ),
        (
            "list_resource_groups_request",
            {"subscription_id": "s", "filter_by_tag": "", "limit": "1"},
            RESOURCE_GROUPS_API_VERSION,
        ),
    ],
)
def test_azure_client_requests_pin_explicit_api_version(mocker, client, method_name, kwargs, expected_api_version):
    """
    Given: An Azure client and an ARM request method that previously relied on the implicit default api-version.
    When: The request method is called.
    Then: The api-version is passed explicitly in params and is never embedded in, or left dangling on, the URL.
    """
    mock_response = mocker.Mock(status_code=200)
    mocker.patch.object(client, "http_request", return_value=mock_response)

    getattr(client, method_name)(**kwargs)

    call_kwargs = client.http_request.call_args.kwargs
    assert call_kwargs["params"]["api-version"] == expected_api_version
    assert "?" not in call_kwargs["full_url"]


def test_azure_client_create_policy_assignment(mocker, client):
    """
    Given: An Azure client and policy assignment parameters.
    When: The create_policy_assignment method is called.
    Then: The function should make the correct API call with policy properties.
    """
    # Setup mock response
    mock_response = {
        "name": "test-policy",
        "properties": {"policyDefinitionId": "/providers/Microsoft.Authorization/policySetDefinitions/test-def"},
    }
    mocker.patch.object(client, "http_request", return_value=mock_response)

    # Call the function
    client.create_policy_assignment(
        name="test-policy",
        policy_definition_id="test-def",
        display_name="Test Policy",
        description="Test description",
        parameters={"param1": "value1"},
        scope="scope",
    )

    # Verify correct API call was made
    expected_url = "https://management.azure.com/scope/providers/Microsoft.Authorization/policyAssignments/test-policy"
    client.http_request.assert_called_once()
    call_args = client.http_request.call_args
    assert call_args[1]["method"] == "PUT"
    assert call_args[1]["full_url"] == expected_url

    # Verify policy properties were included
    json_data = call_args[1]["json_data"]
    properties = json_data["properties"]
    assert properties["policyDefinitionId"] == "/providers/Microsoft.Authorization/policySetDefinitions/test-def"
    assert properties["displayName"] == "Test Policy"
    assert properties["description"] == "Test description"
    assert properties["parameters"] == {"param1": "value1"}


def test_azure_client_create_rule_success(mocker, client):
    """
    Given: An Azure client and valid rule creation parameters.
    When: The create_or_update_rule method is called.
    Then: The function should make the correct API call with rule properties and return the response.
    """
    # Setup mock response
    mock_response = {
        "name": "test-rule",
        "id": (
            "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-sg/"
            "securityRules/test-rule"
        ),
        "properties": {
            "protocol": "Tcp",
            "sourcePortRange": "*",
            "destinationPortRange": "443",
            "sourceAddressPrefix": "Internet",
            "destinationAddressPrefix": "10.0.0.0/24",
            "access": "Allow",
            "priority": 100,
            "direction": "Inbound",
            "description": "Test rule",
        },
    }
    mocker.patch.object(client, "http_request", return_value=mock_response)

    # Prepare rule properties
    properties = {
        "protocol": "Tcp",
        "sourcePortRange": "*",
        "destinationPortRange": "443",
        "sourceAddressPrefix": "Internet",
        "destinationAddressPrefix": "10.0.0.0/24",
        "access": "Allow",
        "priority": 100,
        "direction": "Inbound",
        "description": "Test rule",
    }

    # Call the function
    result = client.create_or_update_rule(
        security_group="test-sg",
        rule_name="test-rule",
        properties=properties,
        subscription_id="sub-id",
        resource_group_name="test-rg",
    )

    # Verify correct API call was made
    expected_url = (
        f"{PREFIX_URL_AZURE}sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-sg/"
        "securityRules/test-rule"
    )
    client.http_request.assert_called_once_with(
        "PUT", full_url=expected_url, params={"api-version": NSG_API_VERSION}, json_data={"properties": properties}
    )

    # Verify response
    assert result == mock_response
    assert result["name"] == "test-rule"
    assert result["properties"]["protocol"] == "Tcp"
    assert result["properties"]["access"] == "Allow"


def test_azure_client_create_rule_with_complex_properties(mocker, client):
    """
    Given: An Azure client and complex rule properties with multiple ports and addresses.
    When: The create_or_update_rule method is called.
    Then: The function should handle complex properties correctly.
    """
    # Setup mock response
    mock_response = {
        "name": "complex-rule",
        "id": (
            "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-sg/"
            "securityRules/complex-rule"
        ),
        "properties": {
            "protocol": "*",
            "sourcePortRanges": ["80", "443", "8080-8090"],
            "destinationPortRanges": ["22", "3389"],
            "sourceAddressPrefixes": ["10.0.0.0/24", "192.168.1.0/24"],
            "destinationAddressPrefixes": ["172.16.0.0/16"],
            "access": "Deny",
            "priority": 200,
            "direction": "Outbound",
            "description": "Complex rule with multiple ranges",
        },
    }
    mocker.patch.object(client, "http_request", return_value=mock_response)

    # Prepare complex rule properties
    properties = {
        "protocol": "*",
        "sourcePortRanges": ["80", "443", "8080-8090"],
        "destinationPortRanges": ["22", "3389"],
        "sourceAddressPrefixes": ["10.0.0.0/24", "192.168.1.0/24"],
        "destinationAddressPrefixes": ["172.16.0.0/16"],
        "access": "Deny",
        "priority": 200,
        "direction": "Outbound",
        "description": "Complex rule with multiple ranges",
    }

    # Call the function
    result = client.create_or_update_rule(
        security_group="test-sg",
        rule_name="complex-rule",
        properties=properties,
        subscription_id="sub-id",
        resource_group_name="test-rg",
    )

    # Verify correct API call was made
    expected_url = (
        f"{PREFIX_URL_AZURE}sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-sg/"
        "securityRules/complex-rule"
    )
    client.http_request.assert_called_once_with(
        "PUT", full_url=expected_url, params={"api-version": NSG_API_VERSION}, json_data={"properties": properties}
    )

    # Verify response contains complex properties
    assert result == mock_response
    assert result["properties"]["sourcePortRanges"] == ["80", "443", "8080-8090"]
    assert result["properties"]["destinationPortRanges"] == ["22", "3389"]
    assert result["properties"]["sourceAddressPrefixes"] == ["10.0.0.0/24", "192.168.1.0/24"]


def test_azure_client_storage_account_update_request_success(mocker, client):
    """
    Given: An Azure client and valid storage account update parameters.
    When: The storage_account_update_request method is called.
    Then: The function should make the correct API call with storage account properties and return the response.
    """
    # Setup mock response
    mock_response = mocker.Mock()
    mock_response.text = '{"name": "teststorage", "properties": {"supportsHttpsTrafficOnly": true}}'
    mock_response.json.return_value = {
        "name": "teststorage",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Storage/storageAccounts/teststorage",
        "properties": {"supportsHttpsTrafficOnly": True, "networkAcls": {"bypass": "AzureServices", "defaultAction": "Deny"}},
    }
    mocker.patch.object(client, "http_request", return_value=mock_response)

    # Prepare arguments
    args = {
        "account_name": "teststorage",
        "sku": "Standard_LRS",
        "kind": "StorageV2",
        "location": "eastus",
        "supports_https_traffic_only": "true",
        "network_ruleset_bypass": "AzureServices",
        "network_ruleset_default_action": "Deny",
    }

    # Call the function
    result = client.storage_account_update_request(subscription_id="sub-id", resource_group_name="test-rg", args=args)

    # Verify correct API call was made
    expected_url = f"{PREFIX_URL_AZURE}sub-id/resourceGroups/test-rg/providers/Microsoft.Storage/storageAccounts/teststorage"
    client.http_request.assert_called_once()
    call_args = client.http_request.call_args

    assert call_args[1]["method"] == "PATCH"
    assert call_args[1]["full_url"] == expected_url
    assert call_args[1]["params"]["api-version"] == API_VERSION
    assert call_args[1]["resp_type"] == "response"

    # Verify JSON data structure
    json_data = call_args[1]["json_data"]
    assert json_data["sku"]["name"] == "Standard_LRS"
    assert json_data["kind"] == "StorageV2"
    assert json_data["location"] == "eastus"
    assert json_data["properties"]["supportsHttpsTrafficOnly"] == "true"
    assert json_data["properties"]["networkAcls"]["bypass"] == "AzureServices"
    assert json_data["properties"]["networkAcls"]["defaultAction"] == "Deny"

    # Verify response
    assert result == mock_response


def test_azure_client_storage_blob_service_properties_set_request_success(mocker, client):
    """
    Given: An Azure client and valid blob service properties parameters.
    When: The storage_blob_service_properties_set_request method is called.
    Then: The function should make the correct API call with blob properties and return the response.
    """
    # Setup mock response
    mock_response = {
        "name": "default",
        "id": (
            "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Storage/storageAccounts/teststorage/"
            "blobServices/default"
        ),
        "properties": {"deleteRetentionPolicy": {"enabled": True, "days": 7}},
    }
    mocker.patch.object(client, "http_request", return_value=mock_response)

    # Call the function
    result = client.storage_blob_service_properties_set_request(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        account_name="teststorage",
        delete_rentention_policy_enabled="true",
        delete_rentention_policy_days="7",
    )

    # Verify correct API call was made
    expected_url = (
        f"{PREFIX_URL_AZURE}sub-id/resourceGroups/test-rg/providers/Microsoft.Storage/storageAccounts/teststorage/"
        "blobServices/default"
    )
    client.http_request.assert_called_once()
    call_args = client.http_request.call_args

    assert call_args[1]["method"] == "PUT"
    assert call_args[1]["full_url"] == expected_url
    assert call_args[1]["params"]["api-version"] == API_VERSION

    # Verify JSON data structure
    json_data = call_args[1]["json_data"]
    assert json_data["properties"]["deleteRetentionPolicy"]["enabled"] == "true"
    assert json_data["properties"]["deleteRetentionPolicy"]["days"] == "7"

    # Verify response
    assert result == mock_response
    assert result["name"] == "default"
    assert result["properties"]["deleteRetentionPolicy"]["enabled"] is True
    assert result["properties"]["deleteRetentionPolicy"]["days"] == 7


def test_azure_client_handle_azure_error_other(client):
    """
    Given: An unknown error from Azure API.
    When: handle_azure_error is called.
    Then: The function should raise DemistoException with generic message.
    """
    error = Exception("500 - Internal Server Error")

    with pytest.raises(DemistoException) as excinfo:
        client.handle_azure_error(e=error, resource_name="test-resource", resource_type="SQL Database", api_function_name="test")

    assert 'Failed to access SQL Database "test-resource"' in str(excinfo.value)
    assert "500 - Internal Server Error" in str(excinfo.value)


def test_azure_client_update_webapp_auth_success(mocker, client):
    """
    Given: An Azure client and webapp authentication update parameters.
    When: The update_webapp_auth method is called.
    Then: The function should make the correct API call and return updated settings.
    """
    # Setup mock response
    enabled = True
    mock_response = {"name": "authsettings", "properties": {"enabled": enabled}}
    mocker.patch.object(client, "http_request", return_value=mock_response)

    # Call the function
    result = client.update_webapp_auth(
        name="test-webapp", subscription_id="sub-id", resource_group_name="test-rg", enabled=enabled
    )

    # Verify correct API call
    expected_url = (
        f"{PREFIX_URL_AZURE}sub-id/resourceGroups/test-rg/providers/Microsoft.Web/sites/test-webapp/config/authsettings"
    )
    client.http_request.assert_called_once_with(
        method="PUT",
        full_url=expected_url,
        json_data={"properties": {"enabled": True}},
        params={"api-version": WEBAPP_API_VERSION},
    )

    # Verify response
    assert result == mock_response


def test_azure_client_flexible_server_param_set_success(mocker, client):
    """
    Given: An Azure client and valid MySQL flexible server parameters.
    When: The flexible_server_param_set method is called.
    Then: The function should make the correct API call with proper parameters and return the response.
    """
    # Setup mock response
    mock_response = {
        "name": "require_secure_transport",
        "id": (
            "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.DBforMySQL/flexibleServers/test-mysql/"
            "configurations/require_secure_transport"
        ),
        "properties": {"value": "ON", "source": "user-override", "description": "Whether to require SSL connections"},
    }
    mocker.patch.object(client, "http_request", return_value=mock_response)

    # Call the function
    result = client.flexible_server_param_set(
        server_name="test-mysql",
        configuration_name="require_secure_transport",
        subscription_id="sub-id",
        resource_group_name="test-rg",
        source="user-override",
        value="ON",
    )

    # Verify correct API call was made
    expected_url = (
        f"{PREFIX_URL_AZURE}sub-id/resourceGroups/test-rg/providers/Microsoft.DBforMySQL/flexibleServers/test-mysql/"
        "configurations/require_secure_transport"
    )
    client.http_request.assert_called_once_with(
        method="PUT",
        full_url=expected_url,
        json_data={"properties": {"source": "user-override", "value": "ON"}},
        params={"api-version": FLEXIBLE_API_VERSION},
    )

    # Verify response
    assert result == mock_response
    assert result["name"] == "require_secure_transport"
    assert result["properties"]["value"] == "ON"
    assert result["properties"]["source"] == "user-override"


def test_set_webapp_config(mocker, client):
    """
    Given: An Azure client and arguments for setting webapp configuration.
    When: The set_webapp_config method is called.
    Then: The method should make the correct HTTP request with proper parameters and handle the response.
    """
    # Mock arguments
    name = "test-webapp"
    subscription_id = "12345678-1234-1234-1234-123456789012"
    resource_group_name = "test-resource-group"
    http20_enabled = "true"
    remote_debugging_enabled = "false"
    min_tls_version = "1.2"

    # Mock response
    mock_response = {
        "id": (
            f"/subscriptions/{subscription_id}/resourceGroups/{resource_group_name}/providers/Microsoft.Web/sites/{name}/config/"
            "web"
        ),
        "name": "web",
        "properties": {"http20Enabled": True, "remoteDebuggingEnabled": False, "minTlsVersion": "1.2"},
    }

    # Mock the client's http_request method
    mocker.patch.object(client, "http_request", return_value=mock_response)

    # Call the method
    result = client.set_webapp_config(
        name=name,
        subscription_id=subscription_id,
        resource_group_name=resource_group_name,
        http20_enabled=http20_enabled,
        remote_debugging_enabled=remote_debugging_enabled,
        min_tls_version=min_tls_version,
    )

    # Verify the HTTP request was called with correct parameters
    expected_url = (
        f"https://management.azure.com/subscriptions/{subscription_id}/resourceGroups/{resource_group_name}"
        f"/providers/Microsoft.Web/sites/{name}/config/web"
    )
    expected_data = {
        "properties": {
            "http20Enabled": http20_enabled,
            "remoteDebuggingEnabled": remote_debugging_enabled,
            "minTlsVersion": min_tls_version,
        }
    }
    expected_params = {"api-version": "2024-04-01"}

    client.http_request.assert_called_once_with(
        method="PATCH", full_url=expected_url, json_data=expected_data, params=expected_params
    )

    # Verify the result matches the mock response
    assert result == mock_response


def test_get_webapp_auth_error_handling(mocker, client):
    """
    Given: An Azure client and arguments for getting webapp authentication settings.
    When: The get_webapp_auth method is called and an exception occurs.
    Then: The method should call handle_azure_error with appropriate parameters.
    """
    # Mock arguments
    name = "test-webapp"
    subscription_id = "12345678-1234-1234-1234-123456789012"
    resource_group_name = "test-resource-group"

    # Mock exception
    mock_exception = Exception("404 Not Found")

    # Mock the client's methods
    mocker.patch.object(client, "http_request", side_effect=mock_exception)
    mocker.patch.object(client, "handle_azure_error", side_effect=ValueError("Web App not found"))

    # Call the method and expect it to raise an exception
    with pytest.raises(ValueError, match="Web App not found"):
        client.get_webapp_auth(name=name, subscription_id=subscription_id, resource_group_name=resource_group_name)

    # Verify handle_azure_error was called with correct parameters
    client.handle_azure_error.assert_called_once_with(
        e=mock_exception,
        resource_name=name,
        api_function_name="get_webapp_auth",
        resource_type="Web App",
        subscription_id=subscription_id,
        resource_group_name=resource_group_name,
    )


def test_update_webapp_auth_error_handling(mocker, client):
    """
    Given: An Azure client and arguments for updating webapp authentication settings.
    When: The update_webapp_auth method is called and an exception occurs.
    Then: The method should call handle_azure_error with appropriate parameters.
    """
    # Mock arguments
    name = "test-webapp"
    enabled = True
    subscription_id = "12345678-1234-1234-1234-123456789012"
    resource_group_name = "test-resource-group"

    # Mock exception
    mock_exception = Exception("403 Forbidden")

    # Mock the client's methods
    mocker.patch.object(client, "http_request", side_effect=mock_exception)
    mocker.patch.object(client, "handle_azure_error", side_effect=DemistoException("Insufficient permissions"))

    # Call the method and expect it to raise an exception
    with pytest.raises(DemistoException, match="Insufficient permissions"):
        client.update_webapp_auth(
            name=name, subscription_id=subscription_id, resource_group_name=resource_group_name, enabled=enabled
        )

    # Verify handle_azure_error was called with correct parameters
    client.handle_azure_error.assert_called_once_with(
        e=mock_exception,
        resource_name=name,
        api_function_name="update_webapp_auth",
        resource_type="Web App",
        subscription_id=subscription_id,
        resource_group_name=resource_group_name,
    )


def test_flexible_server_param_set(mocker, client):
    """
    Given: An Azure client and arguments for setting MySQL flexible server parameters.
    When: The flexible_server_param_set method is called.
    Then: The method should make the correct HTTP request with proper parameters.
    """
    # Mock arguments
    server_name = "test-mysql-server"
    configuration_name = "max_connections"
    subscription_id = "12345678-1234-1234-1234-123456789012"
    resource_group_name = "test-resource-group"
    source = "user-override"
    value = "1000"

    # Mock response
    mock_response = {
        "id": (
            f"/subscriptions/{subscription_id}/resourceGroups/{resource_group_name}/providers/Microsoft.DBforMySQL/"
            f"flexibleServers/{server_name}/configurations/{configuration_name}"
        ),
        "name": configuration_name,
        "properties": {"source": source, "value": value},
    }

    # Mock the client's http_request method
    mocker.patch.object(client, "http_request", return_value=mock_response)

    # Call the method
    result = client.flexible_server_param_set(
        server_name=server_name,
        configuration_name=configuration_name,
        subscription_id=subscription_id,
        resource_group_name=resource_group_name,
        source=source,
        value=value,
    )

    # Verify the HTTP request was called with correct parameters
    expected_url = (
        f"https://management.azure.com/subscriptions/{subscription_id}/resourceGroups/{resource_group_name}"
        f"/providers/Microsoft.DBforMySQL/flexibleServers/{server_name}/configurations/{configuration_name}"
    )
    expected_data = {"properties": {"source": source, "value": value}}
    expected_params = {"api-version": "2023-12-30"}

    client.http_request.assert_called_once_with(
        method="PUT", full_url=expected_url, json_data=expected_data, params=expected_params
    )

    # Verify the result matches the mock response
    assert result == mock_response


def test_flexible_server_param_set_error_handling(mocker, client):
    """
    Given: An Azure client and arguments for setting MySQL flexible server parameters.
    When: The flexible_server_param_set method is called and an exception occurs.
    Then: The method should call handle_azure_error with appropriate parameters.
    """
    # Mock arguments
    server_name = "test-mysql-server"
    configuration_name = "max_connections"
    subscription_id = "12345678-1234-1234-1234-123456789012"
    resource_group_name = "test-resource-group"
    source = "user-override"
    value = "1000"

    # Mock exception
    mock_exception = Exception("404 Not Found")

    # Mock the client's methods
    mocker.patch.object(client, "http_request", side_effect=mock_exception)
    mocker.patch.object(client, "handle_azure_error", side_effect=ValueError("MySQL Flexible Server Configuration not found"))

    # Call the method and expect it to raise an exception
    with pytest.raises(ValueError, match="MySQL Flexible Server Configuration not found"):
        client.flexible_server_param_set(
            server_name=server_name,
            configuration_name=configuration_name,
            subscription_id=subscription_id,
            resource_group_name=resource_group_name,
            source=source,
            value=value,
        )

    # Verify handle_azure_error was called with correct parameters
    client.handle_azure_error.assert_called_once_with(
        e=mock_exception,
        resource_name=f"{server_name}/{configuration_name}",
        resource_type="MySQL Flexible Server Configuration",
        api_function_name="flexible_server_param_set",
        subscription_id=subscription_id,
        resource_group_name=resource_group_name,
    )


def test_postgres_flexible_server_configuration_update_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to update a PostgreSQL Flexible Server configuration.
    When: The postgres_flexible_server_configuration_update_command function is called with valid parameters.
    Then: The function should return a success message and pass the correct arguments to the client method.
    """
    mocker.patch.object(client, "postgres_flexible_server_configuration_update", return_value=None)

    args = {
        "server_name": "test-postgres-flex",
        "configuration_name": "log_checkpoints",
        "source": "user-override",
        "value": "on",
    }

    result = postgres_flexible_server_configuration_update_command(client, mock_params, args)

    assert (
        "Updated the configuration log_checkpoints of the PostgreSQL Flexible Server test-postgres-flex" in result.readable_output
    )
    client.postgres_flexible_server_configuration_update.assert_called_once_with(
        "test-postgres-flex",
        "log_checkpoints",
        mock_params.get("subscription_id"),
        mock_params.get("resource_group_name"),
        "user-override",
        "on",
    )


def test_azure_client_postgres_flexible_server_configuration_update_success(mocker, client):
    """
    Given: An Azure client and valid PostgreSQL Flexible Server configuration parameters.
    When: The postgres_flexible_server_configuration_update method is called.
    Then: The method should make the correct PUT API call and return the response.
    """
    mock_response = {
        "name": "log_checkpoints",
        "id": (
            "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.DBforPostgreSQL/flexibleServers/test-postgres-flex/"
            "configurations/log_checkpoints"
        ),
        "properties": {"value": "on", "source": "user-override", "description": "Enables logging of checkpoints"},
    }
    mocker.patch.object(client, "http_request", return_value=mock_response)

    result = client.postgres_flexible_server_configuration_update(
        server_name="test-postgres-flex",
        configuration_name="log_checkpoints",
        subscription_id="sub-id",
        resource_group_name="test-rg",
        source="user-override",
        value="on",
    )

    expected_url = (
        f"{PREFIX_URL_AZURE}sub-id/resourceGroups/test-rg/providers/Microsoft.DBforPostgreSQL/flexibleServers/test-postgres-flex/"
        "configurations/log_checkpoints"
    )
    client.http_request.assert_called_once_with(
        method="PUT",
        full_url=expected_url,
        json_data={"properties": {"source": "user-override", "value": "on"}},
        params={"api-version": POSTGRES_FLEXIBLE_API_VERSION},
    )

    assert result == mock_response
    assert result["name"] == "log_checkpoints"
    assert result["properties"]["value"] == "on"
    assert result["properties"]["source"] == "user-override"


def test_azure_client_postgres_flexible_server_configuration_update_error_handling(mocker, client):
    """
    Given: An Azure client and arguments for updating a PostgreSQL Flexible Server configuration.
    When: The postgres_flexible_server_configuration_update method is called and an exception occurs.
    Then: The method should call handle_azure_error with appropriate parameters.
    """
    server_name = "test-postgres-flex"
    configuration_name = "log_checkpoints"
    subscription_id = "12345678-1234-1234-1234-123456789012"
    resource_group_name = "test-resource-group"
    source = "user-override"
    value = "on"

    mock_exception = Exception("404 Not Found")

    mocker.patch.object(client, "http_request", side_effect=mock_exception)
    mocker.patch.object(
        client,
        "handle_azure_error",
        side_effect=ValueError("PostgreSQL Flexible Server Configuration not found"),
    )

    with pytest.raises(ValueError, match="PostgreSQL Flexible Server Configuration not found"):
        client.postgres_flexible_server_configuration_update(
            server_name=server_name,
            configuration_name=configuration_name,
            subscription_id=subscription_id,
            resource_group_name=resource_group_name,
            source=source,
            value=value,
        )

    client.handle_azure_error.assert_called_once_with(
        e=mock_exception,
        resource_name=f"{server_name}/{configuration_name}",
        resource_type="PostgreSQL Flexible Server Configuration",
        api_function_name="postgres_flexible_server_configuration_update",
        subscription_id=subscription_id,
        resource_group_name=resource_group_name,
    )


def test_get_monitor_log_profile(mocker, client):
    """
    Given: An Azure client and arguments for getting a monitor log profile.
    When: The get_monitor_log_profile method is called.
    Then: The method should make the correct HTTP request and return the log profile.
    """
    # Mock arguments
    subscription_id = "12345678-1234-1234-1234-123456789012"
    log_profile_name = "test-log-profile"

    # Mock response
    mock_response = {
        "id": f"/subscriptions/{subscription_id}/providers/Microsoft.Insights/logprofiles/{log_profile_name}",
        "name": log_profile_name,
        "location": "global",
        "properties": {
            "storageAccountId": "/subscriptions/test/resourceGroups/test/providers/Microsoft.Storage/storageAccounts/test",
            "retentionPolicy": {"enabled": True, "days": 30},
        },
    }

    # Mock the client's http_request method
    mocker.patch.object(client, "http_request", return_value=mock_response)

    # Call the method
    result = client.get_monitor_log_profile(subscription_id=subscription_id, log_profile_name=log_profile_name)

    # Verify the HTTP request was called with correct parameters
    expected_url = f"https://management.azure.com/subscriptions/{subscription_id}/providers/Microsoft.Insights/logprofiles/{log_profile_name}"
    expected_params = {"api-version": "2016-03-01"}

    client.http_request.assert_called_once_with(method="GET", full_url=expected_url, params=expected_params)

    # Verify the result matches the mock response
    assert result == mock_response


def test_get_monitor_log_profile_error_handling(mocker, client):
    """
    Given: An Azure client and arguments for getting a monitor log profile.
    When: The get_monitor_log_profile method is called and an exception occurs.
    Then: The method should call handle_azure_error with appropriate parameters.
    """
    # Mock arguments
    subscription_id = "12345678-1234-1234-1234-123456789012"
    log_profile_name = "test-log-profile"

    # Mock exception
    mock_exception = Exception("404 Not Found")

    # Mock the client's methods
    mocker.patch.object(client, "http_request", side_effect=mock_exception)
    mocker.patch.object(client, "handle_azure_error", side_effect=ValueError("Monitor Log Profile not found"))

    # Call the method and expect it to raise an exception
    with pytest.raises(ValueError, match="Monitor Log Profile not found"):
        client.get_monitor_log_profile(subscription_id=subscription_id, log_profile_name=log_profile_name)

    # Verify handle_azure_error was called with correct parameters
    client.handle_azure_error.assert_called_once_with(
        e=mock_exception,
        resource_name=log_profile_name,
        api_function_name="get_monitor_log_profile",
        resource_type="Monitor Log Profile",
        subscription_id=subscription_id,
        resource_group_name=None,
    )


@pytest.mark.parametrize(
    "resource, expected_etag, expected_original_etag",
    [
        ({"etag": 'W/"12345"'}, "12345", 'W/"12345"'),
        (
            {"etag": 'W/"00000000-0000-0000-0000-000000000000"'},
            "00000000-0000-0000-0000-000000000000",
            'W/"00000000-0000-0000-0000-000000000000"',
        ),
        ({}, "", ""),
        ({"etag": None}, "", ""),
    ],
)
def test_set_etag_fields(resource, expected_etag, expected_original_etag):
    """
    Given: An Azure resource with a weak ETag (W/"..."), a null ETag, or without an ETag.
    When: set_etag_fields is called.
    Then: The "etag" key holds the cleaned-up ETag (backward compatible), and the "originalETag" key
          holds the original ETag exactly as returned by Azure.
    """
    from Azure import set_etag_fields

    set_etag_fields(resource)

    assert resource["etag"] == expected_etag
    assert resource["originalETag"] == expected_original_etag


def test_format_rule():
    """
    Given: rule data and rule name
    Then: Command outputs is returned as expected and flattens the `properties` field.

    """
    from Azure import format_rule

    rule = util_load_json("test_data/get_rule_response.json")
    cr = format_rule(rule_json=rule, security_rule_name="RuleName")
    assert cr.raw_response["name"] == "wow"
    assert cr.raw_response["sourceAddressPrefix"] == "3.2.3.2"
    assert "### Rules RuleName" in cr.readable_output


def test_nsg_public_ip_addresses_list_command(mocker):
    """
    Given: An Azure client mock and the list_public_ip_addresses_response.json file.
    When: nsg_public_ip_addresses_list_command is called
          1. With a limit of 2 (all_results=False).
          2. With all_results=True.
    Then:
          1. It should return only 2 results when limited.
          2. It should return all results when all_results=True.
          3. The results should contain expected fields such as name, id, fqdn.
          4. The etag field should be cleaned up (first 3 chars and last char removed).
    """
    from Azure import nsg_public_ip_addresses_list_command

    mock_response = util_load_json("test_data/list_public_ip_addresses_response.json")

    mock_client = mocker.Mock()
    mock_client.list_public_ip_addresses_request.return_value = mock_response

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}

    args = {"limit": "2", "all_results": "false"}
    result: CommandResults = nsg_public_ip_addresses_list_command(mock_client, params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.VirtualNetworks.PublicIPAddresses"
    assert result.outputs_key_field == "id"
    assert len(result.outputs) == 2
    assert "name" in result.outputs[0]
    assert "id" in result.outputs[0]

    # "123etag3" should become "etag" after [3:-1]
    first_item_with_etag = result.outputs[0]  # First item has etag "123etag3"
    if first_item_with_etag.get("etag"):
        assert first_item_with_etag.get("etag") == "etag"

    args = {"all_results": "true"}
    result_all: CommandResults = nsg_public_ip_addresses_list_command(mock_client, params, args)

    assert isinstance(result_all, CommandResults)
    assert len(result_all.outputs) == len(mock_response["value"])  # Should be 3 items

    fqdn_values = [
        out.get("properties", {}).get("dnsSettings", {}).get("fqdn")
        for out in result_all.outputs
        if out.get("properties", {}).get("dnsSettings", {}).get("fqdn")
    ]

    assert len(fqdn_values) == 2
    assert "testlbl.westus.cloudapp.azure.com" in fqdn_values
    assert "testlbl.hxdwgjcdfgbhgebs.eastus.sysgen.cloudapp.azure.com" in fqdn_values

    # Check readable_output is generated
    assert result_all.readable_output
    assert "Public IP Addresses List" in result_all.readable_output


def test_nsg_public_ip_addresses_list_command_deprecated(mocker):
    """
    Given: An Azure client mock and the list_public_ip_addresses_response.json file using the deprecated command.
    When: nsg_public_ip_addresses_list_command is called with the deprecated command name.
    Then: It should return the public IP addresses data with the deprecated prefix.
    """
    from Azure import nsg_public_ip_addresses_list_command

    mock_response = util_load_json("test_data/list_public_ip_addresses_response.json")

    mock_client = mocker.Mock()
    mock_client.list_public_ip_addresses_request.return_value = mock_response

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}
    args = {"limit": "2", "all_results": "false"}

    mocker.patch("Azure.demisto.command", return_value="azure-nsg-public-ip-addresses-list")

    result: CommandResults = nsg_public_ip_addresses_list_command(mock_client, params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.NSGPublicIPAddress"
    assert result.outputs_key_field == "id"
    assert len(result.outputs) == 2
    assert "name" in result.outputs[0]
    assert "id" in result.outputs[0]


def test_nsg_network_interfaces_list_command(mocker):
    """
    Given: An Azure client mock and the list_networks_interfaces_response.json file.
    When: nsg_network_interfaces_list_command is called
          1. With a limit of 1 (all_results=False).
          2. With all_results=True.
    Then:
          1. It should return only 1 result when limited.
          2. It should return all results when all_results=True.
          3. The results should contain expected fields such as name, id.
          4. The etag field should be cleaned up (first 3 chars and last char removed).
    """
    from Azure import nsg_network_interfaces_list_command

    mock_response = util_load_json("test_data/list_networks_interfaces_response.json")

    mock_client = mocker.Mock()
    mock_client.list_networks_interfaces_request.return_value = mock_response

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}

    # --- Case 1: with limit=1 ---
    args = {"limit": "1", "all_results": "false"}
    result: CommandResults = nsg_network_interfaces_list_command(mock_client, params, args)

    assert result.outputs_prefix == "Azure.VirtualNetworks.NetworkInterfaces"
    assert result.outputs_key_field == "id"
    assert len(result.outputs) == 1
    first = result.outputs[0]

    assert first["name"] == "test-nic"
    assert first["id"] == "/subscriptions/subid/resourceGroups/rg1/providers/Microsoft.Network/networkInterfaces/test-nic"

    # --- Case 2: with all_results=True ---
    args = {"all_results": "true"}
    result_all: CommandResults = nsg_network_interfaces_list_command(mock_client, params, args)

    assert isinstance(result_all, CommandResults)
    assert len(result_all.outputs) == len(mock_response["value"])  # Should be 2 items
    assert len(result_all.outputs) == 2

    names = [item["name"] for item in result_all.outputs]
    assert "test-nic" in names
    assert "test-nic2" in names

    for item in result_all.outputs:
        if item.get("etag"):
            assert item["etag"] == "etag"

    assert result_all.readable_output
    assert "Network Interfaces List" in result_all.readable_output


def test_nsg_network_interfaces_list_command_deprecated(mocker):
    """
    Given: An Azure client mock and the list_networks_interfaces_response.json file using the deprecated command.
    When: nsg_network_interfaces_list_command is called with the deprecated command name.
    Then: It should return the network interfaces data with the deprecated prefix.
    """
    from Azure import nsg_network_interfaces_list_command

    mock_response = util_load_json("test_data/list_networks_interfaces_response.json")

    mock_client = mocker.Mock()
    mock_client.list_networks_interfaces_request.return_value = mock_response

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}
    args = {"limit": "1", "all_results": "false"}

    mocker.patch("Azure.demisto.command", return_value="azure-nsg-network-interfaces-list")

    result: CommandResults = nsg_network_interfaces_list_command(mock_client, params, args)

    assert result.outputs_prefix == "Azure.NSGNetworkInterfaces"
    assert result.outputs_key_field == "id"
    assert len(result.outputs) == 1


def test_nsg_resource_group_list_command(mocker):
    """
    Given: An Azure client mock and the list_resource_groups_response.json file.
    When: nsg_resource_group_list_command is called
          1. With a limit of 1.
          2. Without limit (default).
    Then:
          1. It should respect the limit argument.
          2. It should return the resource group data with expected fields.
          3. It should generate proper readable output.
    """
    from Azure import nsg_resource_group_list_command

    mock_response = util_load_json("test_data/list_resource_groups_response.json")

    mock_client = mocker.Mock()
    mock_client.list_resource_groups_request.return_value = mock_response

    params = {"subscription_id": "subscription1"}

    # --- Case 1: with limit=1 ---
    args = {"limit": "1"}
    result: CommandResults = nsg_resource_group_list_command(mock_client, params, args)

    # Check that client method was called with correct parameters including limit
    mock_client.list_resource_groups_request.assert_called_with(subscription_id="subscription1", filter_by_tag="", limit="1")

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.ResourceManagement.ResourceGroups"
    assert result.outputs_key_field == "id"
    assert len(result.outputs) == 1

    first = result.outputs[0]
    assert first["name"] == "resourceGroup1"
    assert first["location"] == "centralus"
    assert "tags" in first
    assert "properties" in first
    assert first["properties"]["provisioningState"] == "Succeeded"

    # Check readable_output is generated
    assert result.readable_output
    assert "Resource Groups List" in result.readable_output

    # --- Case 2: no limit (default) ---
    args = {}
    result_default: CommandResults = nsg_resource_group_list_command(mock_client, params, args)

    assert isinstance(result_default, CommandResults)
    assert len(result_default.outputs) == 1
    assert result_default.outputs[0]["id"] == "/subscriptions/subscription1/resourceGroups/resourceGroup1"


def test_nsg_resource_group_list_command_deprecated(mocker):
    """
    Given: An Azure client mock and the list_resource_groups_response.json file using the deprecated command.
    When: nsg_resource_group_list_command is called with the deprecated command name.
    Then: It should return the resource group data with the deprecated prefix.
    """
    from Azure import nsg_resource_group_list_command

    mock_response = util_load_json("test_data/list_resource_groups_response.json")

    mock_client = mocker.Mock()
    mock_client.list_resource_groups_request.return_value = mock_response

    params = {"subscription_id": "subscription1"}
    args = {"limit": "1"}

    mocker.patch("Azure.demisto.command", return_value="azure-nsg-resource-group-list")

    result: CommandResults = nsg_resource_group_list_command(mock_client, params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.NSGResourceGroup"
    assert result.outputs_key_field == "id"
    assert len(result.outputs) == 1

    first = result.outputs[0]
    assert first["name"] == "resourceGroup1"
    assert first["location"] == "centralus"


def test_nsg_security_rule_create_command(mocker):
    """
    Given: An Azure client mock and arguments for creating a security rule.
    When: nsg_security_rule_create_command is called.
    Then:
        1. It should call create_or_update_rule with correct properties.
        2. The returned CommandResults should include the created rule data.
        3. The etag should be cleaned up.
        4. Readable output should be generated.
    """
    from Azure import nsg_security_rule_create_command

    mock_response = util_load_json("test_data/create_or_update_rule_response.json")

    mock_client = mocker.Mock()
    mock_client.create_or_update_rule.return_value = mock_response

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}
    args = {
        "security_group_name": "testnsg",
        "security_rule_name": "rule1",
        "action": "Deny",
        "direction": "Outbound",
        "priority": 100,
        "protocol": "Any",
        "source": "10.0.0.0/8",
        "destination": "11.0.0.0/8",
        "destination_ports": "8080",
    }

    result: CommandResults = nsg_security_rule_create_command(mock_client, params, args)

    # --- Check the properties passed to create_or_update_rule ---
    expected_properties = {
        "protocol": "*",
        "access": "Deny",
        "priority": 100,
        "direction": "Outbound",
        "sourcePortRange": "*",
        "destinationPortRange": "8080",
        "sourceAddressPrefix": "10.0.0.0/8",
        "destinationAddressPrefix": "11.0.0.0/8",
    }

    mock_client.create_or_update_rule.assert_called_once_with(
        security_group="testnsg",
        rule_name="rule1",
        properties=expected_properties,
        subscription_id="subid",
        resource_group_name="rg1",
    )

    # --- Check the returned CommandResults ---
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.VirtualNetworks.SecurityRules"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "rule1"

    # Check that etag is cleaned up
    if result.outputs.get("etag"):
        assert result.outputs.get("etag") == "etag"

    # Check readable_output is generated
    assert result.readable_output
    assert f"The security rule {args['security_rule_name']} was created successfully" in result.readable_output


def test_nsg_security_rule_create_command_deprecated(mocker):
    """
    Given: An Azure client mock and arguments for creating a security rule using the deprecated command.
    When: nsg_security_rule_create_command is called with the deprecated command name.
    Then: It should return the created rule data with the deprecated prefix.
    """
    from Azure import nsg_security_rule_create_command

    mock_response = util_load_json("test_data/create_or_update_rule_response.json")

    mock_client = mocker.Mock()
    mock_client.create_or_update_rule.return_value = mock_response

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}
    args = {
        "security_group_name": "testnsg",
        "security_rule_name": "rule1",
        "action": "Deny",
        "direction": "Outbound",
        "priority": 100,
        "protocol": "Any",
        "source": "10.0.0.0/8",
        "destination": "11.0.0.0/8",
        "destination_ports": "8080",
    }

    mocker.patch("Azure.demisto.command", return_value="azure-nsg-security-rule-create")

    result: CommandResults = nsg_security_rule_create_command(mock_client, params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.NSGRule"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "rule1"


def test_nsg_security_rule_get_command(mocker):
    """
    Given: An Azure client mock and a security rule JSON.
    When: nsg_security_rule_get_command is called.
    Then:
        1. It should call client.get_rule with correct arguments.
        2. The returned CommandResults should contain the rule data.
        3. The etag should be cleaned up.
        4. Readable output should be generated.
    """
    from Azure import nsg_security_rule_get_command

    mock_rule = util_load_json("test_data/get_rule_response.json")

    mock_client = mocker.Mock()
    mock_client.get_rule.return_value = mock_rule

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}
    args = {"security_group_name": "testnsg", "security_rule_name": "wow"}

    result: CommandResults = nsg_security_rule_get_command(mock_client, params, args)

    # Check that get_rule was called correctly
    mock_client.get_rule.assert_called_once_with(
        security_group="testnsg",
        rule_name="wow",
        subscription_id="subid",
        resource_group_name="rg1",
    )

    # Check the returned CommandResults
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.VirtualNetworks.SecurityRules"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_rule

    # Check that etag is cleaned up
    if result.outputs.get("etag"):
        assert result.outputs["etag"] == "etag"

    # Check readable_output is generated
    assert result.readable_output
    assert f"Rule {args['security_rule_name']}" in result.readable_output


def test_nsg_security_rule_get_command_deprecated(mocker):
    """
    Given: An Azure client mock and a security rule JSON using the deprecated command.
    When: nsg_security_rule_get_command is called with the deprecated command name.
    Then: It should return the rule data with the deprecated prefix.
    """
    from Azure import nsg_security_rule_get_command

    mock_rule = util_load_json("test_data/get_rule_response.json")

    mock_client = mocker.Mock()
    mock_client.get_rule.return_value = mock_rule

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}
    args = {"security_group_name": "testnsg", "security_rule_name": "wow"}

    mocker.patch("Azure.demisto.command", return_value="azure-nsg-security-rule-get")

    result: CommandResults = nsg_security_rule_get_command(mock_client, params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.NSGRule"
    assert result.outputs_key_field == "id"
    assert result.outputs["name"] == "wow"


def test_nsg_security_groups_list_command(mocker):
    """
    Given: An Azure client mock and the list_network_security_groups_response.json file.
    When: nsg_security_groups_list_command is called.
    Then:
        1. It should call client.list_network_security_groups with correct parameters.
        2. The etag fields should be cleaned up for both groups and default security rules.
        3. The CommandResults should have correct outputs and readable_output.
    """
    from Azure import nsg_security_groups_list_command

    mock_response = util_load_json("test_data/list_network_security_groups_response.json")

    mock_client = mocker.Mock()
    mock_client.list_network_security_groups.return_value = mock_response

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}
    args = {}

    result: CommandResults = nsg_security_groups_list_command(mock_client, params, args)

    mock_client.list_network_security_groups.assert_called_once_with(subscription_id="subid", resource_group_name="rg1")

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.VirtualNetworks.SecurityGroups"
    assert result.outputs_key_field == "id"
    assert len(result.outputs) == len(mock_response["value"])

    # Check that etag fields are cleaned up
    for group in result.outputs:
        if group.get("etag"):
            assert group["etag"] == "etag"
        for rule in group.get("defaultSecurityRules", []):
            if rule.get("etag"):
                assert rule["etag"] == "etag"

        assert "name" in group
        assert "id" in group
        assert "location" in group

    # Check readable_output is generated
    assert result.readable_output
    assert "Network Security Groups" in result.readable_output

    # The readable_output should contain the NSG names
    for group in result.outputs:
        assert group["name"] in result.readable_output


def test_nsg_security_groups_list_command_deprecated(mocker):
    """
    Given: An Azure client mock and the list_network_security_groups_response.json file using the deprecated command.
    When: nsg_security_groups_list_command is called with the deprecated command name.
    Then: It should return the security groups data with the deprecated prefix.
    """
    from Azure import nsg_security_groups_list_command

    mock_response = util_load_json("test_data/list_network_security_groups_response.json")

    mock_client = mocker.Mock()
    mock_client.list_network_security_groups.return_value = mock_response

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}
    args = {}

    mocker.patch("Azure.demisto.command", return_value="azure-nsg-security-groups-list")

    result: CommandResults = nsg_security_groups_list_command(mock_client, params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.NSGSecurityGroup"
    assert result.outputs_key_field == "id"
    assert len(result.outputs) == len(mock_response["value"])


def test_nsg_security_rule_delete_command(mocker):
    """
    Given: An Azure client mock and various scenarios.
    When: nsg_security_rule_delete_command is called.
    Then:
        1. It should call client.delete_rule with correct arguments for valid inputs.
        2. It should return appropriate messages based on status codes (200=success, 202=async, 204=not found).
        3. It should call return_error when required parameters are missing or empty.
    """
    from Azure import nsg_security_rule_delete_command

    mock_client = mocker.Mock()
    params = {"subscription_id": "subid", "resource_group_name": "rg1"}

    mock_response = mocker.Mock()
    mock_response.status_code = 202
    mock_client.delete_rule.return_value = mock_response

    args = {"security_group_name": "testnsg", "security_rule_name": "testrule"}
    result = nsg_security_rule_delete_command(mock_client, params, args)

    mock_client.delete_rule.assert_called_with(
        security_group_name="testnsg",
        security_rule_name="testrule",
        subscription_id="subid",
        resource_group_name="rg1",
    )
    assert isinstance(result, CommandResults)
    assert "was accepted and the operation will complete asynchronously" in result.readable_output

    mock_response.status_code = 200
    result = nsg_security_rule_delete_command(mock_client, params, args)
    assert "was successfully deleted" in result.readable_output

    mock_response.status_code = 204
    result = nsg_security_rule_delete_command(mock_client, params, args)
    assert "was not found" in result.readable_output


def test_get_permissions_from_api_function_name(mocker):
    """
    Given: An API function name and an error message.
    When: get_permissions_from_api_function_name is called.
    Then:
          1. It should return the matching permission found in the error message.
          2. It should return None if no permission is found in the error message.
          3. It should be case-insensitive when matching.
          4. Multiple permissions in function, return all matched permissions.
    """
    from Azure import get_permissions_from_api_function_name

    # Test case 1: Permission found in error message
    api_function_name = "list_networks_interfaces_request"
    error_msg = "Access denied. Missing permission: Microsoft.Network/networkInterfaces/read"
    result = get_permissions_from_api_function_name(api_function_name, error_msg)
    assert result == ["Microsoft.Network/networkInterfaces/read"]

    # Test case 2: Case-insensitive matching
    error_msg_upper = "Access denied. Missing permission: MICROSOFT.NETWORK/NETWORKINTERFACES/READ"
    result = get_permissions_from_api_function_name(api_function_name, error_msg_upper)
    assert result == ["Microsoft.Network/networkInterfaces/read"]

    # Test case 3: No permission found in error message
    error_msg_no_match = "Some unrelated error message"
    result = get_permissions_from_api_function_name(api_function_name, error_msg_no_match)
    assert result == []

    # Test case 4: Multiple permissions in function, return all matched permissions
    api_function_name_multi = "acr_update"  # Has both read and write permissions
    error_msg_write = (
        "Missing Microsoft.ContainerRegistry/registries/read, Microsoft.ContainerRegistry/registries/write permissions"
    )
    result = get_permissions_from_api_function_name(api_function_name_multi, error_msg_write)
    assert result == ["Microsoft.ContainerRegistry/registries/read", "Microsoft.ContainerRegistry/registries/write"]


def test_get_permissions_from_required_role_permissions_list(mocker):
    """
    Given: An error message.
    When: get_permissions_from_required_role_permissions_list is called.
    Then:
          1. It should return the first matching permission found in the error message.
          2. It should return None if no permission is found in the error message.
          3. It should be case-insensitive when matching.
          4. It should search through all required role permissions.
    """
    from Azure import get_permissions_from_required_role_permissions_list

    # Test case 1: Permission found in error message
    error_msg = "Access denied. Missing permission: Microsoft.Network/networkSecurityGroups/read"
    result = get_permissions_from_required_role_permissions_list(error_msg)
    assert result == ["Microsoft.Network/networkSecurityGroups/read"]

    # Test case 2: Case-insensitive matching
    error_msg_mixed_case = "Access denied. Missing permission: microsoft.network/networksecuritygroups/READ"
    result = get_permissions_from_required_role_permissions_list(error_msg_mixed_case)
    assert result == ["Microsoft.Network/networkSecurityGroups/read"]

    # Test case 3: No permission found in error message
    error_msg_no_match = "Some completely unrelated error message without permissions"
    result = get_permissions_from_required_role_permissions_list(error_msg_no_match)
    assert result == ["N/A"]

    # Test case 4: Empty error message
    error_msg_empty = ""
    result = get_permissions_from_required_role_permissions_list(error_msg_empty)
    assert result == ["N/A"]


def test_handle_azure_error_forbidden_text_match(mocker, client):
    """
    Given: An Azure client and an error containing "forbidden" text.
    When: The handle_azure_error method is called.
    Then: The function should trigger permission error handling.
    """
    mock_get_permissions_from_api = mocker.patch(
        "AzureCOOCApiModule.get_permissions_from_api_function_name", return_value=["Microsoft.ContainerRegistry/registries/read"]
    )
    mock_get_permissions_from_required = mocker.patch("AzureCOOCApiModule.get_permissions_from_required_role_permissions_list")
    mock_return_multiple_permissions_error = mocker.patch("AzureCOOCApiModule.return_multiple_permissions_error")

    error = Exception("Access forbidden - insufficient privileges")
    resource_name = "test"
    resource_type = "test resource"
    subscription_id = "test-sub"

    client.handle_azure_error(
        e=error,
        resource_name=resource_name,
        resource_type=resource_type,
        api_function_name="acr_update",
        subscription_id=subscription_id,
    )

    mock_get_permissions_from_api.assert_called_once_with("acr_update", "access forbidden - insufficient privileges")
    mock_get_permissions_from_required.assert_not_called()

    expected_error_entries = [
        {
            "account_id": "test-sub",
            "message": "access forbidden - insufficient privileges",
            "name": "Microsoft.ContainerRegistry/registries/read",
        }
    ]
    mock_return_multiple_permissions_error.assert_called_once_with(expected_error_entries)


def test_handle_azure_error_permission_error_no_permissions_found(mocker, client):
    """
    Given: An Azure client and a permission error where no permissions are found.
    When: The handle_azure_error method is called.
    Then: The function should call return_multiple_permissions_error with empty list.
    """
    mock_get_permissions_from_api = mocker.patch("AzureCOOCApiModule.get_permissions_from_api_function_name", return_value=None)
    mock_get_permissions_from_required = mocker.patch(
        "AzureCOOCApiModule.get_permissions_from_required_role_permissions_list", return_value=["N/A"]
    )
    mock_return_multiple_permissions_error = mocker.patch("AzureCOOCApiModule.return_multiple_permissions_error")

    error = Exception("403 Forbidden")
    resource_name = "test-resource"
    resource_type = "Unknown Resource"

    client.handle_azure_error(
        e=error,
        resource_name=resource_name,
        resource_type=resource_type,
        api_function_name="unknown_function",
    )

    mock_get_permissions_from_api.assert_not_called()
    mock_get_permissions_from_required.assert_called_once()
    mock_return_multiple_permissions_error.assert_called_once_with(
        [{"account_id": None, "message": str(error).lower(), "name": "N/A"}]
    )


def test_handle_azure_error_permission_error_multiple_permissions(mocker, client):
    """
    Given: An Azure client and a permission error with multiple permissions found.
    When: The handle_azure_error method is called.
    Then: The function should call return_multiple_permissions_error with all permissions.
    """
    mock_return_multiple_permissions_error = mocker.patch("AzureCOOCApiModule.return_multiple_permissions_error")

    error = Exception("401 Unauthorized missing Microsoft.Storage/storageAccounts/read")
    resource_name = "test-storage"
    resource_type = "Storage Account"
    subscription_id = "sub-123"
    resource_group_name = "rg-test"

    client.handle_azure_error(
        e=error,
        resource_name=resource_name,
        resource_type=resource_type,
        api_function_name="storage_account_update_request",
        subscription_id=subscription_id,
        resource_group_name=resource_group_name,
    )

    expected_error_entries = [
        {
            "account_id": "sub-123",
            "message": "401 unauthorized missing microsoft.storage/storageaccounts/read",
            "name": "Microsoft.Storage/storageAccounts/read",
        }
    ]
    mock_return_multiple_permissions_error.assert_called_once_with(expected_error_entries)


def test_storage_blob_service_properties_get_command(mocker):
    """
    Given: An Azure client mock and the get_blob_service_properties.json file.
    When: storage_blob_service_properties_get_command is called.
    Then:
        1. It should call client.storage_blob_service_properties_get_request with correct parameters.
        2. It should extract subscription_id, resource_group, and account_name from the response ID.
        3. The CommandResults should have correct outputs, readable_output, and metadata.
    """
    from Azure import storage_blob_service_properties_get_command

    mock_response = util_load_json("test_data/get_blob_service_properties.json")

    mock_client = mocker.Mock()
    mock_client.storage_blob_service_properties_get_request.return_value = mock_response
    mocker.patch("Azure.demisto.command", return_value="azure-storage-blob-service-properties-get")

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}
    args = {"account_name": "teststorage"}

    result: CommandResults = storage_blob_service_properties_get_command(mock_client, params, args)

    mock_client.storage_blob_service_properties_get_request.assert_called_once_with(
        account_name="teststorage", resource_group_name="rg1", subscription_id="subid"
    )

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.StorageBlobServiceProperties"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_response
    assert result.raw_response == mock_response

    assert "Azure Storage Blob Service Properties" in result.readable_output
    assert "default" in result.readable_output
    assert "sto8607" in result.readable_output
    assert "subscription-id" in result.readable_output
    assert "res4410" in result.readable_output
    assert "true" in result.readable_output.lower()

    expected_headers = [
        "Name",
        "Account Name",
        "Subscription ID",
        "Resource Group",
        "Change Feed",
        "Delete Retention Policy",
        "Versioning",
    ]
    for header in expected_headers:
        assert header in result.readable_output


def test_storage_blob_containers_update_command(mocker):
    """
    Given: An Azure client mock and the update_blob_container.json file.
    When: storage_blob_containers_update_command is called.
    Then:
        1. It should call client.storage_blob_containers_create_update_request with correct parameters and PATCH method.
        2. It should extract subscription_id, resource_group, and account_name from the response ID.
        3. The CommandResults should have correct outputs, readable_output, and metadata.
    """
    from Azure import storage_blob_containers_update_command

    mock_response = util_load_json("test_data/update_blob_container.json")

    mock_client = mocker.Mock()
    mock_client.storage_blob_containers_create_update_request.return_value = mock_response

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}
    args = {"account_name": "teststorage", "container_name": "testcontainer"}

    result: CommandResults = storage_blob_containers_update_command(mock_client, params, args)

    mock_client.storage_blob_containers_create_update_request.assert_called_once_with(
        subscription_id="subid", resource_group_name="rg1", args=args, method="PATCH"
    )

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.Storage.BlobContainers"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_response
    assert result.raw_response == mock_response

    assert "Azure Storage Blob Containers Properties" in result.readable_output
    assert "container6185" in result.readable_output
    assert "sto328" in result.readable_output
    assert "subscription-id" in result.readable_output
    assert "res3376" in result.readable_output
    assert "Container" in result.readable_output

    expected_headers = ["Name", "Account Name", "Subscription ID", "Resource Group", "Public Access"]
    for header in expected_headers:
        assert header in result.readable_output


def test_storage_blob_containers_update_command_deprecated(mocker):
    """
    Given: An Azure client mock and the update_blob_container.json file using the deprecated command.
    When: storage_blob_containers_update_command is called with the deprecated command name.
    Then: It should return the updated container data with the deprecated prefix.
    """
    from Azure import storage_blob_containers_update_command

    mock_response = util_load_json("test_data/update_blob_container.json")

    mock_client = mocker.Mock()
    mock_client.storage_blob_containers_create_update_request.return_value = mock_response

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}
    args = {"account_name": "teststorage", "container_name": "testcontainer"}

    mocker.patch("Azure.demisto.command", return_value="azure-storage-blob-containers-update")

    result: CommandResults = storage_blob_containers_update_command(mock_client, params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.StorageBlobContainer"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_response


def test_extract_azure_resource_info():
    """
    Given: Various Azure resource ID formats.
    When: The extract_azure_resource_info function is called.
    Then: The function should correctly extract subscription_id, resource_group, and account_name components.
    """

    # Test case 1: Complete Azure storage blob service resource ID
    resource_id = "/subscriptions/12345678-1234-1234-1234-123456789012/resourceGroups/test-rg/providers/Microsoft.Storage/storageAccounts/teststorage/blobServices/default"  # noqa: E501
    subscription_id, resource_group, account_name = extract_azure_resource_info(resource_id)
    assert subscription_id == "12345678-1234-1234-1234-123456789012"
    assert resource_group == "test-rg"
    assert account_name == "teststorage"

    # Test case 2: Partial resource ID (only subscription and resource group)
    resource_id = "/subscriptions/12345678-1234-1234-1234-123456789012/resourceGroups/test-rg/providers/Microsoft.Compute/virtualMachines/test-vm"  # noqa: E501
    subscription_id, resource_group, account_name = extract_azure_resource_info(resource_id)
    assert subscription_id == "12345678-1234-1234-1234-123456789012"
    assert resource_group == "test-rg"
    assert account_name is None

    # Test case 3: Empty string
    resource_id = ""
    subscription_id, resource_group, account_name = extract_azure_resource_info(resource_id)
    assert subscription_id is None
    assert resource_group is None
    assert account_name is None

    # Test case 4: Invalid format
    resource_id = "invalid-resource-id-format"
    subscription_id, resource_group, account_name = extract_azure_resource_info(resource_id)
    assert subscription_id is None
    assert resource_group is None
    assert account_name is None

    # Test case 5: Only subscription information
    resource_id = "/subscriptions/12345678-1234-1234-1234-123456789012/resourceGroups"
    subscription_id, resource_group, account_name = extract_azure_resource_info(resource_id)
    assert subscription_id == "12345678-1234-1234-1234-123456789012"
    assert resource_group is None
    assert account_name is None

    # Test case 6: Complex names with hyphens and underscores
    resource_id = "/subscriptions/abcd-efgh-1234-5678-ijkl/resourceGroups/my-resource-group_v2/providers/Microsoft.Storage/storageAccounts/my_storage_account123/blobServices/default"  # noqa: E501
    subscription_id, resource_group, account_name = extract_azure_resource_info(resource_id)
    assert subscription_id == "abcd-efgh-1234-5678-ijkl"
    assert resource_group == "my-resource-group_v2"
    assert account_name == "my_storage_account123"

    # Test case 7: Storage account without blob services suffix
    resource_id = "/subscriptions/12345678-1234-1234-1234-123456789012/resourceGroups/test-rg/providers/Microsoft.Storage/storageAccounts/teststorage"  # noqa: E501
    subscription_id, resource_group, account_name = extract_azure_resource_info(resource_id)
    assert subscription_id == "12345678-1234-1234-1234-123456789012"
    assert resource_group == "test-rg"
    assert account_name is None


def test_storage_container_blob_create_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to create a blob in a storage container.
    When: The storage_container_blob_create_command function is called with valid parameters.
    Then: The function should call the client's create_blob method and return a success message.
    """
    # Mock arguments
    args = {
        "container_name": "testcontainer",
        "account_name": "testaccount",
        "file_entry_id": "test_file_entry_id",
        "blob_name": "test_blob.txt",
    }

    # Mock demisto.getFilePath
    mocker.patch.object(demisto, "getFilePath", return_value={"path": "/tmp/test_file.txt", "name": "test_file.txt"})

    # Mock os.path.getsize
    mocker.patch("os.path.getsize", return_value=100)  # Simulate a file size of 100 bytes

    # Mock builtins.open
    mock_file_content = b"This is a test file content."
    mocker.patch("builtins.open", mocker.mock_open(read_data=mock_file_content))

    # Mock the client's storage_container_create_blob_request method
    mock_response = mocker.Mock(spec=Response)
    mock_response.status_code = 201
    mock_response.text = "Blob created"
    mocker.patch.object(client, "storage_container_create_blob_request", return_value=mock_response)

    # Call the function
    result = Azure.storage_container_blob_create_command(client, mock_params, args)

    # Verify results
    assert isinstance(result, CommandResults)
    assert result.readable_output == "Blob test_blob.txt successfully created."
    assert result.raw_response is None


def test_storage_container_property_get_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to get storage container properties.
    When: The storage_container_property_get_command function is called with valid parameters.
    Then:
        1. It should call client.get_storage_container_properties_request with correct parameters.
        2. It should transform the response headers into the expected format.
        3. The CommandResults should have correct outputs, readable_output, and raw_response.
    """
    # Mock arguments
    args = {"container_name": "testcontainer", "account_name": "testaccount"}

    # Prepare the mocked HTTP response object with headers
    mock_response = mocker.Mock()
    # The CaseInsensitiveDict is what the requests library returns for headers
    raw_response_data = {
        "Content-Length": "0",
        "Etag": "0x8DB7F5589F2DC4A",
        "Last-Modified": "Wed, 14 Aug 2024 10:00:00 GMT",
        "Date": "Wed, 14 Aug 2024 10:05:00 GMT",
        "X-Ms-Request-Id": "req-id-12345",
        "X-Ms-Lease-Status": "unlocked",
        "X-Ms-Lease-State": "available",
        "X-Ms-Has-Immutability-Policy": "false",
        "X-Ms-Has-Legal-Hold": "false",
    }
    mock_response.headers = CaseInsensitiveDict(raw_response_data)

    # Configure the client method to return this mock response
    mocker.patch.object(client, "get_storage_container_properties_request", return_value=mock_response)

    # Call the function
    result = storage_container_property_get_command(client, mock_params, args)

    # Verify client.get_storage_container_properties_request was called with correct parameters
    client.get_storage_container_properties_request.assert_called_once_with("testaccount", "testcontainer")

    assert result.outputs_prefix == "Azure.Storage.Container"
    assert result.outputs_key_field == "ContainerName"


def test_storage_container_create_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to create a storage container.
    When: The storage_container_create_command function is called with valid parameters.
    Then: The function should call the client's create_storage_container_request method and return a success message.
    """
    # Mock arguments
    args = {"container_name": "testcontainer", "account_name": "testaccount"}

    # Mock the client's create_storage_container_request method
    mock_response = mocker.Mock()
    mock_response.status_code = 201
    mocker.patch.object(client, "create_storage_container_request", return_value=mock_response)

    # Call the function
    result = storage_container_create_command(client, mock_params, args)

    # Verify client.create_storage_container_request was called with correct parameters
    client.create_storage_container_request.assert_called_once_with("testcontainer", "testaccount")

    # Verify results
    assert isinstance(result, CommandResults)
    assert result.readable_output == f"Container {args['container_name']} successfully created."


def test_storage_container_create_command_invalid_name(mocker, client, mock_params):
    """
    Given: An Azure client and a request to create a storage container with an invalid name.
    When: The storage_container_create_command function is called with invalid container name.
    Then: The function should raise an exception about the invalid container name.
    """
    # Mock arguments with invalid container name (uppercase not allowed)
    args = {"container_name": "TestContainer", "account_name": "testaccount"}

    # Call the function and expect an exception
    with pytest.raises(Exception) as excinfo:
        storage_container_create_command(client, mock_params, args)

    # Verify the exception message
    assert "The specified container name is invalid" in str(excinfo.value)


def test_storage_container_delete_command_success(mocker, client, mock_params):
    """
    Given: An Azure client and a request to delete a storage container.
    When: The storage_container_delete_command function is called with valid parameters.
    Then: The function should call the client's delete_storage_container_request method and return a success message.
    """
    # Mock arguments
    args = {"container_name": "testcontainer", "account_name": "testaccount"}

    # Mock the client's delete_storage_container_request method
    mocker.patch.object(client, "delete_storage_container_request")

    # Call the function
    result = storage_container_delete_command(client, mock_params, args)

    # Verify client.delete_storage_container_request was called with correct parameters
    client.delete_storage_container_request.assert_called_once_with("testcontainer", "testaccount")

    # Verify results
    assert isinstance(result, CommandResults)
    assert result.readable_output == f"Container {args['container_name']} successfully deleted."


def test_storage_container_delete_command_error(mocker, client, mock_params):
    """
    Given: An Azure client and a request to delete a storage container that fails.
    When: The storage_container_delete_command function is called and the API call raises an exception.
    Then: The function should propagate the exception.
    """
    # Mock arguments
    args = {"container_name": "testcontainer", "account_name": "testaccount"}

    # Mock the client's delete_storage_container_request method to raise an exception
    error_message = "Container not found or you don't have permission to delete it"
    mocker.patch.object(client, "delete_storage_container_request", side_effect=Exception(error_message))

    # Call the function and expect an exception
    with pytest.raises(Exception) as excinfo:
        storage_container_delete_command(client, mock_params, args)

    # Verify the exception message
    assert error_message in str(excinfo.value)


def test_storage_container_blob_get_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to get a blob from a storage container.
    When: The storage_container_blob_get_command function is called with valid parameters.
    Then: The function should call the client's storage_container_blob_get_request method and return a fileResult.
    """
    # Mock arguments
    args = {"container_name": "testcontainer", "blob_name": "testblob.txt", "account_name": "testaccount"}

    # Mock the client's storage_container_blob_get_request method
    mock_response = mocker.Mock()
    mock_response.content = b"Test blob content"
    mocker.patch.object(client, "storage_container_blob_get_request", return_value=mock_response)

    # Mock fileResult function
    mock_file_result = mocker.patch("Azure.fileResult", return_value="file_result_object")

    # Call the function
    result = storage_container_blob_get_command(client, mock_params, args)

    # Verify client.storage_container_blob_get_request was called with correct parameters
    client.storage_container_blob_get_request.assert_called_once_with("testcontainer", "testblob.txt", "testaccount")

    # Verify fileResult was called with correct parameters
    mock_file_result.assert_called_once_with(filename="testblob.txt", data=b"Test blob content")

    # Verify result
    assert result == "file_result_object"


def test_storage_container_blob_tag_get_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to get tags for a blob.
    When: The storage_container_blob_tag_get_command function is called with valid parameters.
    Then: The function should call the client's storage_container_blob_tag_get_request method and return the tags.
    """
    # Mock arguments
    args = {"container_name": "testcontainer", "blob_name": "testblob.txt", "account_name": "testaccount"}

    # Mock XML response
    xml_response = """<?xml version="1.0" encoding="utf-8"?>
    <Tags>
        <TagSet>
            <Tag>
                <Key>tag1</Key>
                <Value>value1</Value>
            </Tag>
            <Tag>
                <Key>tag2</Key>
                <Value>value2</Value>
            </Tag>
        </TagSet>
    </Tags>"""

    # Mock the client's storage_container_blob_tag_get_request method
    mocker.patch.object(client, "storage_container_blob_tag_get_request", return_value=xml_response)

    # Mock ElementTree parsing
    mock_tree = mocker.Mock()
    mock_root = mocker.Mock()
    mock_tree.getroot.return_value = mock_root

    # Create mock Tag elements
    tag1 = mocker.Mock()
    tag1.findtext.side_effect = lambda x: "tag1" if x == "Key" else "value1"
    tag2 = mocker.Mock()
    tag2.findtext.side_effect = lambda x: "tag2" if x == "Key" else "value2"

    # Set up the iteration over Tag elements
    mock_root.iter.return_value = [tag1, tag2]

    mocker.patch("Azure.ET.ElementTree", return_value=mock_tree)
    mocker.patch("Azure.defused_ET.fromstring", return_value=mock_root)

    # Mock tableToMarkdown
    mocker.patch("Azure.tableToMarkdown", return_value="Mocked Table")

    # Call the function
    result = storage_container_blob_tag_get_command(client, mock_params, args)

    # Verify client.storage_container_blob_tag_get_request was called with correct parameters
    client.storage_container_blob_tag_get_request.assert_called_once_with("testcontainer", "testblob.txt", "testaccount")

    # Verify result
    assert isinstance(result, CommandResults)
    assert result.readable_output == "Mocked Table"
    assert result.outputs_prefix == "Azure.Storage.Blob"
    assert result.outputs_key_field == "name"
    assert result.outputs["ContainerName"] == "testcontainer"
    assert result.outputs["name"] == "testblob.txt"
    assert "Tag" in result.outputs


def test_storage_container_blob_tag_get_command_deprecated(mocker, client, mock_params):
    """
    Given: An Azure client and a request to get tags for a blob using the deprecated command.
    When: The storage_container_blob_tag_get_command function is called with valid parameters and the deprecated command name.
    Then: The function should call the client's storage_container_blob_tag_get_request method and return the tags with the
    deprecated prefix.
    """
    # Mock arguments
    args = {"container_name": "testcontainer", "blob_name": "testblob.txt", "account_name": "testaccount"}

    # Mock XML response
    xml_response = """<?xml version="1.0" encoding="utf-8"?>
    <Tags>
        <TagSet>
            <Tag>
                <Key>tag1</Key>
                <Value>value1</Value>
            </Tag>
            <Tag>
                <Key>tag2</Key>
                <Value>value2</Value>
            </Tag>
        </TagSet>
    </Tags>"""

    # Mock the client's storage_container_blob_tag_get_request method
    mocker.patch.object(client, "storage_container_blob_tag_get_request", return_value=xml_response)

    # Mock ElementTree parsing
    mock_tree = mocker.Mock()
    mock_root = mocker.Mock()
    mock_tree.getroot.return_value = mock_root

    # Create mock Tag elements
    tag1 = mocker.Mock()
    tag1.findtext.side_effect = lambda x: "tag1" if x == "Key" else "value1"
    tag2 = mocker.Mock()
    tag2.findtext.side_effect = lambda x: "tag2" if x == "Key" else "value2"

    # Set up the iteration over Tag elements
    mock_root.iter.return_value = [tag1, tag2]

    mocker.patch("Azure.ET.ElementTree", return_value=mock_tree)
    mocker.patch("Azure.defused_ET.fromstring", return_value=mock_root)

    # Mock tableToMarkdown
    mocker.patch("Azure.tableToMarkdown", return_value="Mocked Table")

    # Mock demisto.command
    mocker.patch("Azure.demisto.command", return_value="azure-storage-container-blob-tag-get")

    # Call the function
    result = storage_container_blob_tag_get_command(client, mock_params, args)

    # Verify client.storage_container_blob_tag_get_request was called with correct parameters
    client.storage_container_blob_tag_get_request.assert_called_once_with("testcontainer", "testblob.txt", "testaccount")

    # Verify result
    assert isinstance(result, CommandResults)
    assert result.readable_output == "Mocked Table"
    assert result.outputs_prefix == "Azure.StorageContainer"
    assert result.outputs_key_field == "name"
    assert result.outputs["name"] == "testcontainer"
    assert result.outputs["Blob"]["name"] == "testblob.txt"
    assert "Tag" in result.outputs["Blob"]


def test_storage_container_blob_tag_set_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to set tags for a blob.
    When: The storage_container_blob_tag_set_command function is called with valid parameters.
    Then: The function should call the client's storage_container_blob_tags_set_request method.
    """
    # Mock arguments
    args = {
        "container_name": "testcontainer",
        "blob_name": "testblob.txt",
        "account_name": "testaccount",
        "tags": '{"tag1": "value1", "tag2": "value2"}',
    }

    # Mock the client's storage_container_blob_tags_set_request method
    mocker.patch.object(client, "storage_container_blob_tags_set_request")

    # Mock create_set_tags_request_body
    mock_xml_data = b'<?xml version="1.0" encoding="utf-8"?><Tags><TagSet><Tag><Key>tag1</Key><Value>value1</Value></Tag><Tag><Key>tag2</Key><Value>value2</Value></Tag></TagSet></Tags>'  # noqa: E501
    mocker.patch("Azure.create_set_tags_request_body", return_value=mock_xml_data)

    # Call the function
    result = storage_container_blob_tag_set_command(client, mock_params, args)

    # Verify create_set_tags_request_body was called with correct parameters
    Azure.create_set_tags_request_body.assert_called_once_with({"tag1": "value1", "tag2": "value2"})

    # Verify client.storage_container_blob_tags_set_request was called with correct parameters
    client.storage_container_blob_tags_set_request.assert_called_once_with(
        "testcontainer", "testblob.txt", mock_xml_data, "testaccount"
    )

    # Verify result
    assert isinstance(result, CommandResults)
    assert result.readable_output == "testblob.txt Tags successfully updated."


def test_storage_container_blob_tag_set_command_append(mocker, client, mock_params):
    """
    Given: An Azure client and a request to append tags for a blob.
    When: The storage_container_blob_tag_set_command function is called with valid parameters and append=True.
    Then: The function should call the client's storage_container_blob_tags_set_request method with the appended tags.
    """
    # Mock arguments
    args = {
        "container_name": "testcontainer",
        "blob_name": "testblob.txt",
        "account_name": "testaccount",
        "tags": '{"tag3": "value3"}',
        "append": "true",
    }

    # Mock the client's storage_container_blob_tags_set_request method
    mocker.patch.object(client, "storage_container_blob_tags_set_request")

    # Mock storage_container_blob_tag_get_command to return existing tags
    mock_get_results = CommandResults(outputs={"Tag": [{"Key": "tag1", "Value": "value1"}, {"Key": "tag2", "Value": "value2"}]})
    mocker.patch("Azure.storage_container_blob_tag_get_command", return_value=mock_get_results)

    # Mock create_set_tags_request_body
    mock_xml_data = b'<?xml version="1.0" encoding="utf-8"?><Tags><TagSet><Tag><Key>tag3</Key><Value>value3</Value></Tag><Tag><Key>tag1</Key><Value>value1</Value></Tag><Tag><Key>tag2</Key><Value>value2</Value></Tag></TagSet></Tags>'  # noqa: E501
    mocker.patch("Azure.create_set_tags_request_body", return_value=mock_xml_data)

    # Call the function
    result = storage_container_blob_tag_set_command(client, mock_params, args)

    # Verify create_set_tags_request_body was called with correct parameters (appended tags)
    Azure.create_set_tags_request_body.assert_called_once_with({"tag3": "value3", "tag1": "value1", "tag2": "value2"})

    # Verify client.storage_container_blob_tags_set_request was called with correct parameters
    client.storage_container_blob_tags_set_request.assert_called_once_with(
        "testcontainer", "testblob.txt", mock_xml_data, "testaccount"
    )

    # Verify result
    assert isinstance(result, CommandResults)
    assert result.readable_output == "testblob.txt Tags successfully updated."


def test_storage_container_blob_property_get_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to get properties for a blob.
    When: The storage_container_blob_property_get_command function is called with valid parameters.
    Then: The function should call the client's storage_container_blob_property_get_request method and return the properties.
    """
    # Mock arguments
    args = {"container_name": "testcontainer", "blob_name": "testblob.txt", "account_name": "testaccount"}

    # Mock response headers
    mock_headers = CaseInsensitiveDict(
        {
            "Content-Length": "1024",
            "Content-Type": "text/plain",
            "Etag": "0x8D8B92EFCFD9B41",
            "Last-Modified": "Wed, 14 Aug 2024 10:00:00 GMT",
            "x-ms-creation-time": "Wed, 14 Aug 2024 09:00:00 GMT",
        }
    )

    # Mock the client's storage_container_blob_property_get_request method
    mock_response = mocker.Mock()
    mock_response.headers = mock_headers
    mocker.patch.object(client, "storage_container_blob_property_get_request", return_value=mock_response)

    # Mock tableToMarkdown
    mocker.patch("Azure.tableToMarkdown", return_value="Mocked Table")

    # Call the function
    result = storage_container_blob_property_get_command(client, mock_params, args)

    # Verify client.storage_container_blob_property_get_request was called with correct parameters
    client.storage_container_blob_property_get_request.assert_called_once_with("testcontainer", "testblob.txt", "testaccount")

    # Verify result
    assert isinstance(result, CommandResults)
    assert result.readable_output == "Mocked Table"
    assert result.outputs_prefix == "Azure.Storage.Blob"
    assert result.outputs_key_field == "name"
    assert result.outputs["ContainerName"] == "testcontainer"
    assert result.outputs["name"] == "testblob.txt"
    assert "Property" in result.outputs


def test_storage_container_blob_property_get_command_deprecated(mocker, client, mock_params):
    """
    Given: An Azure client and a request to get properties for a blob using the deprecated command.
    When: The storage_container_blob_property_get_command function is called with valid parameters and the
        deprecated command name.
    Then: The function should call the client's storage_container_blob_property_get_request method and return the properties
        with the deprecated prefix.
    """
    # Mock arguments
    args = {"container_name": "testcontainer", "blob_name": "testblob.txt", "account_name": "testaccount"}

    # Mock response headers
    mock_headers = CaseInsensitiveDict(
        {
            "Content-Length": "1024",
            "Content-Type": "text/plain",
            "Etag": "0x8D8B92EFCFD9B41",
            "Last-Modified": "Wed, 14 Aug 2024 10:00:00 GMT",
            "x-ms-creation-time": "Wed, 14 Aug 2024 09:00:00 GMT",
        }
    )

    # Mock the client's storage_container_blob_property_get_request method
    mock_response = mocker.Mock()
    mock_response.headers = mock_headers
    mocker.patch.object(client, "storage_container_blob_property_get_request", return_value=mock_response)

    # Mock tableToMarkdown
    mocker.patch("Azure.tableToMarkdown", return_value="Mocked Table")

    # Mock demisto.command
    mocker.patch("Azure.demisto.command", return_value="azure-storage-container-blob-property-get")

    # Call the function
    result = storage_container_blob_property_get_command(client, mock_params, args)

    # Verify client.storage_container_blob_property_get_request was called with correct parameters
    client.storage_container_blob_property_get_request.assert_called_once_with("testcontainer", "testblob.txt", "testaccount")

    # Verify result
    assert isinstance(result, CommandResults)
    assert result.readable_output == "Mocked Table"
    assert result.outputs_prefix == "Azure.StorageContainer"
    assert result.outputs_key_field == "name"
    assert result.outputs["name"] == "testcontainer"
    assert result.outputs["Blob"]["name"] == "testblob.txt"
    assert "Property" in result.outputs["Blob"]


def test_storage_container_blob_property_set_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to set properties for a blob.
    When: The storage_container_blob_property_set_command function is called with valid parameters.
    Then: The function should call the client's storage_container_blob_properties_set_request method.
    """
    # Mock arguments
    args = {
        "container_name": "testcontainer",
        "blob_name": "testblob.txt",
        "account_name": "testaccount",
        "content_type": "application/json",
        "content_encoding": "gzip",
        "cache_control": "max-age=3600",
    }

    # Mock the client's storage_container_blob_properties_set_request method
    mocker.patch.object(client, "storage_container_blob_properties_set_request")

    # Mock remove_empty_elements
    expected_headers = {
        "x-ms-blob-cache-control": "max-age=3600",
        "x-ms-blob-content-type": "application/json",
        "x-ms-blob-content-encoding": "gzip",
        "Content-Length": "0",
    }
    mocker.patch("Azure.remove_empty_elements", return_value=expected_headers)

    # Call the function
    result = storage_container_blob_property_set_command(client, mock_params, args)

    # Verify remove_empty_elements was called with correct parameters
    Azure.remove_empty_elements.assert_called_once()

    # Verify client.storage_container_blob_properties_set_request was called with correct parameters
    client.storage_container_blob_properties_set_request.assert_called_once_with(
        "testcontainer", "testblob.txt", "testaccount", expected_headers
    )

    # Verify result
    assert isinstance(result, CommandResults)
    assert result.readable_output == "Blob testblob.txt properties successfully updated."


def test_storage_container_block_public_access_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to block public access to a container.
    When: The storage_container_block_public_access_command function is called with valid parameters.
    Then: The function should call the client's storage_container_block_public_access_request method.
    """
    # Mock arguments
    args = {"container_name": "testcontainer", "account_name": "testaccount"}

    # Mock the client's storage_container_block_public_access_request method
    mock_response = mocker.Mock()
    mocker.patch.object(client, "storage_container_block_public_access_request", return_value=mock_response)

    # Mock debug log
    mocker.patch.object(demisto, "debug")

    # Call the function
    result = storage_container_block_public_access_command(client, mock_params, args)

    # Verify client.storage_container_block_public_access_request was called with correct parameters
    client.storage_container_block_public_access_request.assert_called_once_with("testaccount", "testcontainer")

    # Verify debug was called
    demisto.debug.assert_called_once()

    # Verify result
    assert isinstance(result, CommandResults)
    assert result.readable_output == "Public access to container 'testcontainer' has been successfully blocked"


class TestGetCommandAndTokenScopes:
    """Tests for the get_command_and_token_scopes function."""

    def test_default_command(self):
        """Test that a default command returns DEFAULT_SCOPE and [TokenScope.DEFAULT]."""
        command = "azure-nsg-security-rule-update"
        client_scope, token_scopes = AzureIntegration.get_command_and_token_scopes(command)
        assert client_scope == DEFAULT_SCOPE
        assert token_scopes == [TokenScope.DEFAULT]

    def test_storage_container_command(self):
        """Test that a storage-container command returns STORAGE_SCOPE and [TokenScope.STORAGE]."""
        command = "azure-storage-container-create"
        client_scope, token_scopes = AzureIntegration.get_command_and_token_scopes(command)
        assert client_scope == STORAGE_SCOPE
        assert token_scopes == [TokenScope.STORAGE]

    def test_storage_blob_command(self):
        """Test that a storage-container-blob command returns STORAGE_SCOPE and [TokenScope.STORAGE]."""
        command = "azure-storage-container-blob-get"
        client_scope, token_scopes = AzureIntegration.get_command_and_token_scopes(command)
        assert client_scope == STORAGE_SCOPE
        assert token_scopes == [TokenScope.STORAGE]


class TestGetCommandResource:
    """Tests for the get_command_resource function."""

    def test_default_command(self):
        """Test that a default command returns DEFAULT_RESOURCE."""
        command = "azure-nsg-security-rule-update"
        resource = AzureIntegration.get_command_resource(command)
        assert resource == DEFAULT_RESOURCE

    def test_storage_container_command(self):
        """Test that a storage-container command returns STORAGE_RESOURCE."""
        command = "azure-storage-container-create"
        resource = AzureIntegration.get_command_resource(command)
        assert resource == STORAGE_RESOURCE

    def test_storage_blob_command(self):
        """Test that a storage-container-blob command returns STORAGE_RESOURCE."""
        command = "azure-storage-container-blob-get"
        resource = AzureIntegration.get_command_resource(command)
        assert resource == STORAGE_RESOURCE


@pytest.mark.parametrize(
    "command",
    [
        "azure-storage-containers-list",
        "azure-storage-blob-property-get",
        "azure-storage-blob-property-set",
        "azure-storage-blob-tag-get",
        "azure-storage-blob-create",
        "azure-storage-blob-get",
        "azure-storage-blob-tag-set",
    ],
)
def test_get_command_and_token_scopes_storage(command):
    """
    Given:
        A storage-related Azure command name (e.g. 'azure-storage-containers-list',
        'azure-storage-blob-get', etc.).

    When:
        Calling get_command_and_token_scopes with that command.

    Then:
        The returned scope equals STORAGE_SCOPE and the token scopes list
        contains only TokenScope.STORAGE.
    """
    scope, token_scopes = AzureIntegration.get_command_and_token_scopes(command)
    assert scope == STORAGE_SCOPE
    assert token_scopes == [TokenScope.STORAGE]


@pytest.mark.parametrize(
    "command",
    [
        "azure-storage-containers-list",
        "azure-storage-blob-property-get",
        "azure-storage-blob-property-set",
        "azure-storage-blob-tag-get",
        "azure-storage-blob-create",
        "azure-storage-blob-get",
        "azure-storage-blob-tag-set",
    ],
)
def test_get_command_resource_storage(command):
    """
    Given:
        A storage-related Azure command name (e.g. 'azure-storage-containers-list',
        'azure-storage-blob-get', etc.).

    When:
        Calling get_command_resource with that command.

    Then:
        The returned resource equals STORAGE_RESOURCE.
    """
    resource = AzureIntegration.get_command_resource(command)
    assert resource == STORAGE_RESOURCE


class TestGetAzureClient:
    """Tests for the get_azure_client function."""

    @patch("COOCApiModule.get_connector_id", return_value="connector-123")
    @patch("AzureCOOCApiModule.get_azure_managed_identities_client_id", return_value=None)
    @patch("COOCApiModule.get_cloud_credentials")
    @patch("Azure.AzureClient")
    def test_with_cloud_credentials(
        self,
        mock_azure_client,
        mock_get_cloud_credentials,
        mock_get_managed,
        mock_get_connector_id,
    ):
        """Test get_azure_client with cloud credentials (Platform path)."""
        # Setup mocks
        mock_get_cloud_credentials.return_value = {"access_token": "test-token"}
        mock_client = MagicMock()
        mock_azure_client.return_value = mock_client

        # Test parameters
        params = {
            "app_id": "test-app-id",
            "subscription_id": "test-subscription-id",
            "resource_group_name": "test-resource-group",
            "insecure": False,
            "proxy": False,
            "tenant_id": "test-tenant-id",
            "credentials": {},  # Empty credentials to trigger cloud credentials path
        }
        args = {}
        command = "azure-nsg-security-rule-update"

        # Call the function
        result = get_azure_client(params, args, command)

        # Verify results
        assert result == mock_client
        mock_get_cloud_credentials.assert_called_once_with(
            CloudTypes.AZURE.value, "test-subscription-id", scopes=[TokenScope.DEFAULT]
        )
        mock_azure_client.assert_called_once_with(
            app_id="test-app-id",
            subscription_id="test-subscription-id",
            resource_group_name="test-resource-group",
            verify=True,
            proxy=False,
            tenant_id="test-tenant-id",
            enc_key=None,
            resource=DEFAULT_RESOURCE,
            scope=DEFAULT_SCOPE,
            headers={"Authorization": "Bearer test-token", "Content-Type": "application/json", "Accept": "application/json"},
            connection_type="Client Credentials",
            azure_ad_endpoint="https://login.microsoftonline.com",
            auth_code=None,
            redirect_uri=None,
            managed_identities_client_id=None,
            connector_id="connector-123",
        )

    @patch("COOCApiModule.get_connector_id", return_value="connector-123")
    @patch("AzureCOOCApiModule.get_azure_managed_identities_client_id", return_value=None)
    @patch("COOCApiModule.get_cloud_credentials")
    @patch("Azure.AzureClient")
    def test_with_storage_command(
        self,
        mock_azure_client,
        mock_get_cloud_credentials,
        mock_get_managed,
        mock_get_connector_id,
    ):
        """Test get_azure_client with a storage command (Platform path)."""
        # Setup mocks
        mock_get_cloud_credentials.return_value = {"access_token": "test-token"}
        mock_client = MagicMock()
        mock_azure_client.return_value = mock_client

        # Test parameters
        params = {
            "app_id": "test-app-id",
            "subscription_id": "test-subscription-id",
            "resource_group_name": "test-resource-group",
            "insecure": False,
            "proxy": False,
            "tenant_id": "test-tenant-id",
            "credentials": {},  # Empty credentials to trigger cloud credentials path
        }
        args = {}
        command = "azure-storage-container-create"

        # Call the function
        result = get_azure_client(params, args, command)

        # Verify results
        assert result == mock_client
        mock_get_cloud_credentials.assert_called_once_with(
            CloudTypes.AZURE.value, "test-subscription-id", scopes=[TokenScope.STORAGE]
        )
        mock_azure_client.assert_called_once_with(
            app_id="test-app-id",
            subscription_id="test-subscription-id",
            resource_group_name="test-resource-group",
            verify=True,
            proxy=False,
            tenant_id="test-tenant-id",
            enc_key=None,
            resource=STORAGE_RESOURCE,
            scope=STORAGE_SCOPE,
            headers={"Authorization": "Bearer test-token", "Content-Type": "application/json", "Accept": "application/json"},
            connection_type="Client Credentials",
            azure_ad_endpoint="https://login.microsoftonline.com",
            auth_code=None,
            redirect_uri=None,
            managed_identities_client_id=None,
            connector_id="connector-123",
        )


def test_start_vm_command(mocker):
    """
    Given: A subscription, resource group, and VM name.
    When: start_vm_command is called with these parameters.
    Then: It should call validate_provisioning_state and start_vm_request,
          and return correct CommandResults with VM starting state.
    """
    from Azure import start_vm_command

    mock_client = mocker.Mock()
    params = {"subscription_id": "sub-id", "resource_group_name": "rg1"}
    args = {"subscription_id": "sub-id", "resource_group_name": "rg1", "virtual_machine_name": "vm1"}

    result = start_vm_command(mock_client, params, args)

    mock_client.validate_provisioning_state.assert_called_once_with("sub-id", "rg1", "vm1")
    mock_client.start_vm_request.assert_called_once_with("sub-id", "rg1", "vm1")

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.Compute.VirtualMachines"
    assert result.outputs_key_field == "name"
    assert result.outputs["name"] == "vm1"
    assert result.outputs["resourceGroup"] == "rg1"
    assert result.outputs["powerState"] == "VM starting"
    assert "vm1" in result.readable_output


def test_start_vm_command_deprecated(mocker):
    """
    Given: A subscription, resource group, and VM name using the deprecated command.
    When: start_vm_command is called with the deprecated command name.
    Then: It should call validate_provisioning_state and start_vm_request,
          and return correct CommandResults with the deprecated prefix.
    """
    from Azure import start_vm_command

    mock_client = mocker.Mock()
    params = {"subscription_id": "sub-id", "resource_group_name": "rg1"}
    args = {"subscription_id": "sub-id", "resource_group_name": "rg1", "virtual_machine_name": "vm1"}

    mocker.patch("Azure.demisto.command", return_value="azure-vm-instance-start")

    result = start_vm_command(mock_client, params, args)

    mock_client.validate_provisioning_state.assert_called_once_with("sub-id", "rg1", "vm1")
    mock_client.start_vm_request.assert_called_once_with("sub-id", "rg1", "vm1")

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.Compute"
    assert result.outputs_key_field == "name"
    assert result.outputs["name"] == "vm1"
    assert result.outputs["resourceGroup"] == "rg1"
    assert result.outputs["powerState"] == "VM starting"
    assert "vm1" in result.readable_output


def test_poweroff_vm_command(mocker):
    """
    Given: A subscription, resource group, VM name, and optional skip_shutdown.
    When: poweroff_vm_command is called.
    Then: It should call validate_provisioning_state and poweroff_vm_request,
          and return correct CommandResults with VM stopping state.
    """
    from Azure import poweroff_vm_command

    mock_client = mocker.Mock()
    params = {"subscription_id": "sub-id", "resource_group_name": "rg1"}
    args = {"subscription_id": "sub-id", "resource_group_name": "rg1", "virtual_machine_name": "vm1", "skip_shutdown": True}

    result = poweroff_vm_command(mock_client, params, args)

    mock_client.validate_provisioning_state.assert_called_once_with("sub-id", "rg1", "vm1")
    mock_client.poweroff_vm_request.assert_called_once_with("sub-id", "rg1", "vm1", True)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.Compute.VirtualMachines"
    assert result.outputs_key_field == "name"
    assert result.outputs["name"] == "vm1"
    assert result.outputs["resourceGroup"] == "rg1"
    assert result.outputs["powerState"] == "VM stopping"
    assert "vm1" in result.readable_output


def test_poweroff_vm_command_deprecated(mocker):
    """
    Given: A subscription, resource group, VM name, and optional skip_shutdown using the deprecated command.
    When: poweroff_vm_command is called with the deprecated command name.
    Then: It should call validate_provisioning_state and poweroff_vm_request,
          and return correct CommandResults with the deprecated prefix.
    """
    from Azure import poweroff_vm_command

    mock_client = mocker.Mock()
    params = {"subscription_id": "sub-id", "resource_group_name": "rg1"}
    args = {"subscription_id": "sub-id", "resource_group_name": "rg1", "virtual_machine_name": "vm1", "skip_shutdown": True}

    mocker.patch("Azure.demisto.command", return_value="azure-vm-instance-power-off")

    result = poweroff_vm_command(mock_client, params, args)

    mock_client.validate_provisioning_state.assert_called_once_with("sub-id", "rg1", "vm1")
    mock_client.poweroff_vm_request.assert_called_once_with("sub-id", "rg1", "vm1", True)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.Compute"
    assert result.outputs_key_field == "name"
    assert result.outputs["name"] == "vm1"
    assert result.outputs["resourceGroup"] == "rg1"
    assert result.outputs["powerState"] == "VM stopping"
    assert "vm1" in result.readable_output


def test_get_vm_command(mocker):
    """
    Given: A subscription, resource group, and VM name.
    When: get_vm_command is called.
    Then: It should call get_vm_request and return correct CommandResults
          including OS, size, power state, and network interfaces.
    """
    from Azure import get_vm_command

    mock_client = mocker.Mock()
    params = {"subscription_id": "sub-id", "resource_group_name": "rg1"}
    args = {"subscription_id": "sub-id", "resource_group_name": "rg1", "virtual_machine_name": "vm1", "expand": ""}

    mock_response = {
        "location": "eastus",
        "tags": {"env": "prod"},
        "properties": {
            "vmId": "vm123",
            "provisioningState": "Succeeded",
            "storageProfile": {"osDisk": {"diskSizeGB": 128, "osType": "Linux"}},
            "instanceView": {"statuses": [{"code": "PowerState/running", "displayStatus": "VM running"}]},
            "networkProfile": {"networkInterfaces": [{"id": "nic1"}]},
            "userData": "userdata",
        },
    }

    mocker.patch.object(mock_client, "get_vm_request", return_value=mock_response)

    result = get_vm_command(mock_client, params, args)

    mock_client.get_vm_request.assert_called_once_with("sub-id", "rg1", "vm1", expand="")

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.Compute.VirtualMachines"
    assert result.outputs_key_field == "name"
    assert result.outputs["properties"]["vmId"] == "vm123"
    assert result.outputs["properties"]["provisioningState"] == "Succeeded"
    assert result.outputs["properties"]["storageProfile"]["osDisk"]["osType"] == "Linux"
    assert result.outputs["properties"]["instanceView"]["statuses"][0]["displayStatus"] == "VM running"
    assert "vm1" in result.readable_output


def test_get_vm_command_deprecated(mocker):
    """
    Given: A subscription, resource group, and VM name using the deprecated command.
    When: get_vm_command is called with the deprecated command name.
    Then: It should call get_vm_request and return correct CommandResults
          with the deprecated prefix.
    """
    from Azure import get_vm_command

    mock_client = mocker.Mock()
    params = {"subscription_id": "sub-id", "resource_group_name": "rg1"}
    args = {"subscription_id": "sub-id", "resource_group_name": "rg1", "virtual_machine_name": "vm1", "expand": ""}

    mock_response = {
        "location": "eastus",
        "tags": {"env": "prod"},
        "properties": {
            "vmId": "vm123",
            "provisioningState": "Succeeded",
            "storageProfile": {"osDisk": {"diskSizeGB": 128, "osType": "Linux"}},
            "instanceView": {"statuses": [{"code": "PowerState/running", "displayStatus": "VM running"}]},
            "networkProfile": {"networkInterfaces": [{"id": "nic1"}]},
            "userData": "userdata",
        },
    }

    mocker.patch.object(mock_client, "get_vm_request", return_value=mock_response)
    mocker.patch("Azure.demisto.command", return_value="azure-vm-instance-details-get")

    result = get_vm_command(mock_client, params, args)

    mock_client.get_vm_request.assert_called_once_with("sub-id", "rg1", "vm1", expand="")

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.Compute"
    assert result.outputs_key_field == "name"
    assert result.outputs["properties"]["vmId"] == "vm123"
    assert result.outputs["properties"]["provisioningState"] == "Succeeded"
    assert result.outputs["properties"]["storageProfile"]["osDisk"]["osType"] == "Linux"
    assert result.outputs["properties"]["instanceView"]["statuses"][0]["displayStatus"] == "VM running"
    assert "vm1" in result.readable_output


def test_get_network_interface_command(mocker):
    """
    Given: A subscription, resource group, and network interface name.
    When: get_network_interface_command is called with these parameters.
    Then: It should call get_network_interface_request and return correct CommandResults
          with properly formatted network interface details.
    """
    from Azure import get_network_interface_command

    mock_client = mocker.Mock()
    mock_params = {"subscription_id": "sub-id", "resource_group_name": "rg1"}
    args = {"subscription_id": "sub-id", "resource_group_name": "rg1", "network_interface_name": "nic1"}

    mock_response = {
        "id": "/subscriptions/sub-id/resourceGroups/rg1/providers/Microsoft.Network/networkInterfaces/nic1",
        "name": "nic1",
        "location": "eastus",
        "properties": {
            "macAddress": "00:11:22:33:44:55",
            "primary": True,
            "networkSecurityGroup": {"id": "nsg-id"},
            "nicType": "Standard",
            "virtualMachine": {"id": "vm-id"},
            "dnsSettings": {"internalDomainNameSuffix": "internal.local"},
            "ipConfigurations": [
                {
                    "name": "ipconfig1",
                    "id": "ipconfig-id",
                    "properties": {"privateIPAddress": "10.0.0.4", "publicIPAddress": {"id": "public-ip-id"}},
                    "etag": 'W/"12345"',
                }
            ],
        },
    }

    mocker.patch.object(mock_client, "get_network_interface_request", return_value=mock_response)

    result = get_network_interface_command(mock_client, mock_params, args)

    mock_client.get_network_interface_request.assert_called_once_with("sub-id", "rg1", "nic1")

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.VirtualNetworks.NetworkInterfaces"
    assert result.outputs_key_field == "name"
    assert result.outputs["name"] == "nic1"
    assert result.outputs["properties"]["macAddress"] == "00:11:22:33:44:55"
    assert result.outputs["properties"]["ipConfigurations"][0]["properties"]["privateIPAddress"] == "10.0.0.4"
    assert result.outputs["properties"]["ipConfigurations"][0]["properties"]["publicIPAddress"]["id"] == "public-ip-id"
    assert result.outputs["properties"]["ipConfigurations"][0]["etag"] == "12345"  # etag cleaned
    assert result.outputs["properties"]["ipConfigurations"][0]["originalETag"] == 'W/"12345"'
    assert "nic1" in result.readable_output


def test_get_network_interface_command_deprecated(mocker):
    """
    Given: A subscription, resource group, and network interface name using the deprecated command.
    When: get_network_interface_command is called with the deprecated command name.
    Then: It should call get_network_interface_request and return correct CommandResults
          with the deprecated prefix.
    """
    from Azure import get_network_interface_command

    mock_client = mocker.Mock()
    mock_params = {"subscription_id": "sub-id", "resource_group_name": "rg1"}
    args = {"subscription_id": "sub-id", "resource_group_name": "rg1", "network_interface_name": "nic1"}

    mock_response = {
        "id": "/subscriptions/sub-id/resourceGroups/rg1/providers/Microsoft.Network/networkInterfaces/nic1",
        "name": "nic1",
        "location": "eastus",
        "properties": {
            "macAddress": "00:11:22:33:44:55",
            "primary": True,
            "networkSecurityGroup": {"id": "nsg-id"},
            "nicType": "Standard",
            "virtualMachine": {"id": "vm-id"},
            "dnsSettings": {"internalDomainNameSuffix": "internal.local"},
            "ipConfigurations": [
                {
                    "name": "ipconfig1",
                    "id": "ipconfig-id",
                    "properties": {"privateIPAddress": "10.0.0.4", "publicIPAddress": {"id": "public-ip-id"}},
                    "etag": 'W/"12345"',
                }
            ],
        },
    }

    mocker.patch.object(mock_client, "get_network_interface_request", return_value=mock_response)
    mocker.patch("Azure.demisto.command", return_value="azure-vm-network-interface-details-get")

    result = get_network_interface_command(mock_client, mock_params, args)

    mock_client.get_network_interface_request.assert_called_once_with("sub-id", "rg1", "nic1")

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.Network.Interfaces"
    assert result.outputs_key_field == "name"
    assert result.outputs["name"] == "nic1"


def test_get_single_ip_details_from_list_of_ip_details():
    """
    Given: A subscription, resource group, and public IP name.
    When: get_public_ip_details_command is called with these parameters.
    Then: It should call get_public_ip_details_request and return correct CommandResults.
    """
    from Azure import get_single_ip_details_from_list_of_ip_details

    list_of_ips = [
        {"properties": {"ipAddress": "1.1.1.1"}},
        {"properties": {"ipAddress": "2.2.2.2"}},
        {"properties": {"nested": {"ipAddress": "3.3.3.3"}}},
    ]

    ip1 = get_single_ip_details_from_list_of_ip_details(list_of_ips, "1.1.1.1")
    ip3 = get_single_ip_details_from_list_of_ip_details(list_of_ips, "3.3.3.3")
    ip_missing = get_single_ip_details_from_list_of_ip_details(list_of_ips, "4.4.4.4")

    assert ip1 == {"properties": {"ipAddress": "1.1.1.1"}}
    assert ip3 == {"properties": {"nested": {"ipAddress": "3.3.3.3"}}}
    assert ip_missing is None


def test_get_public_ip_details_command_with_resource_group(mocker):
    """
    Given: A subscription, resource group, and public IP name.
    When: get_public_ip_details_command is called with these parameters.
    Then: It should call get_public_ip_details_request and return correct CommandResults.
    """
    from Azure import get_public_ip_details_command

    mock_client = mocker.Mock()
    mock_params = {"subscription_id": "sub-id", "resource_group_name": "rg1"}
    args = {"subscription_id": "sub-id", "resource_group_name": "rg1", "address_name": "ip1"}

    mock_response = {
        "id": "/subscriptions/sub-id/resourceGroups/rg1/providers/Microsoft.Network/publicIPAddresses/ip1",
        "name": "ip1",
        "location": "eastus",
        "etag": 'W/"12345"',
        "properties": {
            "ipAddress": "1.2.3.4",
            "publicIPAddressVersion": "IPv4",
            "publicIPAllocationMethod": "Static",
            "ipConfiguration": {"id": "config-id"},
            "dnsSettings": {"domainNameLabel": "label1", "fqdn": "ip1.eastus.cloudapp.azure.com"},
        },
    }

    mocker.patch.object(mock_client, "get_public_ip_details_request", return_value=mock_response)

    result = get_public_ip_details_command(mock_client, mock_params, args)

    mock_client.get_public_ip_details_request.assert_called_once_with("sub-id", "rg1", "ip1")

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.VirtualNetworks.PublicIPAddresses"
    assert result.outputs_key_field == "id"
    assert result.outputs["properties"]["ipAddress"] == "1.2.3.4"
    assert result.outputs["properties"]["publicIPAddressVersion"] == "IPv4"
    assert result.outputs["properties"]["publicIPAllocationMethod"] == "Static"
    assert result.outputs["etag"] == "12345"
    assert result.outputs["originalETag"] == 'W/"12345"'
    assert "ip1" in result.readable_output


def test_get_public_ip_details_command_deprecated(mocker):
    """
    Given: A subscription, resource group, and public IP name using the deprecated command.
    When: get_public_ip_details_command is called with the deprecated command name.
    Then: It should call get_public_ip_details_request and return correct CommandResults
          with the deprecated prefix.
    """
    from Azure import get_public_ip_details_command

    mock_client = mocker.Mock()
    mock_params = {"subscription_id": "sub-id", "resource_group_name": "rg1"}
    args = {"subscription_id": "sub-id", "resource_group_name": "rg1", "address_name": "ip1"}

    mock_response = {
        "id": "/subscriptions/sub-id/resourceGroups/rg1/providers/Microsoft.Network/publicIPAddresses/ip1",
        "name": "ip1",
        "location": "eastus",
        "etag": 'W/"12345"',
        "properties": {
            "ipAddress": "1.2.3.4",
            "publicIPAddressVersion": "IPv4",
            "publicIPAllocationMethod": "Static",
            "ipConfiguration": {"id": "config-id"},
            "dnsSettings": {"domainNameLabel": "label1", "fqdn": "ip1.eastus.cloudapp.azure.com"},
        },
    }

    mocker.patch.object(mock_client, "get_public_ip_details_request", return_value=mock_response)
    mocker.patch("Azure.demisto.command", return_value="azure-vm-public-ip-details-get")

    result = get_public_ip_details_command(mock_client, mock_params, args)

    mock_client.get_public_ip_details_request.assert_called_once_with("sub-id", "rg1", "ip1")

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.Network.IPConfigurations"
    assert result.outputs_key_field == "id"
    assert "ip1" in result.readable_output


def test_get_public_ip_details_command_without_resource_group(mocker):
    """
    Given: A subscription and public IP name, but no resource group.
    When: get_public_ip_details_command is called.
    Then: It should call get_all_public_ip_details_request, find the matching IP, and return details.
    """
    from Azure import get_public_ip_details_command

    mock_client = mocker.Mock()
    mock_params = {"subscription_id": "sub-id"}
    args = {"subscription_id": "sub-id", "address_name": "ip1"}

    mock_all_ips = {
        "value": [
            {
                "id": "/subscriptions/sub-id/resourceGroups/rg1/providers/Microsoft.Network/publicIPAddresses/ip1",
                "name": "ip1",
                "location": "eastus",
                "etag": 'W/"999"',
                "properties": {
                    "ipAddress": "5.6.7.8",
                    "publicIPAddressVersion": "IPv4",
                    "publicIPAllocationMethod": "Dynamic",
                },
            },
            {
                "id": "/subscriptions/sub-id/resourceGroups/rg2/providers/Microsoft.Network/publicIPAddresses/ip2",
                "name": "ip2",
                "location": "westus",
                "etag": 'W/"888"',
                "properties": {
                    "ipAddress": "9.9.9.9",
                    "publicIPAddressVersion": "IPv6",
                    "publicIPAllocationMethod": "Static",
                },
            },
        ]
    }

    # Mock the client and helper functions
    mocker.patch.object(mock_client, "get_all_public_ip_details_request", return_value=mock_all_ips)
    mocker.patch("Azure.get_single_ip_details_from_list_of_ip_details", return_value=mock_all_ips["value"][0])

    result = get_public_ip_details_command(mock_client, mock_params, args)

    mock_client.get_all_public_ip_details_request.assert_called_once_with("sub-id")

    assert isinstance(result, CommandResults)
    assert result.outputs["properties"]["ipAddress"] == "5.6.7.8"
    assert result.outputs["etag"] == "999"
    assert result.outputs["originalETag"] == 'W/"999"'
    assert "ip1" in result.readable_output
    assert "rg1" in result.readable_output


def test_azure_billing_usage_list_command_success(mocker, client, mock_params):
    """
    Given: An Azure client and valid billing usage arguments.
    When: azure_billing_usage_list_command is called successfully.
    Then: It should return CommandResults with usage data and proper outputs.
    """
    from Azure import azure_billing_usage_list_command

    mock_response = {
        "value": [
            {
                "name": "usage-item-1",
                "properties": {
                    "product": "Virtual Machines",
                    "meterName": "D2s v3",
                    "paygCost": {"amount": 125.75},
                    "quantity": 24.5,
                    "billingPeriodStartDate": "2025-10-01T00:00:00.0000000Z",
                    "billingPeriodEndDate": "2025-10-01T23:59:59.0000000Z",
                },
            }
        ],
        "nextLink": "https://management.azure.com/subscriptions/test/providers/Microsoft.Consumption/usageDetails?$skiptoken=abc123",
    }
    mocker.patch.object(client, "http_request", return_value=mock_response)

    args = {"subscription_id": "test-subscription-id", "max_results": "50", "filter": "properties/usageStart ge '2023-10-01'"}
    params = mock_params

    result = azure_billing_usage_list_command(client, params, args)

    assert isinstance(result, CommandResults)
    assert "Azure Billing Usage" in result.readable_output
    assert "Azure.Billing.Usage(val.name && val.name == obj.name)" in result.outputs
    assert "Azure.Billing(true)" in result.outputs
    assert (
        "https://management.azure.com/subscriptions/test/providers/Microsoft.Consumption/usageDetails?$skiptoken=abc123"
        in result.outputs["Azure.Billing(true)"]["UsageNextToken"]
    )
    assert len(result.outputs["Azure.Billing.Usage(val.name && val.name == obj.name)"]) == 1
    assert (
        result.outputs["Azure.Billing.Usage(val.name && val.name == obj.name)"][0]["properties"]["product"] == "Virtual Machines"
    )
    assert result.raw_response == mock_response


def test_azure_billing_forecast_list_command_success(mocker, client, mock_params):
    """
    Given: An Azure client and valid billing forecast arguments.
    When: azure_billing_forecast_list_command is called successfully.
    Then: It should return CommandResults with forecast data and proper outputs.
    """
    from Azure import azure_billing_forecast_list_command

    # The current implementation expects a table-like response under properties with columns and rows,
    # and it calls client.billing_forecast_list (not http_request) directly.
    mock_response = {
        "properties": {
            "columns": [
                {"name": "UsageDate"},
                {"name": "CostStatus"},
                {"name": "Currency"},
                {"name": "Pre Tax Cost USD"},
            ],
            "rows": [
                [20231015, "Forecast", "USD", 250.50],
            ],
        }
    }
    mocker.patch.object(client, "billing_forecast_list", return_value=mock_response)

    args = {
        "subscription_id": "test-subscription-id",
        "type": "Usage",
        "aggregation_function_name": "Pre Tax Cost USD",
        "filter": "properties/UsageDate ge '2023-10-15'",
    }
    params = mock_params

    result = azure_billing_forecast_list_command(client, params, args)

    assert isinstance(result, CommandResults)
    assert "Azure Billing Forecast" in result.readable_output

    # Validate context structure and parsed forecasts
    assert "Azure.Billing.Forecast" in result.outputs
    forecast_ctx = result.outputs["Azure.Billing.Forecast"]
    assert isinstance(forecast_ctx, list)
    assert len(forecast_ctx) == 1

    row = forecast_ctx[0]
    # The command uses aggregation_function_name as a key in the result rows
    assert row["Pre Tax Cost USD"] == 250.50
    assert row["CostStatus"] == "Forecast"
    assert row["Currency"] == "USD"
    # UsageDate should be formatted as YYYY-MM-DD from 20231015
    assert row["UsageDate"] == "2023-10-15"

    # Raw response should be the original mock response
    assert result.raw_response == mock_response


def test_azure_billing_budgets_list_command_success(mocker, client, mock_params):
    """
    Given: An Azure client and valid billing budgets arguments.
    When: azure_billing_budgets_list_command is called successfully.
    Then: It should return CommandResults with budget data and proper outputs.
    """
    from Azure import azure_billing_budgets_list_command

    mock_response = {
        "value": [
            {
                "name": "test-budget",
                "type": "Microsoft.Consumption/budgets",
                "properties": {
                    "timePeriod": {"startDate": "2023-10-01T00:00:00Z", "endDate": "2023-10-31T23:59:59Z"},
                    "amount": 1000.0,
                    "currentSpend": {"amount": 750.25},
                },
            }
        ]
    }
    mocker.patch.object(client, "http_request", return_value=mock_response)

    args = {"subscription_id": "test-subscription-id"}
    params = mock_params

    result = azure_billing_budgets_list_command(client, params, args)

    assert isinstance(result, CommandResults)
    assert "Azure Budgets" in result.readable_output
    assert "Azure.Billing.Budget" in result.outputs
    assert len(result.outputs["Azure.Billing.Budget"]) == 1
    assert result.outputs["Azure.Billing.Budget"][0]["name"] == "test-budget"
    assert result.outputs["Azure.Billing.Budget"][0]["properties"]["amount"] == 1000.0
    assert result.outputs["Azure.Billing.Budget"][0]["properties"]["currentSpend"]["amount"] == 750.25
    assert result.raw_response == mock_response


def test_azure_billing_budgets_list_command_single_budget(mocker, client, mock_params):
    """
    Given: An Azure client and arguments for retrieving a single budget by name.
    When: azure_billing_budgets_list_command is called with budget_name parameter.
    Then: It should return CommandResults with single budget data.
    """
    from Azure import azure_billing_budgets_list_command

    mock_response = {
        "name": "specific-budget",
        "type": "Microsoft.Consumption/budgets",
        "properties": {
            "timePeriod": {"startDate": "2023-11-01T00:00:00Z", "endDate": "2023-11-30T23:59:59Z"},
            "amount": 500.0,
            "currentSpend": {"amount": 200.75},
        },
    }
    mocker.patch.object(client, "http_request", return_value=mock_response)

    args = {"subscription_id": "test-subscription-id", "budget_name": "specific-budget"}
    params = mock_params

    result = azure_billing_budgets_list_command(client, params, args)

    assert isinstance(result, CommandResults)
    assert "Azure Budgets" in result.readable_output
    assert "Azure.Billing.Budget" in result.outputs
    assert len(result.outputs["Azure.Billing.Budget"]) == 1
    assert result.outputs["Azure.Billing.Budget"][0]["name"] == "specific-budget"
    assert result.outputs["Azure.Billing.Budget"][0]["properties"]["amount"] == 500.0
    assert result.raw_response == mock_response


def test_azure_billing_usage_list_command_no_next_token(mocker, client, mock_params):
    """
    Given: An Azure client with response containing no next token.
    When: azure_billing_usage_list_command is called successfully.
    Then: It should return CommandResults without next token in outputs.
    """
    from Azure import azure_billing_usage_list_command

    mock_response = {
        "value": [
            {
                "name": "usage-item-2",
                "properties": {
                    "product": "Storage",
                    "paygCost": {"amount": 15.25},
                    "quantity": 100.0,
                    "billingPeriodStartDate": "2025-10-01T00:00:00.0000000Z",
                    "billingPeriodEndDate": "2025-10-02T23:59:59.0000000Z",
                },
            }
        ]
    }
    mocker.patch.object(client, "http_request", return_value=mock_response)

    args = {"subscription_id": "test-subscription-id", "max_results": "10"}
    params = mock_params

    result = azure_billing_usage_list_command(client, params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs["Azure.Billing(true)"]["UsageNextToken"] == ""
    assert "Next Page Token" not in result.readable_output
    assert result.outputs["Azure.Billing.Usage(val.name && val.name == obj.name)"][0]["properties"]["product"] == "Storage"


def test_azure_billing_usage_list_command_with_pagination_token(mocker, client, mock_params):
    """
    Given: An Azure client and arguments with next page token.
    When: azure_billing_usage_list_command is called with pagination token.
    Then: It should include the token in the request parameters.
    """
    from Azure import azure_billing_usage_list_command

    mock_response = {
        "value": [
            {
                "name": "usage-item-page-2",
                "properties": {
                    "product": "Networking",
                    "paygCost": {"amount": 5.50},
                    "quantity": 10.0,
                    "billingPeriodStartDate": "2025-10-04T00:00:00.0000000Z",
                    "billingPeriodEndDate": "2025-10-04T23:59:59.0000000Z",
                },
            }
        ]
    }
    mocker.patch.object(client, "http_request", return_value=mock_response)

    args = {
        "subscription_id": "test-subscription-id",
        "next_page_token": "https://management.azure.com/subscriptions/test-subscription-id/providers/"
        "Microsoft.Consumption/usageDetails?api-version=2024-08-01&$skiptoken=existing-skiptoken",
    }
    params = mock_params

    result = azure_billing_usage_list_command(client, params, args)

    # Verify the token was passed to the client
    client.http_request.assert_called_once()
    call_args = client.http_request.call_args[1]
    assert call_args["params"].keys() == {"api-version"}

    assert isinstance(result, CommandResults)
    assert result.outputs["Azure.Billing.Usage(val.name && val.name == obj.name)"][0]["properties"]["product"] == "Networking"


def test_parse_forecast_table_to_dict_success():
    """
    Given: A table-like Azure Cost Management response with columns and rows.
    When: parse_forecast_table_to_dict is invoked.
    Then: It should return a list of dict rows mapping column names to values.
    """
    from Azure import parse_forecast_table_to_dict

    response = {
        "properties": {
            "columns": [
                {"name": "UsageDate"},
                {"name": "CostUSD"},
                {"name": "CostStatus"},
            ],
            "rows": [
                ["2025-10-01", 12.34, "Forecast"],
                ["2025-10-02", 56.78, "Actual"],
            ],
        }
    }

    parsed = parse_forecast_table_to_dict(response)
    assert isinstance(parsed, list)
    assert parsed[0]["UsageDate"] == "2025-10-01"
    assert parsed[0]["CostUSD"] == 12.34
    assert parsed[0]["CostStatus"] == "Forecast"
    assert parsed[1]["UsageDate"] == "2025-10-02"


def test_parse_forecast_table_to_dict_mismatch_row_length(mocker):
    """
    Given: Response where one row length doesn't match columns length.
    When: parse_forecast_table_to_dict runs.
    Then: It should skip the mismatched row and parse the valid one.
    """
    from Azure import parse_forecast_table_to_dict

    mocker.patch.object(demisto, "debug")

    response = {
        "properties": {
            "columns": [{"name": "A"}, {"name": "B"}],
            "rows": [
                [1],  # mismatched (len 1 vs 2 columns) -> should be skipped
                [2, 3],  # valid
            ],
        }
    }

    parsed = parse_forecast_table_to_dict(response)
    assert parsed == [{"A": 2, "B": 3}]


def test_parse_forecast_table_to_dict_malformed_raises():
    """
    Given: Malformed response (columns missing 'name').
    When: parse_forecast_table_to_dict runs.
    Then: It should raise DemistoException.
    """
    from Azure import parse_forecast_table_to_dict, DemistoException

    bad_response = {
        "properties": {
            "columns": [{"wrong": "UsageDate"}],  # will cause KeyError in parsing
            "rows": [["2025-10-01"]],
        }
    }

    with pytest.raises(DemistoException):
        parse_forecast_table_to_dict(bad_response)


def test_remove_query_param_from_url_basic():
    """
    Given: A URL with multiple query parameters including duplicates for a key.
    When: remove_query_param_from_url is used to remove that key.
    Then: The resulting URL should not contain the removed parameter and others remain.
    """
    from Azure import remove_query_param_from_url
    from urllib.parse import urlparse, parse_qs

    url = "https://example.com/path?a=1&b=2&b=3&c=x"
    out = remove_query_param_from_url(url, "b")
    parsed = urlparse(out)
    qs = parse_qs(parsed.query)
    assert "b" not in qs
    assert qs == {"a": ["1"], "c": ["x"]}


def test_remove_query_param_from_url_param_absent():
    """
    Given: A URL without the specified parameter.
    When: remove_query_param_from_url is called.
    Then: The URL query mapping remains logically the same.
    """
    from Azure import remove_query_param_from_url
    from urllib.parse import urlparse, parse_qs

    url = "https://example.com/path?a=1&c=x"
    out = remove_query_param_from_url(url, "b")
    assert parse_qs(urlparse(out).query) == {"a": ["1"], "c": ["x"]}


def test_remove_query_param_from_url_no_query():
    """
    Given: A URL without any query string.
    When: remove_query_param_from_url is called.
    Then: The URL remains unchanged.
    """
    from Azure import remove_query_param_from_url

    url = "https://example.com/path"
    out = remove_query_param_from_url(url, "b")
    assert out == url


def test_storage_container_set_headers(mocker):
    """
    Given: An Azure client instance
    When: The storage_container_set_headers function is called
    Then: The headers should be properly set with the correct values
    """
    # Create a client instance
    client = AzureClient()

    # Mock datetime to get consistent test results
    mock_datetime = mocker.patch("Azure.dt.datetime")
    mock_datetime.utcnow.return_value.strftime.return_value = "Wed, 17 Nov 2025 09:30:00 GMT"

    # Call the function
    client.storage_container_set_headers(custom_headers={"x-custom-header": "test-value"})

    # Verify headers were set correctly
    expected_headers = {
        "x-ms-version": "2023-11-03",
        "x-ms-date": "Wed, 17 Nov 2025 09:30:00 GMT",
        "x-custom-header": "test-value",
    }

    assert client.headers == expected_headers
    mock_datetime.utcnow.assert_called_once()
    mock_datetime.utcnow.return_value.strftime.assert_called_once_with(STORAGE_DATE_FORMAT)


def test_create_set_tags_request_body():
    """
    Given: A dictionary of tags
    When: The create_set_tags_request_body function is called
    Then: The function should return a properly formatted XML string
    """
    # Test data
    tags = {"key1": "value1", "key2": "value2"}

    # Call the function
    result = create_set_tags_request_body(tags)

    # Verify the result is bytes
    assert isinstance(result, bytes)

    # Convert to string for easier assertion
    result_str = result.decode("utf-8")

    # Verify XML structure
    assert "<?xml version='1.0' encoding='utf-8'?>" in result_str
    assert "<Tags>" in result_str
    assert "<TagSet>" in result_str
    assert "<Tag>" in result_str
    assert "<Key>key1</Key>" in result_str
    assert "<Value>value1</Value>" in result_str
    assert "<Key>key2</Key>" in result_str
    assert "<Value>value2</Value>" in result_str

    # Parse XML to verify structure
    import xml.etree.ElementTree as ET

    root = ET.fromstring(result)

    # Check structure
    assert root.tag == "Tags"
    tag_set = root.find("TagSet")
    assert tag_set is not None

    # Check tags
    tags_elements = tag_set.findall("Tag")
    assert len(tags_elements) == 2

    # Check first tag
    tag1 = tags_elements[0]
    assert tag1.find("Key").text in ["key1", "key2"]
    if tag1.find("Key").text == "key1":
        assert tag1.find("Value").text == "value1"
    else:
        assert tag1.find("Value").text == "value2"


def test_nsg_security_rules_list_command_success(mocker):
    """
    Given: The command arguments.
    When: Calling azure-nsg-security-rules-list command.
    Then: The command should successfully process and return network security rules.
    """
    mock_client = mocker.Mock()
    mock_response = {
        "value": [
            {
                "name": "rule1",
                "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg1"
                "/securityRules/rule1",
                "properties": {"direction": "Inbound", "priority": 100, "access": "Allow"},
            },
            {
                "name": "rule2",
                "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg1"
                "/securityRules/rule2",
                "properties": {"direction": "Outbound", "priority": 200, "access": "Deny"},
            },
        ]
    }
    mock_client.list_security_rules.return_value = mock_response

    params = {}
    args = {"subscription_id": "test-sub-id", "resource_group_name": "test-rg", "network_security_group_name": "test-nsg"}

    result = nsg_security_rules_list_command(mock_client, params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs == mock_response["value"]
    assert "Security Groups List" in result.readable_output
    assert "rule1" in result.readable_output
    assert "rule2" in result.readable_output
    mock_client.list_security_rules.assert_called_once_with("test-sub-id", "test-rg", "test-nsg")


def test_nsg_security_rules_list_command_deprecated(mocker):
    """
    Given: The command arguments using the deprecated command.
    When: Calling azure-nsg-security-rules-list command with the deprecated command name.
    Then: The command should successfully process and return network security rules with the deprecated prefix.
    """
    mock_client = mocker.Mock()
    mock_response = {
        "value": [
            {
                "name": "rule1",
                "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg1"
                "/securityRules/rule1",
                "properties": {"direction": "Inbound", "priority": 100, "access": "Allow"},
            },
            {
                "name": "rule2",
                "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg1"
                "/securityRules/rule2",
                "properties": {"direction": "Outbound", "priority": 200, "access": "Deny"},
            },
        ]
    }
    mock_client.list_security_rules.return_value = mock_response

    params = {}
    args = {"subscription_id": "test-sub-id", "resource_group_name": "test-rg", "network_security_group_name": "test-nsg"}

    mocker.patch("Azure.demisto.command", return_value="azure-nsg-security-rules-list")

    result = nsg_security_rules_list_command(mock_client, params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.NSGRule"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_response["value"]


def test_nsg_security_rules_list_command_empty_response(mocker):
    """
    Given: The command arguments.
    When: Calling azure-nsg-security-rules-list command.
    Then: The command should successfully process and return an empty list of network security rules.
    """
    mock_client = mocker.Mock()
    mock_client.list_security_rules.return_value = {"value": []}

    params = {}
    args = {"subscription_id": "test-sub-id", "resource_group_name": "test-rg", "network_security_group_name": "test-nsg"}

    result = nsg_security_rules_list_command(mock_client, params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs == []
    assert result.raw_response == []


def test_nsg_security_rules_list_command_no_value_key(mocker):
    """
    Given: The command arguments.
    When: Calling azure-nsg-security-rules-list command.
    Then: The command should return an empty list.
    """
    mock_client = mocker.Mock()
    mock_client.list_security_rules.return_value = {}

    params = {}
    args = {"network_security_group_name": "test-nsg", "subscription_id": "test-sub-id", "resource_group_name": "test-rg"}

    result = nsg_security_rules_list_command(mock_client, params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs == []


def test_nsg_security_rules_list_command_missing_properties(mocker):
    """
    Given: The command arguments.
    When: Calling azure-nsg-security-rules-list command.
    Then: Test handling of rules with missing properties. The command should successfully process and return network
    security rules.
    """
    mock_client = mocker.Mock()
    mock_response = {
        "value": [
            {
                "name": "rule1",
                "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg1"
                "/securityRules/rule1",
            },
            {
                "name": "rule2",
                "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg1"
                "/securityRules/rule2",
                "properties": {},
            },
        ]
    }
    mock_client.list_security_rules.return_value = mock_response

    params = {}
    args = {"subscription_id": "test-sub-id", "resource_group_name": "test-rg", "network_security_group_name": "test-nsg"}

    result = nsg_security_rules_list_command(mock_client, params, args)

    assert isinstance(result, CommandResults)
    assert len(result.outputs) == 2


def test_storage_blob_service_properties_set_command_new(mocker, client, mock_params):
    """
    Given: An Azure client and a request to set blob service properties.
    When: The storage_blob_service_properties_set_command function is called with valid parameters with
        azure-storage-blob-service-property-set.
    Then: The function should return the updated blob service properties in the expected format,
        including backward compatibility outputs.
    """
    from Azure import storage_blob_service_properties_set_command

    # Prepare mock response
    properties_response = {
        "name": "default",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Storage/storageAccounts/teststorage/blobServices"
        "/default",
        "properties": {"deleteRetentionPolicy": {"enabled": True, "days": 7}},
    }

    mocker.patch.object(client, "storage_blob_service_properties_set_request", return_value=properties_response)
    mocker.patch("Azure.demisto.command", return_value="azure-storage-blob-service-property-set")

    # Call the function
    args = {"account_name": "teststorage", "delete_rentention_policy_enabled": "true", "delete_rentention_policy_days": "7"}

    result = storage_blob_service_properties_set_command(client, mock_params, args)

    assert result.outputs_prefix == "Azure.Storage.BlobServices"
    assert result.outputs_key_field == "id"
    assert result.outputs == properties_response
    assert result.raw_response == properties_response


def test_storage_blob_service_properties_get_command_new(mocker):
    """
    Given: An Azure client mock and the get_blob_service_properties.json file.
    When: storage_blob_service_properties_get_command is called with azure-storage-blob-service-property-get.
    Then: The CommandResults should have correct outputs, readable_output, and metadata, including backward compatibility outputs.
    """
    from Azure import storage_blob_service_properties_get_command

    mock_response = util_load_json("test_data/get_blob_service_properties.json")

    mock_client = mocker.Mock()
    mock_client.storage_blob_service_properties_get_request.return_value = mock_response
    mocker.patch("Azure.demisto.command", return_value="azure-storage-blob-service-property-get")

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}
    args = {"account_name": "teststorage"}

    result = storage_blob_service_properties_get_command(mock_client, params, args)

    assert result.outputs_prefix == "Azure.Storage.BlobServices"
    assert result.outputs_key_field == "id"
    assert result.outputs == mock_response
    assert result.raw_response == mock_response


def test_create_network_security_group(mocker, client):
    """
    Given: An Azure client and a request to create a network security group.
    When: The create_network_security_group function is called with valid parameters.
    Then: The function should return the created network security group information in the expected format.
    """
    # Prepare mock response
    nsg_response = {
        "name": "test-nsg",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-nsg",
        "location": "eastus",
        "properties": {},
    }

    mocker.patch.object(client, "http_request", return_value=nsg_response)

    result = client.create_network_security_group(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        security_group_name="test-nsg",
        location="eastus",
    )

    assert result == nsg_response
    client.http_request.assert_called_once_with(
        method="PUT",
        full_url="https://management.azure.com/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-nsg",
        params={"api-version": NSG_API_VERSION},
        json_data={"location": "eastus"},
    )


def test_create_network_security_group_error(mocker, client):
    """
    Given: An Azure client and a request to create a network security group.
    When: The create_network_security_group function is called and an exception is raised.
    Then: The function should call handle_azure_error.
    """
    mocker.patch.object(client, "http_request", side_effect=Exception("test error"))
    mocker.patch.object(client, "handle_azure_error")

    client.create_network_security_group(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        security_group_name="test-nsg",
        location="eastus",
    )

    client.handle_azure_error.assert_called_once()


def test_list_vm_request(mocker, client):
    """
    Given: An Azure client and a request to list virtual machines.
    When: The list_vm_request function is called with valid parameters.
    Then: The function should return the list of virtual machines in the expected format.
    """
    # Prepare mock response
    vm_response = {
        "value": [
            {
                "name": "test-vm",
                "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Compute/virtualMachines/test-vm",
                "location": "eastus",
                "properties": {},
            }
        ]
    }

    mocker.patch.object(client, "http_request", return_value=vm_response)

    result = client.list_vm_request(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        next_token="",
    )

    assert result == vm_response
    client.http_request.assert_called_once_with(
        method="GET",
        full_url="https://management.azure.com/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Compute/virtualMachines",
        params={"api-version": "2025-04-01"},
    )


def test_list_vm_request_with_next_token(mocker, client):
    """
    Given: An Azure client and a request to list virtual machines with a next token.
    When: The list_vm_request function is called with a next token.
    Then: The function should return the list of virtual machines using the next token.
    """
    # Prepare mock response
    vm_response = {
        "value": [
            {
                "name": "test-vm2",
                "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Compute/virtualMachines/test-vm2",
                "location": "eastus",
                "properties": {},
            }
        ]
    }

    mocker.patch.object(client, "http_request", return_value=vm_response)

    result = client.list_vm_request(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        next_token="https://management.azure.com/next-page-url",
    )

    assert result == vm_response
    client.http_request.assert_called_once_with(
        method="GET",
        full_url="https://management.azure.com/next-page-url",
        params={},
    )


def test_list_vm_request_error(mocker, client):
    """
    Given: An Azure client and a request to list virtual machines.
    When: The list_vm_request function is called and an exception is raised.
    Then: The function should call handle_azure_error.
    """
    mocker.patch.object(client, "http_request", side_effect=Exception("test error"))
    mocker.patch.object(client, "handle_azure_error")

    client.list_vm_request(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        next_token="",
    )

    client.handle_azure_error.assert_called_once()


def test_update_network_interface_request(mocker, client):
    """
    Given: An Azure client and a request to update a network interface.
    When: The update_network_interface_request function is called with valid parameters.
    Then: The function should return the updated network interface information in the expected format.
    """
    # Prepare mock response
    network_interface_response = {
        "name": "test-nic",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkInterfaces/test-nic",
        "properties": {"ipConfigurations": []},
    }

    mocker.patch.object(client, "http_request", return_value=network_interface_response)

    result = client.update_network_interface_request(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        interface_name="test-nic",
        network_interface_data={"properties": {"ipConfigurations": []}},
    )

    assert result == network_interface_response
    client.http_request.assert_called_once_with(
        method="PUT",
        full_url="https://management.azure.com/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkInterfaces/test-nic",
        params={"api-version": "2023-05-01"},
        json_data={"properties": {"ipConfigurations": []}},
    )


def test_update_network_interface_request_error(mocker, client):
    """
    Given: An Azure client and a request to update a network interface.
    When: The update_network_interface_request function is called and an exception is raised.
    Then: The function should call handle_azure_error.
    """
    mocker.patch.object(client, "http_request", side_effect=Exception("test error"))
    mocker.patch.object(client, "handle_azure_error")

    client.update_network_interface_request(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        interface_name="test-nic",
        network_interface_data={"properties": {"ipConfigurations": []}},
    )

    client.handle_azure_error.assert_called_once()


def test_nsg_security_group_create_command(mocker, client, mock_params):
    """
    Given: An Azure client and a request to create a network security group.
    When: The nsg_security_group_create_command function is called with valid parameters.
    Then: The function should return the created network security group information in the expected format.
    """
    from Azure import nsg_security_group_create_command

    # Prepare mock response
    nsg_response = {
        "name": "test-nsg",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-nsg",
        "location": "eastus",
        "type": "Microsoft.Network/networkSecurityGroups",
        "etag": 'W/"test-etag"',
        "properties": {},
    }

    mocker.patch.object(client, "create_network_security_group", return_value=nsg_response)

    args = {
        "subscription_id": "sub-id",
        "resource_group_name": "test-rg",
        "security_group_name": "test-nsg",
        "location": "eastus",
    }

    result = nsg_security_group_create_command(client=client, params=mock_params, args=args)

    assert result.outputs_prefix == "Azure.VirtualNetworks.SecurityGroups"
    assert result.outputs_key_field == "id"
    assert result.outputs == {
        "name": "test-nsg",
        "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/networkSecurityGroups/test-nsg",
        "location": "eastus",
        "type": "Microsoft.Network/networkSecurityGroups",
        "etag": "test-etag",
        "originalETag": 'W/"test-etag"',
        "properties": {},
    }
    assert "The network security group test-nsg was created successfully" in result.readable_output
    client.create_network_security_group.assert_called_once_with(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        security_group_name="test-nsg",
        location="eastus",
    )


def test_list_vm_command_success(mocker):
    """
    Given:
        - Valid arguments for listing virtual machines.
    When:
        - Calling list_vm_command.
    Then:
        - Ensure the command returns the expected CommandResults object with the correct outputs.
    """
    from Azure import list_vm_command

    client = mocker.MagicMock()
    client.list_vm_request.return_value = {"value": [{"id": "vm1", "name": "test-vm"}], "nextLink": "next_token_value"}

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
    }
    params = {}

    result = list_vm_command(client, params, args)

    assert result.outputs == {
        "Azure.Compute.VirtualMachines(val.id && val.id == obj.id)": [{"id": "vm1", "name": "test-vm"}],
        "Azure.Compute(true)": {"VirtualMachinesNextToken": "next_token_value"},
    }
    client.list_vm_request.assert_called_once_with("sub1", "rg1", "")


def test_list_vm_command_no_vms(mocker):
    """
    Given:
        - Valid arguments but no virtual machines are returned.
    When:
        - Calling list_vm_command.
    Then:
        - Ensure the command returns a CommandResults object with a "No Virtual Machines found." message.
    """
    from Azure import list_vm_command

    client = mocker.MagicMock()
    client.list_vm_request.return_value = {"value": []}

    args = {"subscription_id": "sub1", "resource_group_name": "rg1"}
    params = {}

    result = list_vm_command(client, params, args)

    assert result.readable_output == "No Virtual Machines found."
    client.list_vm_request.assert_called_once_with("sub1", "rg1", "")


def test_network_interface_update_command_success(mocker):
    """
    Given:
        - Valid arguments for updating a network interface.
    When:
        - Calling network_interface_update_command.
    Then:
        - Ensure the command returns the expected CommandResults object with the correct outputs.
    """
    from Azure import network_interface_update_command

    client = mocker.MagicMock()
    client.get_network_interface_request.return_value = {
        "id": "nic1",
        "name": "test-nic",
        "location": "eastus",
        "properties": {"enableIPForwarding": False, "enableAcceleratedNetworking": False},
    }
    client.update_network_interface_request.return_value = {
        "id": "nic1",
        "name": "test-nic",
        "location": "eastus",
        "etag": 'W/"etag-value"',
        "properties": {
            "enableIPForwarding": True,
            "enableAcceleratedNetworking": True,
            "dnsSettings": {"internalDnsNameLabel": "test-label", "dnsServers": ["1.1.1.1"]},
        },
    }

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "network_interface_name": "test-nic",
        "enable_ip_forwarding": "true",
        "enable_accelerate_networking": "true",
        "internal_dns_name_label": "test-label",
        "dns_servers": "1.1.1.1",
    }
    params = {}

    result = network_interface_update_command(client, params, args)

    assert result.outputs == {
        "id": "nic1",
        "name": "test-nic",
        "location": "eastus",
        "etag": "etag-value",
        "originalETag": 'W/"etag-value"',
        "properties": {
            "enableIPForwarding": True,
            "enableAcceleratedNetworking": True,
            "dnsSettings": {"internalDnsNameLabel": "test-label", "dnsServers": ["1.1.1.1"]},
        },
    }
    assert result.outputs_prefix == "Azure.VirtualNetworks.NetworkInterfaces"
    assert result.outputs_key_field == "id"
    client.get_network_interface_request.assert_called_once_with("sub1", "rg1", "test-nic")
    client.update_network_interface_request.assert_called_once_with(
        subscription_id="sub1",
        resource_group_name="rg1",
        interface_name="test-nic",
        network_interface_data={
            "id": "nic1",
            "name": "test-nic",
            "location": "eastus",
            "properties": {
                "enableIPForwarding": True,
                "enableAcceleratedNetworking": True,
                "dnsSettings": {"internalDnsNameLabel": "test-label", "dnsServers": ["1.1.1.1"]},
            },
        },
    )


def test_network_interface_update_command_add_nsg(mocker):
    """
    Given:
        - Valid arguments for updating a network interface, including adding a new NSG.
    When:
        - Calling network_interface_update_command.
    Then:
        - Ensure the command adds the NSG to the properties.
    """
    from Azure import network_interface_update_command

    client = mocker.MagicMock()
    client.get_network_interface_request.return_value = {"id": "nic1", "name": "test-nic", "location": "eastus", "properties": {}}
    client.update_network_interface_request.return_value = {
        "id": "nic1",
        "name": "test-nic",
        "location": "eastus",
        "etag": 'W/"etag-value"',
        "properties": {
            "networkSecurityGroup": {
                "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg1"
            }
        },
    }

    expected_updated_nic = {
        "id": "nic1",
        "name": "test-nic",
        "location": "eastus",
        "properties": {
            "networkSecurityGroup": {
                "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg1"
            }
        },
    }

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "network_interface_name": "test-nic",
        "network_security_group_name": "nsg1",
    }
    params = {}

    result = network_interface_update_command(client, params, args)

    assert (
        result.outputs.get("properties", {}).get("networkSecurityGroup", {}).get("id")
        == "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg1"
    )
    client.get_network_interface_request.assert_called_once_with("sub1", "rg1", "test-nic")
    client.update_network_interface_request.assert_called_once_with(
        subscription_id="sub1", resource_group_name="rg1", interface_name="test-nic", network_interface_data=expected_updated_nic
    )


def test_network_interface_update_command_remove_nsg(mocker):
    """
    Given:
        - Valid arguments for updating a network interface, including removing the NSG.
    When:
        - Calling network_interface_update_command.
    Then:
        - Ensure the command removes the NSG from the properties.
    """
    from Azure import network_interface_update_command

    client = mocker.MagicMock()
    client.get_network_interface_request.return_value = {
        "id": "nic1",
        "name": "test-nic",
        "location": "eastus",
        "properties": {"networkSecurityGroup": {"id": "nsg1"}},
    }
    client.update_network_interface_request.return_value = {
        "id": "nic1",
        "name": "test-nic",
        "location": "eastus",
        "etag": 'W/"etag-value"',
        "properties": {},
    }

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "network_interface_name": "test-nic",
        "remove_network_security_group": "yes",
    }
    params = {}

    result = network_interface_update_command(client, params, args)

    assert "networkSecurityGroup" not in result.outputs.get("properties", {})
    client.get_network_interface_request.assert_called_once_with("sub1", "rg1", "test-nic")
    client.update_network_interface_request.assert_called_once_with(
        subscription_id="sub1",
        resource_group_name="rg1",
        interface_name="test-nic",
        network_interface_data={
            "id": "nic1",
            "name": "test-nic",
            "location": "eastus",
            "properties": {},
        },
    )


def test_network_interface_update_command_conflict_nsg(mocker):
    """
    Given:
        - Conflicting arguments for updating a network interface (both setting and removing NSG).
    When:
        - Calling network_interface_update_command.
    Then:
        - Ensure the command raises a DemistoException.
    """
    from Azure import network_interface_update_command
    from CommonServerPython import DemistoException
    import pytest

    client = mocker.MagicMock()

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "network_interface_name": "test-nic",
        "network_security_group_name": "nsg1",
        "remove_network_security_group": "yes",
    }
    params = {}

    with pytest.raises(
        DemistoException, match="The remove_network_security_group option cannot be used with network_security_group_name."
    ):
        network_interface_update_command(client, params, args)


def test_test_module_device_code_flow(mocker):
    """
    Given: A client configured with the Device Code authentication type.
    When: test_module is called (Test button).
    Then: A DemistoException is raised, because the Device Code token lives in the saved instance
          context and the Test button cannot validate it. The user is directed to `!azure-auth-test`.
          No API call is made.
    """
    client = AzureClient(app_id="test_app_id", connection_type="Device Code")
    mock_http = mocker.patch.object(client, "http_request", return_value={})

    with pytest.raises(DemistoException) as excinfo:
        AzureIntegration._test_connectivity(client)

    assert "azure-auth-test" in str(excinfo.value)
    mock_http.assert_not_called()


def test_test_module_authorization_code_flow(mocker):
    """
    Given: A client configured with the Authorization Code authentication type.
    When: test_module is called (Test button).
    Then: It validates directly via the roleAssignments call (the authorization code is in the
          instance parameters, so a token can be obtained on demand) and returns "ok".
    """
    client = AzureClient(app_id="test_app_id", connection_type="Authorization Code")
    mock_http = mocker.patch.object(client, "http_request", return_value={})

    assert AzureIntegration._test_connectivity(client) == "ok"
    mock_http.assert_called_once()


def test_test_module_client_credentials_ok(mocker, client):
    """
    Given: A client configured with the Client Credentials flow (default) and a successful API call.
    When: test_module is called.
    Then: It returns "ok".
    """
    mocker.patch.object(client, "connection_type", "Client Credentials")
    mocker.patch.object(client, "http_request", return_value={})

    assert AzureIntegration._test_connectivity(client) == "ok"


def test_test_module_managed_identities_uses_resource_groups(mocker):
    """
    Given: A client configured with the Azure Managed Identities authentication type.
    When: test_module is called (Test button).
    Then: It validates via the lightweight resource-groups list call (not the roleAssignments call),
          because a Managed Identity often lacks the roleAssignments/read permission while still being
          able to run other commands. It returns "ok".
    """
    client = AzureClient(app_id="test_app_id", connection_type="Azure Managed Identities")
    client.subscription_id = "sub-123"
    mock_http = mocker.patch.object(client, "http_request", return_value={})

    assert AzureIntegration._test_connectivity(client) == "ok"

    mock_http.assert_called_once()
    _, kwargs = mock_http.call_args
    assert kwargs["full_url"].endswith("/subscriptions/sub-123/resourcegroups")
    assert "roleAssignments" not in kwargs["full_url"]


def test_test_connection_success(mocker, client):
    """
    Given: A client whose MicrosoftClient can fetch an access token.
    When: The azure-auth-test command runs through AzureIntegration.execute_auth_command.
    Then: A success message is returned.
    """
    mocker.patch("COOCApiModule.get_connector_id", return_value=None)
    mocker.patch.object(AzureIntegration, "get_client", return_value=client)
    mocker.patch.object(client.ms_client, "get_access_token")

    assert "Success" in AzureIntegration("azure-auth-test", {}, {}).execute_auth_command()


def test_start_auth(mocker, client):
    """
    Given: A client.
    When: The azure-auth-start command runs through AzureIntegration.execute_auth_command.
    Then: It returns CommandResults wrapping the MicrosoftClient start_auth output.
    """
    mocker.patch("COOCApiModule.get_connector_id", return_value=None)
    mocker.patch.object(AzureIntegration, "get_client", return_value=client)
    mocker.patch.object(client.ms_client, "start_auth", return_value="follow these steps")

    result = AzureIntegration("azure-auth-start", {}, {}).execute_auth_command()

    assert result.readable_output == "follow these steps"


def test_complete_auth(mocker, client):
    """
    Given: A client.
    When: The azure-auth-complete command runs through AzureIntegration.execute_auth_command.
    Then: It fetches the access token and returns a success message.
    """
    mocker.patch("COOCApiModule.get_connector_id", return_value=None)
    mocker.patch.object(AzureIntegration, "get_client", return_value=client)
    mock_get_token = mocker.patch.object(client.ms_client, "get_access_token")

    result = AzureIntegration("azure-auth-complete", {}, {}).execute_auth_command()

    mock_get_token.assert_called_once()
    assert "completed successfully" in result


def test_get_azure_client_device_code_no_secret(mocker, mock_params):
    """
    Given: Marketplace path (no connector) with the Device Code flow and no Client Secret.
    When: get_azure_client is called.
    Then: It does NOT raise the missing-secret error and builds a client with the Device Code connection type.
    """
    mocker.patch("COOCApiModule.get_connector_id", return_value=None)
    mocker.patch("AzureCOOCApiModule.get_azure_managed_identities_client_id", return_value=None)
    mock_azure_client = mocker.patch("Azure.AzureClient", return_value=mocker.Mock())

    params = mock_params.copy()
    params["credentials"] = {}
    params["auth_type"] = "Device Code"

    get_azure_client(params, {}, "azure-nsg-security-rule-update")

    # The connection_type must be propagated to the client (no missing-secret exception raised).
    _, kwargs = mock_azure_client.call_args
    assert kwargs["connection_type"] == "Device Code"


def test_get_azure_client_marketplace_storage_scope(mocker, mock_params):
    """
    Given: Marketplace path (no connector), Client Credentials, and a storage-container command.
    When: get_azure_client is called.
    Then: The AzureClient is built with the STORAGE scope and STORAGE resource (not the management
          scope), so the storage-scoped token is requested. Regression test for the scope-override bug.
    """
    from Azure import STORAGE_SCOPE, STORAGE_RESOURCE

    mocker.patch("COOCApiModule.get_connector_id", return_value=None)
    mocker.patch("AzureCOOCApiModule.get_azure_managed_identities_client_id", return_value=None)
    mock_azure_client = mocker.patch("Azure.AzureClient", return_value=mocker.Mock())

    params = mock_params.copy()
    params["credentials"] = {"password": "secret"}
    params["auth_type"] = "Client Credentials"

    get_azure_client(params, {}, "azure-storage-container-create")

    _, kwargs = mock_azure_client.call_args
    assert kwargs["scope"] == STORAGE_SCOPE
    assert kwargs["resource"] == STORAGE_RESOURCE
    assert kwargs["connection_type"] == "Client Credentials"


def test_azure_client_client_credentials_does_not_send_resource_to_v2_endpoint(mocker):
    """
    Given: A Client Credentials client (uses the v2.0 token endpoint with a `.default` scope).
    When: AzureClient builds the MicrosoftClient.
    Then: No `resource` is forwarded to MicrosoftClient, so the token request sends only `scope`.
          Sending both `scope` and `resource` to the v2.0 endpoint causes Microsoft to return
          "invalid_target: The resource parameter provided in the request doesn't match with the
          requested scopes". Only Device Code (v1.0-style) uses `resource`.
    """
    from Azure import DEFAULT_SCOPE, DEFAULT_RESOURCE

    captured = {}

    def fake_ms_client(**kwargs):
        captured.update(kwargs)
        return mocker.Mock()

    mocker.patch("AzureCOOCApiModule.MicrosoftClient", side_effect=fake_ms_client)
    AzureClient(
        app_id="app",
        connection_type="Client Credentials",
        tenant_id="my-tenant",
        scope=DEFAULT_SCOPE,
        resource=DEFAULT_RESOURCE,
    )

    assert captured["scope"] == DEFAULT_SCOPE
    # resource must not be forwarded for the v2.0 client-credentials flow.
    assert captured.get("resource") is None


def test_azure_client_device_code_default_resource_derives_management_scope(mocker):
    """
    Given: A Device Code client for a management (default) command, i.e. resource=DEFAULT_RESOURCE.
    When: AzureClient builds the MicrosoftClient.
    Then: The MicrosoftClient receives the management resource (no trailing slash) and a Device Code
          delegated scope derived from it. Regression test: the branch derives scope/resource from
          the per-command resource instead of hardcoding management-only values.
    """
    from Azure import DEFAULT_RESOURCE

    captured = {}

    def fake_ms_client(**kwargs):
        captured.update(kwargs)
        return mocker.Mock()

    mocker.patch("AzureCOOCApiModule.MicrosoftClient", side_effect=fake_ms_client)
    AzureClient(app_id="app", connection_type="Device Code", resource=DEFAULT_RESOURCE)

    expected_resource = DEFAULT_RESOURCE.rstrip("/")
    assert captured["resource"] == expected_resource
    assert captured["scope"] == f"{expected_resource}/user_impersonation offline_access user.read"
    assert captured["token_retrieval_url"] is not None


def test_azure_client_device_code_storage_resource_derives_storage_scope(mocker):
    """
    Given: A Device Code client for a storage-container command, i.e. resource=STORAGE_RESOURCE.
    When: AzureClient builds the MicrosoftClient.
    Then: The MicrosoftClient receives the storage resource (no trailing slash) and a Device Code
          delegated scope derived from it, so storage commands are storage-scoped under Device Code
          auth instead of always management-scoped.
    """
    from Azure import STORAGE_RESOURCE

    captured = {}

    def fake_ms_client(**kwargs):
        captured.update(kwargs)
        return mocker.Mock()

    mocker.patch("AzureCOOCApiModule.MicrosoftClient", side_effect=fake_ms_client)
    AzureClient(app_id="app", connection_type="Device Code", resource=STORAGE_RESOURCE)

    expected_resource = STORAGE_RESOURCE.rstrip("/")
    assert captured["resource"] == expected_resource
    assert captured["scope"] == f"{expected_resource}/user_impersonation offline_access user.read"
    assert captured["token_retrieval_url"] is not None


def test_azure_client_client_credentials_gov_endpoint_builds_gov_token_url(mocker):
    """
    Given: A Client Credentials client configured with a US Gov Azure AD endpoint
           (https://login.microsoftonline.us).
    When: AzureClient builds the MicrosoftClient.
    Then: The token_retrieval_url points to the same (gov) authority so the confidential-client token
          request is not sent cross-cloud. Regression test for the Microsoft error
          "Confidential Client is not supported in Cross Cloud request".
    """
    captured = {}

    def fake_ms_client(**kwargs):
        captured.update(kwargs)
        return mocker.Mock()

    mocker.patch("AzureCOOCApiModule.MicrosoftClient", side_effect=fake_ms_client)
    AzureClient(
        app_id="app",
        connection_type="Client Credentials",
        tenant_id="my-tenant",
        azure_ad_endpoint="https://login.microsoftonline.us",
    )

    assert captured["token_retrieval_url"] == "https://login.microsoftonline.us/my-tenant/oauth2/v2.0/token"


def test_azure_client_client_credentials_default_endpoint_builds_commercial_token_url(mocker):
    """
    Given: A Client Credentials client using the default (commercial) Azure AD endpoint.
    When: AzureClient builds the MicrosoftClient.
    Then: The token_retrieval_url points to the commercial login.microsoftonline.com authority.
    """
    from Azure import DEFAULT_AZURE_AD_ENDPOINT

    captured = {}

    def fake_ms_client(**kwargs):
        captured.update(kwargs)
        return mocker.Mock()

    mocker.patch("AzureCOOCApiModule.MicrosoftClient", side_effect=fake_ms_client)
    AzureClient(
        app_id="app",
        connection_type="Client Credentials",
        tenant_id="my-tenant",
        azure_ad_endpoint=DEFAULT_AZURE_AD_ENDPOINT,
    )

    assert captured["token_retrieval_url"] == "https://login.microsoftonline.com/my-tenant/oauth2/v2.0/token"


def test_azure_client_managed_identities_passes_mi_args_to_ms_client(mocker):
    """
    Given: A client constructed with the Azure Managed Identities flow and a user-assigned client ID.
    When: AzureClient builds the MicrosoftClient.
    Then: The MicrosoftClient receives the managed_identities_client_id and the management Azure
          resource URI, matching the reference Azure packs (e.g. AzureNetworkSecurityGroups). The
          grant_type is None (the managed-identities path is selected by managed_identities_client_id,
          not by grant_type). No device-code token URL is set.
    """
    from Azure import DEFAULT_RESOURCE, DEFAULT_SCOPE

    captured = {}

    def fake_ms_client(**kwargs):
        captured.update(kwargs)
        return mocker.Mock()

    mocker.patch("AzureCOOCApiModule.MicrosoftClient", side_effect=fake_ms_client)
    AzureClient(
        app_id="app",
        connection_type="Azure Managed Identities",
        managed_identities_client_id="my-mi-client-id",
        scope=DEFAULT_SCOPE,
        resource=DEFAULT_RESOURCE,
    )

    assert captured["managed_identities_client_id"] == "my-mi-client-id"
    # The MI resource URI is the management Azure resource with the trailing slash stripped
    # (the MI branch derives it from `(resource or DEFAULT_RESOURCE).rstrip("/")`).
    assert captured["managed_identities_resource_uri"] == DEFAULT_RESOURCE.rstrip("/")
    assert captured["managed_identities_resource_uri"] == "https://management.azure.com"
    # Managed Identities is not a grant_type flow; the path is chosen by managed_identities_client_id.
    assert captured.get("grant_type") is None
    # Device-code-only token retrieval URL must not be set for the MI flow.
    assert captured.get("token_retrieval_url") is None


def test_azure_client_client_credentials_empty_tenant_builds_token_url_without_none(mocker):
    """
    Given: A non-device-code client (Client Credentials) with no tenant_id configured.
    When: AzureClient builds the MicrosoftClient.
    Then: The token_retrieval_url is built with an empty tenant segment (no literal "None" in the URL).
          Regression test for None stringification in the token URL.
    """
    from Azure import DEFAULT_AZURE_AD_ENDPOINT

    captured = {}

    def fake_ms_client(**kwargs):
        captured.update(kwargs)
        return mocker.Mock()

    mocker.patch("AzureCOOCApiModule.MicrosoftClient", side_effect=fake_ms_client)
    AzureClient(
        app_id="app",
        connection_type="Client Credentials",
        tenant_id=None,
        azure_ad_endpoint=DEFAULT_AZURE_AD_ENDPOINT,
    )

    assert "None" not in captured["token_retrieval_url"]
    # urljoin collapses the empty tenant segment, so the authority host is followed by a single slash.
    assert captured["token_retrieval_url"] == "https://login.microsoftonline.com/oauth2/v2.0/token"


def test_azure_client_managed_identities_storage_resource_derives_storage_uri(mocker):
    """
    Given: A Managed Identities client for a storage-container command (per-command resource is the
           storage resource).
    When: AzureClient builds the MicrosoftClient.
    Then: managed_identities_resource_uri is the storage resource (not the management default), so the
          MI token is storage-scoped. Regression test for storage commands failing with 401/403 under
          MI auth because the token was always management-scoped.
    """
    from Azure import STORAGE_RESOURCE

    captured = {}

    def fake_ms_client(**kwargs):
        captured.update(kwargs)
        return mocker.Mock()

    mocker.patch("AzureCOOCApiModule.MicrosoftClient", side_effect=fake_ms_client)
    AzureClient(
        app_id="app",
        connection_type="Azure Managed Identities",
        managed_identities_client_id="my-mi-client-id",
        resource=STORAGE_RESOURCE,
    )

    assert captured["managed_identities_resource_uri"] == STORAGE_RESOURCE.rstrip("/")
    assert captured["managed_identities_resource_uri"] == "https://storage.azure.com"


def test_get_azure_client_managed_identities_resolves_client_id(mocker, mock_params):
    """
    Given: Marketplace path (no connector) with auth_type "Azure Managed Identities" and a configured
           managed_identities_client_id credential.
    When: get_azure_client is called.
    Then: get_azure_managed_identities_client_id resolves the client ID from params and it is passed to
          AzureClient. The Client Credentials missing-secret guard is NOT triggered (no Client Secret
          required for the MI flow).
    """
    mocker.patch("COOCApiModule.get_connector_id", return_value=None)
    mock_azure_client = mocker.patch("Azure.AzureClient", return_value=mocker.Mock())

    params = mock_params.copy()
    params["credentials"] = {}  # no client secret configured
    params["auth_type"] = "Azure Managed Identities"
    params["managed_identities_client_id"] = {"password": "resolved-mi-id"}

    get_azure_client(params, {}, "azure-nsg-security-rule-update")

    _, kwargs = mock_azure_client.call_args
    assert kwargs["connection_type"] == "Azure Managed Identities"
    assert kwargs["managed_identities_client_id"] == "resolved-mi-id"


def test_get_azure_client_managed_identities_system_assigned(mocker, mock_params):
    """
    Given: Marketplace path with auth_type "Azure Managed Identities" and no client ID configured.
    When: get_azure_client is called.
    Then: The system-assigned managed identity sentinel is resolved and passed to AzureClient.
    """
    from MicrosoftApiModule import MANAGED_IDENTITIES_SYSTEM_ASSIGNED

    mocker.patch("COOCApiModule.get_connector_id", return_value=None)
    mock_azure_client = mocker.patch("Azure.AzureClient", return_value=mocker.Mock())

    params = mock_params.copy()
    params["credentials"] = {}
    params["auth_type"] = "Azure Managed Identities"
    params["managed_identities_client_id"] = {}  # no client id -> system assigned

    get_azure_client(params, {}, "azure-nsg-security-rule-update")

    _, kwargs = mock_azure_client.call_args
    assert kwargs["managed_identities_client_id"] == MANAGED_IDENTITIES_SYSTEM_ASSIGNED


def test_get_azure_client_credentials_none(mocker, mock_params):
    """
    Given: Marketplace path, Client Credentials flow, and credentials explicitly set to None.
    When: get_azure_client is called.
    Then: It raises a missing-parameter DemistoException (listing the Client Secret) without an
          AttributeError.
    """
    mocker.patch("COOCApiModule.get_connector_id", return_value=None)

    params = mock_params.copy()
    params["credentials"] = None
    params["auth_type"] = "Client Credentials"

    with pytest.raises(DemistoException) as excinfo:
        get_azure_client(params, {}, "azure-nsg-security-rule-update")

    assert "Client Secret" in str(excinfo.value)
    assert "Client Credentials" in str(excinfo.value)


@pytest.mark.parametrize(
    "auth_type, missing_key, expected_in_message",
    [
        ("Client Credentials", "app_id", "Application ID"),
        ("Client Credentials", "tenant_id", "Tenant ID"),
        ("Client Credentials", "credentials", "Client Secret"),
        ("Client Credentials", "subscription_id", "Default Subscription ID"),
        ("Device Code", "app_id", "Application ID"),
        ("Device Code", "subscription_id", "Default Subscription ID"),
        ("Authorization Code", "app_id", "Application ID"),
        ("Authorization Code", "redirect_uri", "Application redirect URI"),
        ("Authorization Code", "auth_code", "Authorization code"),
        ("Authorization Code", "subscription_id", "Default Subscription ID"),
        ("Azure Managed Identities", "subscription_id", "Default Subscription ID"),
    ],
)
def test_validate_auth_params_missing(auth_type, missing_key, expected_in_message):
    """
    Given: A full set of params for an auth type, with exactly one mandatory param removed.
    When: validate_auth_params is called.
    Then: It raises a DemistoException naming the missing parameter and the auth type.
    """
    validate_auth_params = AzureIntegration.validate_auth_params

    full_params = {
        "app_id": "app",
        "subscription_id": "sub",
        "tenant_id": "tenant",
        "credentials": {"password": "secret"},
        "auth_code": {"password": "code"},
        "redirect_uri": "redirect-uri",
        "managed_identities_client_id": {"password": "mi-id"},
        "auth_type": auth_type,
    }
    full_params.pop(missing_key)

    with pytest.raises(DemistoException) as excinfo:
        validate_auth_params(full_params, auth_type)

    assert expected_in_message in str(excinfo.value)
    assert auth_type in str(excinfo.value)


@pytest.mark.parametrize(
    "auth_type, params",
    [
        (
            "Client Credentials",
            {"app_id": "app", "subscription_id": "sub", "tenant_id": "t", "credentials": {"password": "s"}},
        ),
        ("Device Code", {"app_id": "app", "subscription_id": "sub"}),
        (
            "Authorization Code",
            {
                "app_id": "app",
                "subscription_id": "sub",
                "redirect_uri": "redirect-uri",
                "auth_code": {"password": "c"},
            },
        ),
        (
            "Azure Managed Identities",
            {"subscription_id": "sub", "managed_identities_client_id": {"password": "mi-id"}},
        ),
    ],
)
def test_validate_auth_params_valid(auth_type, params):
    """
    Given: A complete set of mandatory params for an auth type.
    When: validate_auth_params is called.
    Then: It does not raise.
    """
    validate_auth_params = AzureIntegration.validate_auth_params

    params = {**params, "auth_type": auth_type}
    validate_auth_params(params, auth_type)  # Should not raise


def test_validate_auth_params_managed_identities_system_assigned():
    """
    Given: Azure Managed Identities with no explicit client ID (system-assigned) and a subscription.
    When: validate_auth_params is called.
    Then: It does not raise, because the system-assigned identity resolves to a sentinel client ID.
    """
    validate_auth_params = AzureIntegration.validate_auth_params

    params = {
        "auth_type": "Azure Managed Identities",
        "subscription_id": "sub",
        "managed_identities_client_id": {},  # no password -> system assigned
    }
    validate_auth_params(params, "Azure Managed Identities")  # Should not raise


def test_main_auth_reset(mocker):
    """
    Given: The azure-auth-reset command on the marketplace path.
    When: main is called.
    Then: reset_auth is invoked and the client is not built.
    """
    from Azure import main

    mocker.patch.object(demisto, "command", return_value="azure-auth-reset")
    mocker.patch.object(demisto, "params", return_value={})
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch("COOCApiModule.get_connector_id", return_value=None)
    mock_reset = mocker.patch("AzureCOOCApiModule.reset_auth", return_value="reset done")
    mock_get_client = mocker.patch.object(AzureIntegration, "get_client")
    mocker.patch("COOCApiModule.return_results")

    main()

    mock_reset.assert_called_once()
    mock_get_client.assert_not_called()


def test_create_table_command(mocker, client, mock_params):
    """
    Given: An Azure client whose create_table_request returns a created table.
    When: create_table_command is called with valid snake_case args.
    Then: It returns CommandResults with the Azure.Storage.Table prefix and the created table name.
    """
    from Azure import create_table_command

    mock_response = util_load_json("test_data/table_create_response.json")
    mocker.patch.object(client, "create_table_request", return_value=mock_response)

    args = {"subscription_id": "mock_subscription_id", "account_name": "mockaccount", "table_name": "mocktable"}

    result = create_table_command(client, mock_params, args)

    client.create_table_request.assert_called_once_with("mockaccount", "mocktable")
    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.Storage.Table"
    assert result.outputs.get("TableName") == "mocktable"


def test_create_table_command_invalid_name(mocker, client, mock_params):
    """
    Given: An Azure client and a request to create a table with an invalid name.
    When: create_table_command is called with an invalid table name.
    Then: It raises an exception about the invalid table name.
    """
    from Azure import create_table_command

    args = {"subscription_id": "mock_subscription_id", "account_name": "mockaccount", "table_name": "test--1"}

    with pytest.raises(Exception) as excinfo:
        create_table_command(client, mock_params, args)

    assert "table name is invalid" in str(excinfo.value)


def test_delete_table_command(mocker, client, mock_params):
    """
    Given: An Azure client whose delete_table_request succeeds.
    When: delete_table_command is called with valid snake_case args.
    Then: It returns a CommandResults with the success readable output and no context.
    """
    from Azure import delete_table_command

    mocker.patch.object(client, "delete_table_request")

    args = {"subscription_id": "mock_subscription_id", "account_name": "mockaccount", "table_name": "mocktable"}

    result = delete_table_command(client, mock_params, args)

    client.delete_table_request.assert_called_once_with("mockaccount", "mocktable")
    assert isinstance(result, CommandResults)
    assert result.outputs is None
    assert result.readable_output == "Table mocktable successfully deleted."


def test_list_tables_command(mocker, client, mock_params):
    """
    Given: An Azure client whose list_tables_request returns two tables and a continuation header.
    When: list_tables_command is called with valid snake_case args.
    Then: It returns CommandResults with both table names and the continuation token as TablesNextToken.
    """
    from Azure import list_tables_command

    mocker.patch("Azure.validate_limit", create=True)
    mock_response = util_load_json("test_data/table_list_response.json")
    mock_http = mocker.Mock()
    mock_http.json.return_value = mock_response
    mock_http.headers = {"x-ms-continuation-NextTableName": "next-table-token"}
    mocker.patch.object(client, "list_tables_request", return_value=mock_http)

    args = {"subscription_id": "mock_subscription_id", "account_name": "mockaccount"}

    result = list_tables_command(client, args)

    assert isinstance(result, CommandResults)
    tables = result.outputs["Azure.Storage.Table(val.TableName && val.TableName == obj.TableName)"]
    assert len(tables) == 2
    assert tables[0].get("TableName") == "mocktable1"
    assert tables[1].get("TableName") == "mocktable2"
    assert result.outputs["Azure.Storage(true)"]["TablesNextToken"] == "next-table-token"


def test_list_tables_command_empty(mocker, client, mock_params):
    """
    Given: An Azure client whose list_tables_request returns no tables and no continuation header.
    When: list_tables_command is called.
    Then: It returns a 'no tables found' readable output and explicitly sets TablesNextToken to None,
          so a stale token from a previous page is overwritten.
    """
    from Azure import list_tables_command

    mocker.patch("Azure.validate_limit", create=True)
    mock_http = mocker.Mock()
    mock_http.json.return_value = {"value": []}
    mock_http.headers = {}
    mocker.patch.object(client, "list_tables_request", return_value=mock_http)

    args = {"subscription_id": "mock_subscription_id", "account_name": "mockaccount"}

    result = list_tables_command(client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs == {"Azure.Storage(true)": {"TablesNextToken": None}}
    assert "No tables found" in result.readable_output


def test_list_tables_command_empty_page_with_token(mocker, client, mock_params):
    """
    Given: An Azure client whose list_tables_request returns an empty page that still carries a continuation header
           (the service evaluates a filter per page, so later pages may match).
    When: list_tables_command is called.
    Then: The continuation token is returned in the context and is not dropped.
    """
    from Azure import list_tables_command

    mocker.patch("Azure.validate_limit", create=True)
    mock_http = mocker.Mock()
    mock_http.json.return_value = {"value": []}
    mock_http.headers = {"x-ms-continuation-NextTableName": "next-table-token"}
    mocker.patch.object(client, "list_tables_request", return_value=mock_http)

    args = {"subscription_id": "mock_subscription_id", "account_name": "mockaccount", "filter": "TableName eq 'x'"}

    result = list_tables_command(client, args)

    assert isinstance(result, CommandResults)
    assert result.outputs == {"Azure.Storage(true)": {"TablesNextToken": "next-table-token"}}
    assert "No tables found" in result.readable_output


def test_insert_entity_command(mocker, client, mock_params):
    """
    Given: An Azure client whose insert_entity_request returns the inserted entity.
    When: insert_entity_command is called with a valid JSON entity_fields and keys.
    Then: It returns CommandResults with the Azure.Storage.Table.Entity prefix and the inserted entity.
    """
    from Azure import insert_entity_command

    mock_response = util_load_json("test_data/table_insert_entity_response.json")
    mocker.patch.object(client, "insert_entity_request", return_value=mock_response)

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "table_name": "mocktable",
        "partition_key": "mock-partition",
        "row_key": "mock-row",
        "entity_fields": '{"Age": 20}',
    }

    result = insert_entity_command(client, mock_params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.Storage.Table.Entity"
    assert result.outputs.get("PartitionKey") == "mock-partition"
    assert result.outputs.get("RowKey") == "mock-row"


def test_insert_entity_command_invalid_json(mocker, client, mock_params):
    """
    Given: An Azure client and an invalid JSON entity_fields argument.
    When: insert_entity_command is called.
    Then: It raises a DemistoException naming the entity_fields argument.
    """
    from Azure import insert_entity_command

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "table_name": "mocktable",
        "partition_key": "mock-partition",
        "row_key": "mock-row",
        "entity_fields": "not-json",
    }

    with pytest.raises(DemistoException, match='Failed to parse the "entity_fields" argument as JSON'):
        insert_entity_command(client, mock_params, args)


def test_update_entity_command(mocker, client, mock_params):
    """
    Given: An Azure client whose update_entity_request succeeds.
    When: update_entity_command is called with valid snake_case args.
    Then: It returns a CommandResults with the success readable output and no context.
    """
    from Azure import update_entity_command

    mocker.patch.object(client, "update_entity_request")

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "table_name": "mocktable",
        "partition_key": "mock-partition",
        "row_key": "mock-row",
        "entity_fields": '{"Address": "New York"}',
    }

    result = update_entity_command(client, mock_params, args)

    client.update_entity_request.assert_called_once_with(
        "mockaccount", "mocktable", "mock-partition", "mock-row", {"Address": "New York"}
    )
    assert isinstance(result, CommandResults)
    assert result.outputs is None
    assert result.readable_output == "Entity in mocktable table successfully updated."


def test_replace_entity_command(mocker, client, mock_params):
    """
    Given: An Azure client whose replace_entity_request succeeds.
    When: replace_entity_command is called with valid snake_case args.
    Then: It returns a CommandResults with the success readable output and no context.
    """
    from Azure import replace_entity_command

    mocker.patch.object(client, "replace_entity_request")

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "table_name": "mocktable",
        "partition_key": "mock-partition",
        "row_key": "mock-row",
        "entity_fields": '{"Address": "New York"}',
    }

    result = replace_entity_command(client, mock_params, args)

    client.replace_entity_request.assert_called_once_with(
        "mockaccount", "mocktable", "mock-partition", "mock-row", {"Address": "New York"}
    )
    assert isinstance(result, CommandResults)
    assert result.outputs is None
    assert result.readable_output == "Entity in mocktable table successfully replaced."


ENTITY_OUTPUTS_KEY = (
    "Azure.Storage.Table.Entity(val.PartitionKey && val.PartitionKey == obj.PartitionKey "
    "&& val.RowKey && val.RowKey == obj.RowKey)"
)


def test_query_entity_command(mocker, client, mock_params):
    """
    Given: An Azure client whose query_entity_request returns a single entity for a multi-entity query.
    When: query_entity_command is called with valid snake_case args (no partition_key).
    Then: It returns CommandResults whose outputs hold the entities list and an empty continuation token.
    """
    from Azure import query_entity_command

    mocker.patch("Azure.validate_limit", create=True)
    mock_response = util_load_json("test_data/table_query_entity_response.json")
    mock_http = mocker.Mock()
    mock_http.json.return_value = mock_response
    mock_http.headers = {}
    mocker.patch.object(client, "query_entity_request", return_value=mock_http)

    args = {"subscription_id": "mock_subscription_id", "account_name": "mockaccount", "table_name": "mocktable", "limit": "1"}

    result = query_entity_command(client, mock_params, args)

    assert isinstance(result, CommandResults)
    entities = result.outputs[ENTITY_OUTPUTS_KEY]
    assert len(entities) == 1
    assert entities[0].get("PartitionKey") == "mock-partition"
    assert entities[0].get("RowKey") == "mock-row"
    assert entities[0].get("Address") == "New York"
    assert result.outputs["Azure.Storage(true)"]["EntitiesNextToken"] is None


def test_query_entity_command_single_entity(mocker, client, mock_params):
    """
    Given: An Azure client whose query_entity_request returns a single entity for a point query.
    When: query_entity_command is called with both partition_key and row_key.
    Then: It returns the single entity and does not emit a continuation token.
    """
    from Azure import query_entity_command

    mocker.patch("Azure.validate_limit", create=True)
    # A point query (PartitionKey + RowKey) returns a single flat entity object, not a {"value": [...]} list.
    mock_response = {
        "PartitionKey": "mock-partition",
        "RowKey": "mock-row",
        "Timestamp": "2021-08-16T15:03:57.5229430Z",
        "Address": "New York",
    }
    mock_http = mocker.Mock()
    mock_http.json.return_value = mock_response
    mock_http.headers = {}
    mocker.patch.object(client, "query_entity_request", return_value=mock_http)

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "table_name": "mocktable",
        "partition_key": "mock-partition",
        "row_key": "mock-row",
    }

    result = query_entity_command(client, mock_params, args)

    assert isinstance(result, CommandResults)
    entities = result.outputs[ENTITY_OUTPUTS_KEY]
    assert len(entities) == 1
    assert entities[0].get("Address") == "New York"
    assert "Azure.Storage(true)" not in result.outputs


def test_query_entity_command_pagination(mocker, client, mock_params):
    """
    Given: A client returning continuation headers, and an inbound tab-joined next_token.
    When: query_entity_command is called for a multi-entity query.
    Then: The inbound token is split into the two query params, and the response headers are
          recombined into a single tab-joined EntitiesNextToken in the context output.
    """
    from Azure import query_entity_command

    mocker.patch("Azure.validate_limit", create=True)
    mock_response = util_load_json("test_data/table_query_entity_response.json")
    mock_http = mocker.Mock()
    mock_http.json.return_value = mock_response
    mock_http.headers = {
        "x-ms-continuation-NextPartitionKey": "next-pk",
        "x-ms-continuation-NextRowKey": "next-rk",
    }
    query_mock = mocker.patch.object(client, "query_entity_request", return_value=mock_http)

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "table_name": "mocktable",
        "next_token": "prev-pk\tprev-rk",
    }

    result = query_entity_command(client, mock_params, args)

    # Inbound token split into the two continuation query params (positional args 8 and 9).
    call_args = query_mock.call_args[0]
    assert call_args[7] == "prev-pk"
    assert call_args[8] == "prev-rk"
    # Outbound headers recombined into a single tab-joined token.
    assert result.outputs["Azure.Storage(true)"]["EntitiesNextToken"] == "next-pk\tnext-rk"


def test_query_entity_command_partial_keys(mocker, client, mock_params):
    """
    Given: An Azure client and args providing only partition_key without row_key.
    When: query_entity_command is called.
    Then: It raises an exception requiring both partition_key and row_key together.
    """
    from Azure import query_entity_command

    mocker.patch("Azure.validate_limit", create=True)
    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "table_name": "mocktable",
        "partition_key": "mock-partition",
    }

    with pytest.raises(Exception) as excinfo:
        query_entity_command(client, mock_params, args)

    assert "partition_key" in str(excinfo.value)
    assert "row_key" in str(excinfo.value)


def test_query_entity_command_empty(mocker, client, mock_params):
    """
    Given: An Azure client whose query_entity_request returns no entities and no continuation headers.
    When: query_entity_command is called without keys.
    Then: It returns a 'no entities found' readable output and explicitly sets EntitiesNextToken to None,
          so a stale token from a previous page is overwritten.
    """
    from Azure import query_entity_command

    mocker.patch("Azure.validate_limit", create=True)
    mock_http = mocker.Mock()
    mock_http.json.return_value = {"value": []}
    mock_http.headers = {}
    mocker.patch.object(client, "query_entity_request", return_value=mock_http)

    args = {"subscription_id": "mock_subscription_id", "account_name": "mockaccount", "table_name": "mocktable"}

    result = query_entity_command(client, mock_params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs == {"Azure.Storage(true)": {"EntitiesNextToken": None}}
    assert "No entities found" in result.readable_output


def test_query_entity_command_empty_page_with_token(mocker, client, mock_params):
    """
    Given: An Azure client whose query_entity_request returns an empty page that still carries both continuation
           headers (the service evaluates a filter per page, so later pages may match).
    When: query_entity_command is called without keys.
    Then: The compound continuation token is returned in the context and is not dropped.
    """
    from Azure import query_entity_command

    mocker.patch("Azure.validate_limit", create=True)
    mock_http = mocker.Mock()
    mock_http.json.return_value = {"value": []}
    mock_http.headers = {
        "x-ms-continuation-NextPartitionKey": "next-pk",
        "x-ms-continuation-NextRowKey": "next-rk",
    }
    mocker.patch.object(client, "query_entity_request", return_value=mock_http)

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "table_name": "mocktable",
        "filter": "Age gt 100",
    }

    result = query_entity_command(client, mock_params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs == {"Azure.Storage(true)": {"EntitiesNextToken": "next-pk\tnext-rk"}}
    assert "No entities found" in result.readable_output


def test_delete_entity_command(mocker, client, mock_params):
    """
    Given: An Azure client whose delete_entity_request succeeds.
    When: delete_entity_command is called with valid snake_case args.
    Then: It returns a CommandResults with the success readable output and no context.
    """
    from Azure import delete_entity_command

    mocker.patch.object(client, "delete_entity_request")

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "table_name": "mocktable",
        "partition_key": "mock-partition",
        "row_key": "mock-row",
    }

    result = delete_entity_command(client, mock_params, args)

    client.delete_entity_request.assert_called_once_with("mockaccount", "mocktable", "mock-partition", "mock-row")
    assert isinstance(result, CommandResults)
    assert result.outputs is None
    assert result.readable_output == "Entity in mocktable table successfully deleted."


IP_GROUP_NAME = "test-ip-group"
IP_GROUP_RESPONSE = {
    "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/ipGroups/test-ip-group",
    "name": IP_GROUP_NAME,
    "type": "Microsoft.Network/ipGroups",
    "location": "eastus",
    "properties": {"provisioningState": "Succeeded", "ipAddresses": ["10.0.0.1", "10.0.0.2"]},
}


def test_ip_group_create_command_first_run_creates_and_polls(mocker):
    """
    Given:
        - An AzureClient whose ip_group_create returns an IP group that is still being provisioned.
    When:
        - Calling ip_group_create_command for the first time, with an IP group name, location and IP addresses.
    Then:
        - The IP group is created and another run is scheduled, with the args of the next run flagged so that
          the create request is not sent again on the following poll.
    """
    from Azure import DEFAULT_INTERVAL_IN_SECONDS, DEFAULT_TIMEOUT_POLLING_COMMAND, ip_group_create_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_create.return_value = {**IP_GROUP_RESPONSE, "properties": {"provisioningState": "Updating"}}
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}
    args = {"ip_group_name": IP_GROUP_NAME, "location": "eastus", "ip_addresses": "10.0.0.1,10.0.0.2"}

    result = ip_group_create_command(args, client=mock_client, params=params)

    assert result.scheduled_command is not None
    assert result.scheduled_command._command == "azure-vn-ip-group-create"
    assert result.scheduled_command._next_run == str(DEFAULT_INTERVAL_IN_SECONDS)
    assert result.scheduled_command._timeout == str(DEFAULT_TIMEOUT_POLLING_COMMAND)
    assert "The creation of IP group test-ip-group has started" in result.readable_output
    assert args["ip_group_created"] is True
    mock_client.ip_group_create.assert_called_once_with(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        ip_group_name=IP_GROUP_NAME,
        location="eastus",
        ip_addresses=["10.0.0.1", "10.0.0.2"],
    )
    mock_client.ip_group_get.assert_not_called()


def test_ip_group_create_command_polling_run_succeeded(mocker):
    """
    Given:
        - An AzureClient whose ip_group_get returns a fully provisioned IP group, and args marking the
          IP group as already created.
    When:
        - Calling ip_group_create_command on a scheduled polling run.
    Then:
        - Polling stops, the IP group is returned under the Azure.VirtualNetworks.IPGroups prefix, and the
          create request is not sent again.
    """
    from Azure import ip_group_create_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_get.return_value = IP_GROUP_RESPONSE
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}
    args = {"ip_group_name": IP_GROUP_NAME, "location": "eastus", "ip_group_created": True}

    result = ip_group_create_command(args, client=mock_client, params=params)

    assert result.scheduled_command is None
    assert result.outputs_prefix == "Azure.VirtualNetworks.IPGroups"
    assert result.outputs_key_field == "id"
    assert result.outputs == IP_GROUP_RESPONSE
    assert "The IP group test-ip-group was created successfully" in result.readable_output
    mock_client.ip_group_create.assert_not_called()


def test_ip_group_create_command_polling_run_still_provisioning(mocker):
    """
    Given:
        - An AzureClient whose ip_group_get returns an IP group that is still being provisioned.
    When:
        - Calling ip_group_create_command on a scheduled polling run.
    Then:
        - Another run is scheduled and the current provisioning state is reported to the user.
    """
    from Azure import ip_group_create_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_get.return_value = {**IP_GROUP_RESPONSE, "properties": {"provisioningState": "Updating"}}
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}
    args = {"ip_group_name": IP_GROUP_NAME, "ip_group_created": True}

    result = ip_group_create_command(args, client=mock_client, params=params)

    assert result.scheduled_command is not None
    assert "Current state: Updating." in result.readable_output


def test_ip_group_create_command_polling_run_failed(mocker):
    """
    Given:
        - An AzureClient whose ip_group_get returns an IP group whose provisioning failed.
    When:
        - Calling ip_group_create_command on a scheduled polling run.
    Then:
        - An error is raised instead of polling until the timeout is reached.
    """
    from Azure import ip_group_create_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_get.return_value = {**IP_GROUP_RESPONSE, "properties": {"provisioningState": "Failed"}}
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}
    args = {"ip_group_name": IP_GROUP_NAME, "ip_group_created": True}

    with pytest.raises(DemistoException, match="The provisioning of IP group test-ip-group failed."):
        ip_group_create_command(args, client=mock_client, params=params)


def test_ip_group_create_command_without_ip_addresses(mocker):
    """
    Given:
        - An AzureClient and a request to create an empty IP group.
    When:
        - Calling ip_group_create_command without the ip_addresses argument.
    Then:
        - The client is called with an empty list of IP addresses rather than failing.
    """
    from Azure import ip_group_create_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_create.return_value = IP_GROUP_RESPONSE
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    ip_group_create_command({"ip_group_name": IP_GROUP_NAME, "location": "eastus"}, client=mock_client, params=params)

    assert mock_client.ip_group_create.call_args.kwargs["ip_addresses"] == []


def test_ip_group_create_command_permission_error(mocker):
    """
    Given:
        - An AzureClient whose ip_group_create raises a permission error.
    When:
        - Calling ip_group_create_command.
    Then:
        - The error propagates to main() rather than being swallowed by the command layer.
    """
    from Azure import ip_group_create_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_create.side_effect = DemistoException("403 Forbidden")
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    with pytest.raises(DemistoException, match="403 Forbidden"):
        ip_group_create_command({"ip_group_name": IP_GROUP_NAME, "location": "eastus"}, client=mock_client, params=params)


@pytest.mark.parametrize(
    "polling_args, expected_error",
    [
        ({"interval_in_seconds": "0"}, "The interval_in_seconds argument must be a positive number"),
        ({"polling_timeout": "-1"}, "The polling_timeout argument must be a positive number"),
    ],
)
def test_ip_group_create_command_invalid_polling_args(mocker, polling_args, expected_error):
    """
    Given:
        - A non-positive interval_in_seconds or polling_timeout argument.
    When:
        - Calling ip_group_create_command.
    Then:
        - An error is raised and no IP group is created.
    """
    from Azure import ip_group_create_command

    mock_client = mocker.Mock(spec=AzureClient)
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}
    args = {"ip_group_name": IP_GROUP_NAME, "location": "eastus", **polling_args}

    with pytest.raises(DemistoException, match=expected_error):
        ip_group_create_command(args, client=mock_client, params=params)

    mock_client.ip_group_create.assert_not_called()


def test_ip_group_update_command_success(mocker):
    """
    Given:
        - An AzureClient returning an existing IP group holding two IP addresses.
    When:
        - Calling ip_group_update_command with one address to add and one to remove.
    Then:
        - The updated address list is sent to the API, another run is scheduled, and the args of the next run
          are flagged so that the update request is not sent again on the following poll.
    """
    from Azure import ip_group_update_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_get.return_value = copy.deepcopy(IP_GROUP_RESPONSE)
    mock_client.ip_group_update.return_value = IP_GROUP_RESPONSE
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}
    args = {"ip_group_name": IP_GROUP_NAME, "ip_addresses_to_add": "10.0.0.4", "ip_addresses_to_remove": "10.0.0.1"}

    result = ip_group_update_command(args, client=mock_client, params=params)

    assert result.scheduled_command is not None
    assert result.scheduled_command._command == "azure-vn-ip-group-update"
    assert "The update of IP group test-ip-group has started" in result.readable_output
    assert args["ip_group_updated"] is True
    sent_data = mock_client.ip_group_update.call_args.kwargs["ip_group_data"]
    assert sent_data["properties"]["ipAddresses"] == ["10.0.0.2", "10.0.0.4"]


def test_ip_group_update_command_polling_run_succeeded(mocker):
    """
    Given:
        - An AzureClient whose ip_group_get returns a fully provisioned IP group, and args marking the
          IP group as already updated.
    When:
        - Calling ip_group_update_command on a scheduled polling run.
    Then:
        - Polling stops, the IP group is returned under the Azure.VirtualNetworks.IPGroups prefix, and the
          update request is not sent again.
    """
    from Azure import ip_group_update_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_get.return_value = IP_GROUP_RESPONSE
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}
    args = {"ip_group_name": IP_GROUP_NAME, "ip_addresses_to_add": "10.0.0.4", "ip_group_updated": True}

    result = ip_group_update_command(args, client=mock_client, params=params)

    assert result.scheduled_command is None
    assert result.outputs_prefix == "Azure.VirtualNetworks.IPGroups"
    assert result.outputs == IP_GROUP_RESPONSE
    assert "The IP group test-ip-group was updated successfully" in result.readable_output
    mock_client.ip_group_update.assert_not_called()


def test_ip_group_update_command_does_not_duplicate_existing_ip(mocker):
    """
    Given:
        - An AzureClient returning an existing IP group that already holds 10.0.0.1.
    When:
        - Calling ip_group_update_command with 10.0.0.1 in ip_addresses_to_add.
    Then:
        - The address appears only once in the list sent to the API, so re-adding an address
          that is already in the group does not create a duplicate entry.
    """
    from Azure import ip_group_update_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_get.return_value = copy.deepcopy(IP_GROUP_RESPONSE)
    mock_client.ip_group_update.return_value = IP_GROUP_RESPONSE
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}
    args = {"ip_group_name": IP_GROUP_NAME, "ip_addresses_to_add": "10.0.0.1,10.0.0.4"}

    ip_group_update_command(args, client=mock_client, params=params)

    sent_data = mock_client.ip_group_update.call_args.kwargs["ip_group_data"]
    assert sent_data["properties"]["ipAddresses"] == ["10.0.0.1", "10.0.0.2", "10.0.0.4"]


def test_ip_group_update_command_ignores_missing_ip_to_remove(mocker):
    """
    Given:
        - An AzureClient returning an IP group that does not hold the address to remove.
    When:
        - Calling ip_group_update_command with that address in ip_addresses_to_remove.
    Then:
        - The existing addresses are left untouched instead of raising a ValueError.
    """
    from Azure import ip_group_update_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_get.return_value = copy.deepcopy(IP_GROUP_RESPONSE)
    mock_client.ip_group_update.return_value = IP_GROUP_RESPONSE
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}
    args = {"ip_group_name": IP_GROUP_NAME, "ip_addresses_to_remove": "192.168.1.1"}

    ip_group_update_command(args, client=mock_client, params=params)

    sent_data = mock_client.ip_group_update.call_args.kwargs["ip_group_data"]
    assert sent_data["properties"]["ipAddresses"] == ["10.0.0.1", "10.0.0.2"]


def test_ip_group_update_command_adds_to_group_with_no_ip_addresses(mocker):
    """
    Given:
        - An AzureClient returning an existing but empty IP group, whose properties carry no
          "ipAddresses" key at all.
    When:
        - Calling ip_group_update_command with an address to add.
    Then:
        - The added address is written into properties.ipAddresses and actually reaches the API,
          rather than being appended to a throwaway default list and silently lost.
    """
    from Azure import ip_group_update_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_get.return_value = {"name": IP_GROUP_NAME, "properties": {"provisioningState": "Succeeded"}}
    mock_client.ip_group_update.return_value = IP_GROUP_RESPONSE
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}
    args = {"ip_group_name": IP_GROUP_NAME, "ip_addresses_to_add": "10.0.0.5"}

    ip_group_update_command(args, client=mock_client, params=params)

    sent_data = mock_client.ip_group_update.call_args.kwargs["ip_group_data"]
    assert sent_data["properties"]["ipAddresses"] == ["10.0.0.5"]


def test_ip_group_update_command_removes_every_ip_address(mocker):
    """
    Given:
        - An AzureClient returning an IP group holding exactly the addresses the caller removes.
    When:
        - Calling ip_group_update_command with all of them in ip_addresses_to_remove.
    Then:
        - An empty ipAddresses list is sent, so the group is actually emptied rather than the key
          being dropped and the existing addresses left in place.
    """
    from Azure import ip_group_update_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_get.return_value = copy.deepcopy(IP_GROUP_RESPONSE)
    mock_client.ip_group_update.return_value = IP_GROUP_RESPONSE
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}
    args = {"ip_group_name": IP_GROUP_NAME, "ip_addresses_to_remove": "10.0.0.1,10.0.0.2"}

    ip_group_update_command(args, client=mock_client, params=params)

    sent_data = mock_client.ip_group_update.call_args.kwargs["ip_group_data"]
    assert sent_data["properties"]["ipAddresses"] == []


def test_ip_group_update_command_no_ip_addresses_provided(mocker):
    """
    Given:
        - An AzureClient and an update request carrying neither addresses to add nor to remove.
    When:
        - Calling ip_group_update_command.
    Then:
        - A DemistoException is raised and no API call is made.
    """
    from Azure import ip_group_update_command

    mock_client = mocker.Mock(spec=AzureClient)
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    with pytest.raises(DemistoException, match="must be provided"):
        ip_group_update_command({"ip_group_name": IP_GROUP_NAME}, client=mock_client, params=params)

    mock_client.ip_group_get.assert_not_called()
    mock_client.ip_group_update.assert_not_called()


def test_ip_group_get_command_success(mocker):
    """
    Given:
        - An AzureClient whose ip_group_get returns an IP group.
    When:
        - Calling ip_group_get_command with an IP group name.
    Then:
        - The IP group is returned under the same prefix used by the list command.
    """
    from Azure import ip_group_get_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_get.return_value = IP_GROUP_RESPONSE
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    result = ip_group_get_command(client=mock_client, params=params, args={"ip_group_name": IP_GROUP_NAME})

    assert result.outputs_prefix == "Azure.VirtualNetworks.IPGroups"
    assert result.outputs == IP_GROUP_RESPONSE
    assert "IP Group test-ip-group" in result.readable_output
    mock_client.ip_group_get.assert_called_once_with(
        subscription_id="sub-id", resource_group_name="test-rg", ip_group_name=IP_GROUP_NAME
    )


def test_ip_group_get_command_not_found(mocker):
    """
    Given:
        - An AzureClient whose ip_group_get raises a not found error.
    When:
        - Calling ip_group_get_command.
    Then:
        - The ValueError propagates to main() rather than being swallowed.
    """
    from Azure import ip_group_get_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_get.side_effect = ValueError('IP Group "test-ip-group" was not found.')
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    with pytest.raises(ValueError, match="was not found"):
        ip_group_get_command(client=mock_client, params=params, args={"ip_group_name": IP_GROUP_NAME})


def test_ip_group_list_command_success(mocker):
    """
    Given:
        - An AzureClient returning a page of IP groups together with a nextLink.
    When:
        - Calling ip_group_list_command with a resource group.
    Then:
        - The IP groups and the next token are returned in the expected context structure.
    """
    from Azure import ip_group_list_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_list.return_value = {"value": [IP_GROUP_RESPONSE], "nextLink": "https://test.url"}
    params = {"subscription_id": "sub-id"}

    result = ip_group_list_command(client=mock_client, params=params, args={"resource_group_name": "test-rg"})

    assert result.outputs["Azure.VirtualNetworks.IPGroups(val.id && val.id == obj.id)"] == [IP_GROUP_RESPONSE]
    assert result.outputs["Azure.VirtualNetworks(true)"] == {"IPGroupsNextToken": "https://test.url"}
    assert "IP Groups List" in result.readable_output
    mock_client.ip_group_list.assert_called_once_with(subscription_id="sub-id", resource_group_name="test-rg", next_token="")


def test_ip_group_list_command_clears_stale_next_token_on_last_page(mocker):
    """
    Given:
        - An AzureClient returning the final page of IP groups, with no nextLink.
    When:
        - Calling ip_group_list_command.
    Then:
        - The token key is still present and set to None, so a token left in the context by a
          previous page is overwritten rather than kept and replayed by the user.
    """
    from Azure import ip_group_list_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_list.return_value = {"value": [IP_GROUP_RESPONSE]}
    params = {"subscription_id": "sub-id"}

    result = ip_group_list_command(client=mock_client, params=params, args={"resource_group_name": "test-rg"})

    assert result.outputs["Azure.VirtualNetworks(true)"] == {"IPGroupsNextToken": None}


def test_ip_group_list_command_by_subscription(mocker):
    """
    Given:
        - An AzureClient and params holding a default resource group.
    When:
        - Calling ip_group_list_command without a resource_group_name argument.
    Then:
        - The client is called with an empty resource group, so the instance default does not
          prevent the IP groups from being listed for the whole subscription.
    """
    from Azure import ip_group_list_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_list.return_value = {"value": [IP_GROUP_RESPONSE]}
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    ip_group_list_command(client=mock_client, params=params, args={})

    assert mock_client.ip_group_list.call_args.kwargs["resource_group_name"] == ""


def test_ip_group_list_command_no_ip_groups(mocker):
    """
    Given:
        - An AzureClient returning an empty list of IP groups.
    When:
        - Calling ip_group_list_command.
    Then:
        - A "No IP groups found." message is returned and no context is set.
    """
    from Azure import ip_group_list_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_list.return_value = {"value": []}
    params = {"subscription_id": "sub-id"}

    result = ip_group_list_command(client=mock_client, params=params, args={"resource_group_name": "test-rg"})

    assert result.readable_output == "No IP groups were found in resource group 'test-rg'."
    assert result.outputs is None


def test_ip_group_list_command_no_ip_groups_by_subscription(mocker):
    """
    Given:
        - An AzureClient returning no IP groups for a subscription-wide listing.
    When:
        - Calling ip_group_list_command without a resource group.
    Then:
        - The message names the subscription that was searched, so the user can tell which scope
          came back empty.
    """
    from Azure import ip_group_list_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.ip_group_list.return_value = {"value": []}

    result = ip_group_list_command(client=mock_client, params={"subscription_id": "sub-id"}, args={})

    assert result.readable_output == "No IP groups were found in subscription 'sub-id'."


def test_ip_group_delete_command_accepted(mocker):
    """
    Given:
        - An AzureClient whose ip_group_delete returns a 202 Accepted response.
    When:
        - Calling ip_group_delete_command.
    Then:
        - The readable output states the operation will complete asynchronously.
    """
    from Azure import ip_group_delete_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_response = mocker.Mock()
    mock_response.status_code = 202
    mock_client.ip_group_delete.return_value = mock_response
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    result = ip_group_delete_command(client=mock_client, params=params, args={"ip_group_name": IP_GROUP_NAME})

    assert "will complete asynchronously" in result.readable_output
    mock_client.ip_group_delete.assert_called_once_with(
        subscription_id="sub-id", resource_group_name="test-rg", ip_group_name=IP_GROUP_NAME
    )


def test_ip_group_delete_command_not_found(mocker):
    """
    Given:
        - An AzureClient whose ip_group_delete returns a 204 No Content response.
    When:
        - Calling ip_group_delete_command.
    Then:
        - The readable output states the IP group was not found.
    """
    from Azure import ip_group_delete_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_response = mocker.Mock()
    mock_response.status_code = 204
    mock_client.ip_group_delete.return_value = mock_response
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    result = ip_group_delete_command(client=mock_client, params=params, args={"ip_group_name": IP_GROUP_NAME})

    assert "was not found" in result.readable_output


def test_ip_group_delete_command_success(mocker):
    """
    Given:
        - An AzureClient whose ip_group_delete returns a 200 OK response.
    When:
        - Calling ip_group_delete_command.
    Then:
        - The readable output states the IP group was deleted successfully.
    """
    from Azure import ip_group_delete_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_response = mocker.Mock()
    mock_response.status_code = 200
    mock_client.ip_group_delete.return_value = mock_response
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    result = ip_group_delete_command(client=mock_client, params=params, args={"ip_group_name": IP_GROUP_NAME})

    assert result.readable_output == "IP group test-ip-group was successfully deleted."


def test_ip_group_create_client_error_handling(mocker, client):
    """
    Given:
        - An AzureClient whose http_request raises a permission error.
    When:
        - Calling the ip_group_create client method.
    Then:
        - handle_azure_error is invoked so the missing permission is reported.
    """
    mocker.patch.object(client, "http_request", side_effect=Exception("403 Forbidden"))
    mock_handle_error = mocker.patch.object(client, "handle_azure_error")

    client.ip_group_create(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        ip_group_name=IP_GROUP_NAME,
        location="eastus",
        ip_addresses=["10.0.0.1"],
    )

    assert mock_handle_error.call_args.kwargs["api_function_name"] == "ip_group_create"


def test_ip_group_list_client_uses_next_token(mocker, client):
    """
    Given:
        - An AzureClient and a next token pointing at the following page of results.
    When:
        - Calling the ip_group_list client method with that token.
    Then:
        - The token is used as the full URL as is, with no api-version passed, so that the api-version already
          present in the next link is the one that is sent.
    """
    from Azure import IP_GROUPS_API_VERSION

    mock_http_request = mocker.patch.object(client, "http_request", return_value={"value": []})
    next_token = f"https://management.azure.com/subscriptions/sub-id/next-page?api-version={IP_GROUPS_API_VERSION}"

    client.ip_group_list(subscription_id="sub-id", resource_group_name="test-rg", next_token=next_token)

    assert mock_http_request.call_args.kwargs["full_url"] == next_token
    assert mock_http_request.call_args.kwargs["params"] == {}


INVALID_NEXT_TOKENS = [
    "https://attacker.example.com/next-page",
    "https://management.azure.com.attacker.example.com/next-page",
    "https://management.azure.com@attacker.example.com/next-page",
    "http://management.azure.com/next-page",
]


@pytest.mark.parametrize("next_token", INVALID_NEXT_TOKENS)
def test_ip_group_list_client_rejects_a_next_token_from_another_host(mocker, client, next_token):
    """
    Given:
        - An AzureClient and a next token that is not an HTTPS URL on the configured Azure management endpoint.
    When:
        - Calling the ip_group_list client method with that token.
    Then:
        - A DemistoException is raised and no request is sent, so that the Azure access token is not leaked.
    """
    mock_http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    with pytest.raises(DemistoException, match="Invalid next_token"):
        client.ip_group_list(subscription_id="sub-id", resource_group_name="test-rg", next_token=next_token)

    mock_http_request.assert_not_called()


@pytest.mark.parametrize("next_token", INVALID_NEXT_TOKENS)
def test_list_vm_request_rejects_invalid_next_token(mocker, client, next_token):
    """
    Given:
        - An AzureClient and a next token that is not an HTTPS URL on the configured Azure management endpoint.
    When:
        - Calling the list_vm_request client method with that token.
    Then:
        - A DemistoException is raised and no request is sent, so that the Azure access token is not leaked.
    """
    mock_http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    with pytest.raises(DemistoException, match="Invalid next_token"):
        client.list_vm_request(subscription_id="sub-id", resource_group_name="test-rg", next_token=next_token)

    mock_http_request.assert_not_called()


def test_billing_usage_list_with_valid_next_page_token(mocker, client):
    """
    Given:
        - An AzureClient and a next page token returned by a previous call to the usage details API.
    When:
        - Calling the billing_usage_list client method with that token.
    Then:
        - The request is sent to the next page URL, with the api-version from the token replaced by the default one.
    """
    mock_http_request = mocker.patch.object(client, "http_request", return_value={"value": []})
    next_page_token = (
        "https://management.azure.com/subscriptions/sub-id/providers/Microsoft.Consumption/usageDetails"
        "?api-version=2019-01-01&$skiptoken=abc"
    )

    client.billing_usage_list(subscription_id="sub-id", next_page_token=next_page_token)

    mock_http_request.assert_called_once()
    assert mock_http_request.call_args.kwargs["full_url"].startswith(
        "https://management.azure.com/subscriptions/sub-id/providers/Microsoft.Consumption/usageDetails"
    )
    assert "api-version" not in mock_http_request.call_args.kwargs["full_url"]
    assert mock_http_request.call_args.kwargs["params"] == {"api-version": "2024-08-01"}


@pytest.mark.parametrize("next_page_token", INVALID_NEXT_TOKENS)
def test_billing_usage_list_rejects_invalid_next_page_token(mocker, client, next_page_token):
    """
    Given:
        - An AzureClient and a next page token that is not an HTTPS URL on the configured Azure management endpoint.
    When:
        - Calling the billing_usage_list client method with that token.
    Then:
        - A DemistoException is raised and no request is sent, so that the Azure access token is not leaked.
    """
    mock_http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    with pytest.raises(DemistoException, match="Invalid next_token"):
        client.billing_usage_list(subscription_id="sub-id", next_page_token=next_page_token)

    mock_http_request.assert_not_called()


def test_validate_next_link_accepts_gov_host(mocker):
    """
    Given:
        - A next link on the US Gov management host, and the integration configured for a Gov account.
    When:
        - Calling validate_next_link with the host taken from PREFIX_URL_AZURE.
    Then:
        - The link is returned unchanged, so valid Gov pagination keeps working.
    """
    from urllib.parse import urlparse

    from Azure import validate_next_link

    mocker.patch.object(Azure, "PREFIX_URL_AZURE", "https://management.usgovcloudapi.net/subscriptions/")
    next_link = "https://management.usgovcloudapi.net/subscriptions/sub-id/next-page?$skipToken=abc"

    assert validate_next_link(next_link, urlparse(Azure.PREFIX_URL_AZURE).hostname or "") == next_link


def test_ip_group_list_client_by_subscription(mocker, client):
    """
    Given:
        - An AzureClient and no resource group name.
    When:
        - Calling the ip_group_list client method.
    Then:
        - The subscription-level IP groups URL is requested.
    """
    mock_http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    client.ip_group_list(subscription_id="sub-id", resource_group_name="", next_token="")

    assert mock_http_request.call_args.kwargs["full_url"].endswith("sub-id/providers/Microsoft.Network/ipGroups")


# ---------------------------------------------------------------------------
# Azure DNS commands
# ---------------------------------------------------------------------------

DNS_ZONE_RESPONSE = {
    "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/dnsZones/zone1.com",
    "etag": "00000000-0000-0000-0000-000000000000",
    "location": "global",
    "name": "zone1.com",
    "type": "Microsoft.Network/dnsZones",
    "properties": {
        "maxNumberOfRecordSets": 5000,
        "numberOfRecordSets": 2,
        "nameServers": ["ns1-01.azure-dns.com", "ns2-01.azure-dns.net"],
        "zoneType": "Public",
    },
    "tags": {"key1": "value1"},
}

DNS_RECORD_SET_RESPONSE = {
    "id": "/subscriptions/sub-id/resourceGroups/test-rg/providers/Microsoft.Network/dnsZones/zone1.com/CNAME/www",
    "etag": "00000000-0000-0000-0000-000000000000",
    "name": "www",
    "type": "Microsoft.Network/dnsZones/CNAME",
    "properties": {
        "metadata": {"key1": "value1"},
        "TTL": 3600,
        "fqdn": "www.zone1.com.",
        "provisioningState": "Succeeded",
        "CNAMERecord": {"cname": "myapp.azurewebsites.net"},
    },
}

DNS_RECORD_SET_ARGS = {"zone_name": "zone1.com", "relative_record_set_name": "www"}


def test_dns_zones_list_command_success(mocker):
    """
    Given:
        - An AzureClient returning a page of DNS zones together with a nextLink.
    When:
        - Calling dns_zones_list_command with a limit.
    Then:
        - The DNS zones and the next token are returned in the expected context structure.
    """
    from Azure import dns_zones_list_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.dns_zones_list.return_value = {"value": [DNS_ZONE_RESPONSE], "nextLink": "https://test.url"}

    result = dns_zones_list_command(client=mock_client, params={"subscription_id": "sub-id"}, args={"limit": "10"})

    assert result.outputs["Azure.DNS.Zones(val.id && val.id == obj.id)"] == [DNS_ZONE_RESPONSE]
    assert result.outputs["Azure.DNS(true)"] == {"ZonesNextToken": "https://test.url"}
    assert "DNS Zones List" in result.readable_output
    assert DNS_ZONE_RESPONSE["name"] in result.readable_output
    mock_client.dns_zones_list.assert_called_once_with(subscription_id="sub-id", limit=10, next_token="")


def test_dns_zones_list_command_no_zones(mocker):
    """
    Given:
        - An AzureClient returning an empty list of DNS zones.
    When:
        - Calling dns_zones_list_command.
    Then:
        - A message naming the subscription is returned and the next token is cleared from the context.
    """
    from Azure import dns_zones_list_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.dns_zones_list.return_value = {"value": []}

    result = dns_zones_list_command(client=mock_client, params={"subscription_id": "sub-id"}, args={})

    assert result.readable_output == "No DNS zones were found in subscription 'sub-id'."
    assert result.outputs == {"Azure.DNS(true)": {"ZonesNextToken": None}}


@pytest.mark.parametrize("limit", ["0", "-5", "1001"])
def test_dns_zones_list_command_rejects_out_of_range_limit(mocker, limit):
    """
    Given:
        - A limit argument that is zero, negative, or above the maximum page size.
    When:
        - Calling dns_zones_list_command.
    Then:
        - A DemistoException is raised and no request is sent.
    """
    from Azure import dns_zones_list_command

    mock_client = mocker.Mock(spec=AzureClient)

    with pytest.raises(DemistoException, match="The acceptable values of the argument limit are 1 to 1000"):
        dns_zones_list_command(client=mock_client, params={"subscription_id": "sub-id"}, args={"limit": limit})

    mock_client.dns_zones_list.assert_not_called()


def test_dns_zones_list_client_builds_url_and_top(mocker, client):
    """
    Given:
        - An AzureClient, a limit, and no next token.
    When:
        - Calling the dns_zones_list client method.
    Then:
        - The subscription-level DNS zones URL is requested with the DNS api-version and the $top parameter.
    """
    from Azure import DNS_API_VERSION

    mock_http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    client.dns_zones_list(subscription_id="sub-id", limit=5, next_token="")

    assert mock_http_request.call_args.kwargs["full_url"].endswith("sub-id/providers/Microsoft.Network/dnszones")
    assert mock_http_request.call_args.kwargs["params"] == {"api-version": DNS_API_VERSION, "$top": 5}


def test_dns_zones_list_client_omits_top_without_limit(mocker, client):
    """
    Given:
        - An AzureClient and no limit.
    When:
        - Calling the dns_zones_list client method.
    Then:
        - The $top parameter is not sent, so Azure applies its default page size.
    """
    from Azure import DNS_API_VERSION

    mock_http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    client.dns_zones_list(subscription_id="sub-id", limit=None, next_token="")

    assert mock_http_request.call_args.kwargs["params"] == {"api-version": DNS_API_VERSION}


def test_dns_zones_list_client_uses_next_token(mocker, client):
    """
    Given:
        - An AzureClient and a next token pointing at the following page of results.
    When:
        - Calling the dns_zones_list client method with that token.
    Then:
        - The token is used as the full URL as is, with no extra params.
    """
    mock_http_request = mocker.patch.object(client, "http_request", return_value={"value": []})
    next_token = "https://management.azure.com/subscriptions/sub-id/providers/Microsoft.Network/dnsZones?api-version=2018-05-01&$skipToken=abc"

    client.dns_zones_list(subscription_id="sub-id", limit=None, next_token=next_token)

    assert mock_http_request.call_args.kwargs["full_url"] == next_token
    assert mock_http_request.call_args.kwargs["params"] == {}


def test_dns_zones_list_client_rejects_a_next_token_from_another_host(mocker, client):
    """
    Given:
        - An AzureClient and a next token pointing at a host that is not the Azure management endpoint.
    When:
        - Calling the dns_zones_list client method with that token.
    Then:
        - A DemistoException is raised and no request is sent, so that the Azure access token is not leaked.
    """
    mock_http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    with pytest.raises(DemistoException, match="Invalid next_token"):
        client.dns_zones_list(subscription_id="sub-id", limit=None, next_token="https://attacker.example.com/next-page")

    mock_http_request.assert_not_called()


def test_dns_zones_list_client_error_handling(mocker, client):
    """
    Given:
        - An AzureClient whose http_request raises a permission error.
    When:
        - Calling the dns_zones_list client method.
    Then:
        - handle_azure_error is invoked with the dns_zones_list API function name.
    """
    mocker.patch.object(client, "http_request", side_effect=Exception("403 Forbidden"))
    mock_handle_error = mocker.patch.object(client, "handle_azure_error")

    client.dns_zones_list(subscription_id="sub-id", limit=None, next_token="")

    assert mock_handle_error.call_args.kwargs["api_function_name"] == "dns_zones_list"


def test_dns_cname_record_set_get_command_success(mocker):
    """
    Given:
        - An AzureClient whose dns_cname_record_set_get returns a CNAME record set.
    When:
        - Calling dns_cname_record_set_get_command.
    Then:
        - The record set is returned under Azure.DNS.RecordSets and the client receives the expected arguments.
    """
    from Azure import dns_cname_record_set_get_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.dns_cname_record_set_get.return_value = DNS_RECORD_SET_RESPONSE
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    result = dns_cname_record_set_get_command(client=mock_client, params=params, args=DNS_RECORD_SET_ARGS)

    assert result.outputs_prefix == "Azure.DNS.RecordSets"
    assert result.outputs_key_field == "id"
    assert result.outputs == DNS_RECORD_SET_RESPONSE
    assert "DNS Record Set www" in result.readable_output
    assert "www.zone1.com." in result.readable_output
    mock_client.dns_cname_record_set_get.assert_called_once_with(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        zone_name="zone1.com",
        relative_record_set_name="www",
    )


def test_dns_cname_record_set_get_command_not_found(mocker):
    """
    Given:
        - An AzureClient whose dns_cname_record_set_get raises a not found error.
    When:
        - Calling dns_cname_record_set_get_command.
    Then:
        - The ValueError propagates to main() rather than being swallowed.
    """
    from Azure import dns_cname_record_set_get_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_client.dns_cname_record_set_get.side_effect = ValueError('DNS Record Set "zone1.com/CNAME/www" was not found.')
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    with pytest.raises(ValueError, match="was not found"):
        dns_cname_record_set_get_command(client=mock_client, params=params, args=DNS_RECORD_SET_ARGS)


def test_dns_cname_record_set_get_client_builds_url(mocker, client):
    """
    Given:
        - An AzureClient and record set identifiers.
    When:
        - Calling the dns_cname_record_set_get client method.
    Then:
        - The record set URL is built from the zone, record type and relative name, with the DNS api-version.
    """
    from Azure import DNS_API_VERSION

    mock_http_request = mocker.patch.object(client, "http_request", return_value=DNS_RECORD_SET_RESPONSE)

    client.dns_cname_record_set_get(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        zone_name="zone1.com",
        relative_record_set_name="www",
    )

    assert mock_http_request.call_args.kwargs["method"] == "GET"
    assert mock_http_request.call_args.kwargs["full_url"].endswith(
        "sub-id/resourceGroups/test-rg/providers/Microsoft.Network/dnsZones/zone1.com/CNAME/www"
    )
    assert mock_http_request.call_args.kwargs["params"] == {"api-version": DNS_API_VERSION}


def test_dns_cname_record_set_get_client_error_handling(mocker, client):
    """
    Given:
        - An AzureClient whose http_request raises a permission error.
    When:
        - Calling the dns_cname_record_set_get client method.
    Then:
        - handle_azure_error is invoked with the dns_cname_record_set_get API function name.
    """
    mocker.patch.object(client, "http_request", side_effect=Exception("403 Forbidden"))
    mock_handle_error = mocker.patch.object(client, "handle_azure_error")

    client.dns_cname_record_set_get(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        zone_name="zone1.com",
        relative_record_set_name="www",
    )

    assert mock_handle_error.call_args.kwargs["api_function_name"] == "dns_cname_record_set_get"
    assert mock_handle_error.call_args.kwargs["resource_name"] == "zone1.com/CNAME/www"


def test_dns_cname_record_set_delete_command_success(mocker):
    """
    Given:
        - An AzureClient whose dns_cname_record_set_delete returns a 200 OK response.
    When:
        - Calling dns_cname_record_set_delete_command.
    Then:
        - The readable output states the record set was deleted successfully.
    """
    from Azure import dns_cname_record_set_delete_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_response = mocker.Mock()
    mock_response.status_code = 200
    mock_client.dns_cname_record_set_delete.return_value = mock_response
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    result = dns_cname_record_set_delete_command(client=mock_client, params=params, args=DNS_RECORD_SET_ARGS)

    assert result.readable_output == "DNS record set www of type CNAME in zone zone1.com was successfully deleted."
    mock_client.dns_cname_record_set_delete.assert_called_once_with(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        zone_name="zone1.com",
        relative_record_set_name="www",
        etag=None,
    )


def test_dns_cname_record_set_delete_command_passes_etag(mocker):
    """
    Given:
        - Command arguments that include an etag.
    When:
        - Calling dns_cname_record_set_delete_command.
    Then:
        - The etag is passed to the client method.
    """
    from Azure import dns_cname_record_set_delete_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_response = mocker.Mock()
    mock_response.status_code = 200
    mock_client.dns_cname_record_set_delete.return_value = mock_response
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    dns_cname_record_set_delete_command(client=mock_client, params=params, args={**DNS_RECORD_SET_ARGS, "etag": "etag-1"})

    assert mock_client.dns_cname_record_set_delete.call_args.kwargs["etag"] == "etag-1"


def test_dns_cname_record_set_delete_command_not_found(mocker):
    """
    Given:
        - An AzureClient whose dns_cname_record_set_delete returns a 204 No Content response.
    When:
        - Calling dns_cname_record_set_delete_command.
    Then:
        - The readable output states the record set was not found.
    """
    from Azure import dns_cname_record_set_delete_command

    mock_client = mocker.Mock(spec=AzureClient)
    mock_response = mocker.Mock()
    mock_response.status_code = 204
    mock_client.dns_cname_record_set_delete.return_value = mock_response
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    result = dns_cname_record_set_delete_command(client=mock_client, params=params, args=DNS_RECORD_SET_ARGS)

    assert "was not found" in result.readable_output


@pytest.mark.parametrize(
    "command_name, client_method",
    [
        ("dns_cname_record_set_get_command", "dns_cname_record_set_get"),
        ("dns_cname_record_set_delete_command", "dns_cname_record_set_delete"),
    ],
)
@pytest.mark.parametrize(
    "args",
    [
        {"zone_name": "zone1.com", "relative_record_set_name": "../A/www"},
        {"zone_name": "zone1.com", "relative_record_set_name": "www/../../A/www"},
        {"zone_name": "zone1.com", "relative_record_set_name": "www?api-version=1"},
        {"zone_name": "zone1.com", "relative_record_set_name": "www#frag"},
        {"zone_name": "zone1.com", "relative_record_set_name": "www\\A"},
        {"zone_name": "zone1.com/A/www", "relative_record_set_name": "www"},
    ],
)
def test_dns_cname_record_set_commands_reject_path_traversal(mocker, command_name, client_method, args):
    """
    Given:
        - A zone_name or relative_record_set_name containing a path traversal or URL control sequence.
    When:
        - Calling the DNS CNAME record set get or delete command.
    Then:
        - A DemistoException is raised and no request is sent to Azure.
    """
    command = getattr(Azure, command_name)
    mock_client = mocker.Mock(spec=AzureClient)
    params = {"subscription_id": "sub-id", "resource_group_name": "test-rg"}

    with pytest.raises(DemistoException, match="must not contain"):
        command(client=mock_client, params=params, args=args)
    getattr(mock_client, client_method).assert_not_called()


@pytest.mark.parametrize("value", ["zone1.com", "www", "my-record", "_dmarc", "*", "a.b.c"])
def test_validate_dns_name_accepts_valid_names(value):
    """
    Given:
        - A DNS zone or record set name without any forbidden sequence.
    When:
        - Calling validate_dns_name.
    Then:
        - No exception is raised.
    """
    from Azure import validate_dns_name

    validate_dns_name(value, "zone_name")


@pytest.mark.parametrize("value", ["a/b", "a\\b", "a?b", "a#b", "a..b", "..", "/"])
def test_validate_dns_name_rejects_forbidden_sequences(value):
    """
    Given:
        - A DNS zone or record set name containing /, \\, ?, # or ..
    When:
        - Calling validate_dns_name.
    Then:
        - A DemistoException naming the argument and the value is raised.
    """
    from Azure import validate_dns_name

    with pytest.raises(DemistoException) as excinfo:
        validate_dns_name(value, "relative_record_set_name")

    assert "The argument relative_record_set_name must not contain" in str(excinfo.value)
    assert f"Currently the value is {value}." in str(excinfo.value)


def test_dns_cname_record_set_delete_client_builds_request(mocker, client):
    """
    Given:
        - An AzureClient and record set identifiers.
    When:
        - Calling the dns_cname_record_set_delete client method.
    Then:
        - A DELETE request is sent to the record set URL and the raw response is requested.
    """
    from Azure import DNS_API_VERSION

    mock_http_request = mocker.patch.object(client, "http_request")

    client.dns_cname_record_set_delete(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        zone_name="zone1.com",
        relative_record_set_name="www",
    )

    assert mock_http_request.call_args.kwargs["method"] == "DELETE"
    assert mock_http_request.call_args.kwargs["full_url"].endswith("/dnsZones/zone1.com/CNAME/www")
    assert mock_http_request.call_args.kwargs["params"] == {"api-version": DNS_API_VERSION}
    assert mock_http_request.call_args.kwargs["resp_type"] == "response"
    assert mock_http_request.call_args.kwargs["headers"] is None


def test_dns_cname_record_set_delete_client_sends_if_match(mocker, client):
    """
    Given:
        - An AzureClient and an etag.
    When:
        - Calling the dns_cname_record_set_delete client method.
    Then:
        - The etag is sent in the If-Match header.
    """
    mock_http_request = mocker.patch.object(client, "http_request")

    client.dns_cname_record_set_delete(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        zone_name="zone1.com",
        relative_record_set_name="www",
        etag="etag-1",
    )

    assert mock_http_request.call_args.kwargs["headers"] == {"If-Match": "etag-1"}


def test_dns_cname_record_set_delete_client_etag_mismatch(mocker, client):
    """
    Given:
        - An AzureClient whose http_request fails with 412 Precondition Failed, and an etag.
    When:
        - Calling the dns_cname_record_set_delete client method.
    Then:
        - A DemistoException explains that the record set was modified, and handle_azure_error is not called.
    """
    mocker.patch.object(client, "http_request", side_effect=Exception("Error in API call [412] - Precondition Failed"))
    mock_handle_error = mocker.patch.object(client, "handle_azure_error")

    with pytest.raises(DemistoException, match="was modified after the ETag etag-1 was retrieved"):
        client.dns_cname_record_set_delete(
            subscription_id="sub-id",
            resource_group_name="test-rg",
            zone_name="zone1.com",
            relative_record_set_name="www",
            etag="etag-1",
        )

    mock_handle_error.assert_not_called()


def test_dns_cname_record_set_delete_client_error_handling(mocker, client):
    """
    Given:
        - An AzureClient whose http_request raises a permission error.
    When:
        - Calling the dns_cname_record_set_delete client method.
    Then:
        - handle_azure_error is invoked with the dns_cname_record_set_delete API function name.
    """
    mocker.patch.object(client, "http_request", side_effect=Exception("403 Forbidden"))
    mock_handle_error = mocker.patch.object(client, "handle_azure_error")

    client.dns_cname_record_set_delete(
        subscription_id="sub-id",
        resource_group_name="test-rg",
        zone_name="zone1.com",
        relative_record_set_name="www",
    )

    assert mock_handle_error.call_args.kwargs["api_function_name"] == "dns_cname_record_set_delete"


# ---------------------------------------------------------------------------
# Azure Firewall network rule and network rule collection commands
# ---------------------------------------------------------------------------

FIREWALL_ARGS = {"subscription_id": "sub-id", "resource_group_name": "rg"}


def firewall_with_collection(rules: list | None = None, provisioning_state: str = "Succeeded") -> dict:
    """Return an Azure Firewall resource holding a single network rule collection."""
    return {
        "name": "xsoar-firewall",
        "id": "/subscriptions/sub-id/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/xsoar-firewall",
        "location": "eastus",
        "properties": {
            "provisioningState": provisioning_state,
            "networkRuleCollections": [
                {
                    "name": "my-collection",
                    "properties": {
                        "priority": 100,
                        "action": {"type": "Allow"},
                        "rules": rules if rules is not None else [{"name": "my-rule", "description": "original"}],
                    },
                }
            ],
        },
    }


def policy_collection_group(rules: list | None = None, provisioning_state: str = "Succeeded") -> dict:
    """Return a firewall policy rule collection group holding a single rule collection."""
    return {
        "name": "my-collection",
        "id": (
            "/subscriptions/sub-id/resourceGroups/rg/providers/Microsoft.Network"
            "/firewallPolicies/my-policy/ruleCollectionGroups/my-collection"
        ),
        "properties": {
            "provisioningState": provisioning_state,
            "priority": 100,
            "ruleCollections": [
                {
                    "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
                    "name": "my-collection",
                    "priority": 100,
                    "action": {"type": "Allow"},
                    "rules": rules if rules is not None else [{"name": "my-rule", "description": "original"}],
                }
            ],
        },
    }


def policy_collection_group_with_multiple_collections() -> dict:
    """Return a firewall policy rule collection group holding several rule collections."""
    collection_group = policy_collection_group()
    collection_group["properties"]["ruleCollections"] = [
        {
            "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
            "name": "other-collection",
            "priority": 100,
            "action": {"type": "Allow"},
            "rules": [{"name": "other-rule", "description": "other"}],
        },
        {
            "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
            "name": "my-collection",
            "priority": 200,
            "action": {"type": "Allow"},
            "rules": [{"name": "my-rule", "description": "original"}],
        },
    ]
    return collection_group


def test_firewall_rule_collection_groups_create_command(mocker):
    """
    Given: An AzureClient whose firewall holds no matching network rule collection.
    When: firewall_rule_collection_groups_create_command is called.
    Then: The new collection, holding the new rule in the firewall schema, is appended and the firewall is updated.
    """
    from Azure import firewall_rule_collection_groups_create_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = {"name": "xsoar-firewall", "properties": {"networkRuleCollections": []}}
    client.firewall_update.return_value = firewall_with_collection()

    args = {
        **FIREWALL_ARGS,
        "firewall_name": "xsoar-firewall",
        "collection_name": "my-collection",
        "collection_priority": "105",
        "action": "Allow",
        "rule_name": "my-rule",
        "description": "my rule",
        "protocols": "TCP,UDP",
        "source_type": "ip_address",
        "source_ips": "10.0.0.1",
        "destination_type": "ip_address",
        "destinations": "10.0.0.2",
        "destination_ports": "8080",
    }

    result = firewall_rule_collection_groups_create_command(args, client, {})

    assert result.outputs_prefix == "Azure.Firewall.Firewalls"
    assert 'Successfully created network rule collection "my-collection"' in result.readable_output
    sent_collection = client.firewall_update.call_args.kwargs["firewall_data"]["properties"]["networkRuleCollections"][0]
    assert sent_collection["properties"]["priority"] == 105
    assert sent_collection["properties"]["rules"][0] == {
        "name": "my-rule",
        "description": "my rule",
        "destinationPorts": ["8080"],
        "destinationAddresses": ["10.0.0.2"],
        "sourceAddresses": ["10.0.0.1"],
        "protocols": ["TCP", "UDP"],
    }
    client.firewall_policy_rule_collection_group_create_or_update.assert_not_called()


def test_firewall_policy_rule_collection_groups_create_command(mocker):
    """
    Given: An AzureClient whose policy holds no rule collection group with the requested name.
    When: firewall_policy_rule_collection_groups_create_command is called.
    Then: A rule collection group holding the new rule in the policy schema is created.
    """
    from Azure import firewall_policy_rule_collection_groups_create_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_policy_rule_collection_group_get.side_effect = ValueError("not found")
    client.firewall_policy_rule_collection_group_create_or_update.return_value = policy_collection_group()

    args = {
        **FIREWALL_ARGS,
        "policy_name": "my-policy",
        "collection_name": "my-collection",
        "collection_priority": "105",
        "action": "Deny",
        "rule_name": "my-rule",
        "description": "my rule",
        "protocols": "TCP",
        "source_type": "ip_group",
        "source_ip_group_ids": "group-id",
        "destination_type": "fqdn",
        "destinations": "example.com",
        "destination_ports": "443",
    }

    result = firewall_policy_rule_collection_groups_create_command(args, client, {})

    assert result.outputs_prefix == "Azure.VirtualNetworks.FirewallPolicyRuleCollectionGroups"
    sent_collection = client.firewall_policy_rule_collection_group_create_or_update.call_args.kwargs["collection_data"]
    rule_collection = sent_collection["properties"]["ruleCollections"][0]
    assert rule_collection["ruleCollectionType"] == "FirewallPolicyFilterRuleCollection"
    assert rule_collection["action"] == {"type": "Deny"}
    assert rule_collection["rules"][0] == {
        "name": "my-rule",
        "description": "my rule",
        "destinationPorts": ["443"],
        "destinationFqdns": ["example.com"],
        "sourceIpGroups": ["group-id"],
        "ipProtocols": ["TCP"],
        "ruleType": "NetworkRule",
    }
    client.firewall_update.assert_not_called()


def test_firewall_rule_collection_groups_create_command_already_exists(mocker):
    """
    Given: An AzureClient whose firewall already holds a collection with the requested name.
    When: firewall_rule_collection_groups_create_command is called.
    Then: A ValueError is raised and the firewall is not updated.
    """
    from Azure import firewall_rule_collection_groups_create_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = firewall_with_collection()

    args = {
        **FIREWALL_ARGS,
        "firewall_name": "xsoar-firewall",
        "collection_name": "my-collection",
        "collection_priority": "105",
        "action": "Allow",
        "rule_name": "my-rule",
        "protocols": "TCP",
        "source_type": "ip_address",
        "source_ips": "10.0.0.1",
        "destination_type": "ip_address",
        "destinations": "10.0.0.2",
        "destination_ports": "8080",
    }

    with pytest.raises(ValueError, match='Network rule collection "my-collection" already exists'):
        firewall_rule_collection_groups_create_command(args, client, {})
    client.firewall_update.assert_not_called()


def test_firewall_policy_rule_collection_groups_create_command_already_exists(mocker):
    """
    Given: An AzureClient whose policy already holds a rule collection group with the requested name.
    When: firewall_policy_rule_collection_groups_create_command is called.
    Then: A ValueError is raised and the rule collection group is not created.
    """
    from Azure import firewall_policy_rule_collection_groups_create_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_policy_rule_collection_group_get.return_value = policy_collection_group()

    args = {
        **FIREWALL_ARGS,
        "policy_name": "my-policy",
        "collection_name": "my-collection",
        "collection_priority": "105",
        "action": "Allow",
        "rule_name": "my-rule",
        "protocols": "TCP",
        "source_type": "ip_address",
        "source_ips": "10.0.0.1",
        "destination_type": "ip_address",
        "destinations": "10.0.0.2",
        "destination_ports": "8080",
    }

    with pytest.raises(ValueError, match='Network rule collection "my-collection" already exists in policy "my-policy".'):
        firewall_policy_rule_collection_groups_create_command(args, client, {})
    client.firewall_policy_rule_collection_group_create_or_update.assert_not_called()


@pytest.mark.parametrize(
    "overrides, expected_error",
    [
        pytest.param(
            {"source_type": "ip_group", "source_ips": ["10.0.0.1"], "source_ip_group_ids": []},
            'The "source_ip_group_ids" argument must be provided when the "source_type" argument is "ip_group".',
            id="ip_group_without_group_ids",
        ),
        pytest.param(
            {"source_type": "ip_address", "source_ips": [], "source_ip_group_ids": ["group-id"]},
            'The "source_ips" argument must be provided when the "source_type" argument is "ip_address".',
            id="ip_address_without_ips",
        ),
        pytest.param(
            {"source_type": "ip_address", "source_ips": ["10.0.0.1"], "source_ip_group_ids": ["group-id"]},
            'The "source_ip_group_ids" argument cannot be provided when the "source_type" argument is "ip_address".',
            id="both_source_arguments",
        ),
        pytest.param(
            {"source_type": "", "source_ips": ["10.0.0.1"]},
            'The "source_type" argument must be provided when the "source_ips" or "source_ip_group_ids" argument is provided.',
            id="source_without_type",
        ),
        pytest.param(
            {"source_type": "subnet"},
            'The "source_type" argument must be one of ip_address, ip_group, but "subnet" was provided.',
            id="unknown_source_type",
        ),
        pytest.param(
            {"destination_type": "fqdn", "destinations": []},
            'The "destinations" argument must be provided when the "destination_type" argument is "fqdn".',
            id="destination_type_without_destinations",
        ),
        pytest.param(
            {"destination_type": "", "destinations": ["10.0.0.2"]},
            'The "destination_type" argument must be provided when the "destinations" argument is provided.',
            id="destinations_without_type",
        ),
        pytest.param(
            {"destination_type": "subnet", "destinations": ["10.0.0.2"]},
            'The "destination_type" argument must be one of ip_address, ip_group, service_tag, fqdn, '
            'but "subnet" was provided.',
            id="unknown_destination_type",
        ),
    ],
)
def test_validate_firewall_network_rule_source_and_destination_invalid(overrides, expected_error):
    """
    Given: Source and destination arguments that are inconsistent with their selected types.
    When: validate_firewall_network_rule_source_and_destination is called.
    Then: A ValueError naming the offending argument is raised.
    """
    from Azure import validate_firewall_network_rule_source_and_destination

    kwargs = {
        "source_type": "ip_address",
        "source_ips": ["10.0.0.1"],
        "source_ip_group_ids": [],
        "destination_type": "ip_address",
        "destinations": ["10.0.0.2"],
    } | overrides

    with pytest.raises(ValueError) as excinfo:
        validate_firewall_network_rule_source_and_destination(**kwargs)
    assert str(excinfo.value) == expected_error


@pytest.mark.parametrize(
    "kwargs",
    [
        pytest.param(
            {
                "source_type": "ip_address",
                "source_ips": ["10.0.0.1"],
                "source_ip_group_ids": [],
                "destination_type": "fqdn",
                "destinations": ["example.com"],
            },
            id="ip_address_source_and_fqdn_destination",
        ),
        pytest.param(
            {
                "source_type": "ip_group",
                "source_ips": [],
                "source_ip_group_ids": ["group-id"],
                "destination_type": "service_tag",
                "destinations": ["ApiManagement"],
            },
            id="ip_group_source_and_service_tag_destination",
        ),
        pytest.param(
            {
                "source_type": "",
                "source_ips": [],
                "source_ip_group_ids": [],
                "destination_type": "",
                "destinations": [],
            },
            id="no_source_or_destination_supplied_on_update",
        ),
    ],
)
def test_validate_firewall_network_rule_source_and_destination_valid(kwargs):
    """
    Given: Source and destination arguments that are consistent with their selected types.
    When: validate_firewall_network_rule_source_and_destination is called.
    Then: No error is raised.
    """
    from Azure import validate_firewall_network_rule_source_and_destination

    validate_firewall_network_rule_source_and_destination(**kwargs)


def test_firewall_rule_collection_groups_create_command_mismatched_source(mocker):
    """
    Given: An AzureClient and a create request whose source_type does not match the supplied source argument.
    When: firewall_rule_collection_groups_create_command is called.
    Then: A ValueError is raised and the firewall is never read or updated.
    """
    from Azure import firewall_rule_collection_groups_create_command

    client = mocker.Mock(spec=AzureClient)

    args = {
        **FIREWALL_ARGS,
        "firewall_name": "xsoar-firewall",
        "collection_name": "my-collection",
        "collection_priority": "105",
        "action": "Allow",
        "rule_name": "my-rule",
        "protocols": "TCP",
        "source_type": "ip_group",
        "source_ips": "10.0.0.1",
        "destination_type": "ip_address",
        "destinations": "10.0.0.2",
        "destination_ports": "8080",
    }

    with pytest.raises(ValueError, match='The "source_ip_group_ids" argument must be provided'):
        firewall_rule_collection_groups_create_command(args, client, {})
    client.firewall_get.assert_not_called()
    client.firewall_update.assert_not_called()


def test_firewall_network_rule_update_command_mismatched_destination(mocker):
    """
    Given: An AzureClient and an update request that supplies destinations without a destination_type.
    When: firewall_network_rule_update_command is called.
    Then: A ValueError is raised and the firewall is never read or updated.
    """
    from Azure import firewall_network_rule_update_command

    client = mocker.Mock(spec=AzureClient)

    args = {
        **FIREWALL_ARGS,
        "firewall_name": "xsoar-firewall",
        "collection_name": "my-collection",
        "rule_name": "my-rule",
        "destinations": "10.0.0.2",
    }

    with pytest.raises(ValueError, match='The "destination_type" argument must be provided'):
        firewall_network_rule_update_command(args, client, {})
    client.firewall_get.assert_not_called()
    client.firewall_update.assert_not_called()


@pytest.mark.parametrize(
    "command_name, target_argument",
    [
        pytest.param("firewall_rule_collection_groups_create_command", "firewall_name", id="firewall_collection_create"),
        pytest.param("firewall_rule_collection_groups_update_command", "firewall_name", id="firewall_collection_update"),
        pytest.param("firewall_rule_collection_groups_delete_command", "firewall_name", id="firewall_collection_delete"),
        pytest.param("firewall_network_rule_create_command", "firewall_name", id="firewall_rule_create"),
        pytest.param("firewall_network_rule_update_command", "firewall_name", id="firewall_rule_update"),
        pytest.param("firewall_network_rule_delete_command", "firewall_name", id="firewall_rule_delete"),
        pytest.param("firewall_policy_rule_collection_groups_create_command", "policy_name", id="policy_collection_create"),
        pytest.param("firewall_policy_rule_collection_groups_update_command", "policy_name", id="policy_collection_update"),
        pytest.param("firewall_policy_rule_collection_groups_delete_command", "policy_name", id="policy_collection_delete"),
        pytest.param("firewall_policy_network_rule_create_command", "policy_name", id="policy_rule_create"),
        pytest.param("firewall_policy_network_rule_update_command", "policy_name", id="policy_rule_update"),
        pytest.param("firewall_policy_network_rule_delete_command", "policy_name", id="policy_rule_delete"),
    ],
)
def test_firewall_commands_require_their_target(mocker, command_name, target_argument):
    """
    Given: An AzureClient and a request that omits the required target argument of the command.
    When: Any of the firewall or firewall policy network rule commands is called.
    Then: A KeyError naming the missing target argument is raised and no Azure resource is read or written.
    """
    client = mocker.Mock(spec=AzureClient)
    command = getattr(Azure, command_name)

    with pytest.raises(KeyError, match=target_argument):
        command(dict(FIREWALL_ARGS), client, {})

    client.firewall_get.assert_not_called()
    client.firewall_update.assert_not_called()
    client.firewall_policy_rule_collection_group_get.assert_not_called()
    client.firewall_policy_rule_collection_group_create_or_update.assert_not_called()
    client.firewall_policy_rule_collection_group_delete.assert_not_called()


@pytest.mark.parametrize(
    "overrides, expected_error",
    [
        pytest.param(
            {"interval_in_seconds": "0"},
            "The interval_in_seconds argument must be a positive number. Currently the value is 0.",
            id="zero_interval",
        ),
        pytest.param(
            {"interval_in_seconds": "-1"},
            "The interval_in_seconds argument must be a positive number. Currently the value is -1.",
            id="negative_interval",
        ),
        pytest.param(
            {"polling_timeout": "-5"},
            "The polling_timeout argument must be a positive number. Currently the value is -5.",
            id="negative_timeout",
        ),
    ],
)
def test_validate_firewall_polling_args_invalid(overrides, expected_error):
    """
    Given: A non-positive interval_in_seconds or polling_timeout argument.
    When: validate_firewall_polling_args is called.
    Then: A ValueError naming the offending argument is raised.
    """
    from Azure import validate_firewall_polling_args

    with pytest.raises(ValueError) as excinfo:
        validate_firewall_polling_args(overrides)
    assert str(excinfo.value) == expected_error


def test_validate_firewall_polling_args_defaults():
    """
    Given: No polling arguments, so the defaults are used.
    When: validate_firewall_polling_args is called.
    Then: No error is raised.
    """
    from Azure import validate_firewall_polling_args

    validate_firewall_polling_args({})


def test_firewall_rule_collection_groups_create_command_schedules_poll(mocker):
    """
    Given: An AzureClient whose firewall is returned in the Updating provisioning state.
    When: firewall_rule_collection_groups_create_command is called.
    Then: Another poll is scheduled and first_run is turned off for the next run.
    """
    from Azure import (
        DEFAULT_INTERVAL_IN_SECONDS,
        DEFAULT_TIMEOUT_POLLING_COMMAND,
        AzureClient,
        firewall_rule_collection_groups_create_command,
    )

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = {"name": "xsoar-firewall", "properties": {"networkRuleCollections": []}}
    client.firewall_update.return_value = firewall_with_collection(provisioning_state="Updating")

    args = {
        **FIREWALL_ARGS,
        "firewall_name": "xsoar-firewall",
        "collection_name": "my-collection",
        "collection_priority": "105",
        "action": "Allow",
        "rule_name": "my-rule",
        "protocols": "TCP",
        "source_type": "ip_address",
        "source_ips": "10.0.0.1",
        "destination_type": "ip_address",
        "destinations": "10.0.0.2",
        "destination_ports": "8080",
    }

    result = firewall_rule_collection_groups_create_command(args, client, {})

    assert result.scheduled_command is not None
    assert result.scheduled_command._command == "azure-firewall-rule-collection-groups-create"
    assert result.scheduled_command._next_run == str(DEFAULT_INTERVAL_IN_SECONDS)
    assert result.scheduled_command._timeout == str(DEFAULT_TIMEOUT_POLLING_COMMAND)
    assert 'Waiting for "xsoar-firewall" to be provisioned. Current state: Updating.' in result.readable_output
    # The following runs poll the firewall instead of creating the rule collection again.
    assert args["first_run"] is False


def test_firewall_rule_collection_groups_create_command_polling_run(mocker):
    """
    Given: An AzureClient whose firewall finished provisioning, on a polling run.
    When: firewall_rule_collection_groups_create_command is called with first_run turned off.
    Then: The firewall is only read, and the provisioned firewall is returned without scheduling another poll.
    """
    from Azure import firewall_rule_collection_groups_create_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = firewall_with_collection()

    args = {
        **FIREWALL_ARGS,
        "firewall_name": "xsoar-firewall",
        "collection_name": "my-collection",
        "first_run": False,
    }

    result = firewall_rule_collection_groups_create_command(args, client, {})

    client.firewall_update.assert_not_called()
    assert result.scheduled_command is None
    assert result.outputs_prefix == "Azure.Firewall.Firewalls"
    assert 'Successfully created network rule collection "my-collection"' in result.readable_output


def test_firewall_policy_network_rule_create_command_polling_run(mocker):
    """
    Given: An AzureClient whose rule collection group finished provisioning, on a polling run.
    When: firewall_policy_network_rule_create_command is called with first_run turned off.
    Then: The rule collection group is only read, and it is returned without scheduling another poll.
    """
    from Azure import firewall_policy_network_rule_create_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_policy_rule_collection_group_get.return_value = policy_collection_group()

    args = {
        **FIREWALL_ARGS,
        "policy_name": "my-policy",
        "collection_name": "my-collection",
        "rule_name": "new-rule",
        "first_run": False,
    }

    result = firewall_policy_network_rule_create_command(args, client, {})

    client.firewall_policy_rule_collection_group_create_or_update.assert_not_called()
    assert result.scheduled_command is None
    assert result.outputs_prefix == "Azure.VirtualNetworks.FirewallPolicyRuleCollectionGroups"
    assert 'Successfully created network rule "new-rule" in collection "my-collection".' in result.readable_output


def test_firewall_rule_collection_groups_create_command_failed_provisioning(mocker):
    """
    Given: An AzureClient whose firewall is returned in the Failed provisioning state.
    When: firewall_rule_collection_groups_create_command is called.
    Then: A ValueError is raised instead of polling until the timeout.
    """
    from Azure import firewall_rule_collection_groups_create_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = firewall_with_collection(provisioning_state="Failed")

    args = {
        **FIREWALL_ARGS,
        "firewall_name": "xsoar-firewall",
        "collection_name": "my-collection",
        "first_run": False,
    }

    with pytest.raises(ValueError, match='The provisioning of "xsoar-firewall" failed.'):
        firewall_rule_collection_groups_create_command(args, client, {})


def test_get_policy_network_rule_collection_matches_by_name():
    """
    Given: A rule collection group holding several rule collections, where the requested one is not the first.
    When: get_policy_network_rule_collection is called with the requested collection name.
    Then: The collection matching the name is returned rather than the first one in the group.
    """
    from Azure import get_policy_network_rule_collection

    collection_group = policy_collection_group_with_multiple_collections()

    rule_collection = get_policy_network_rule_collection(collection_group, "my-collection")

    assert rule_collection["name"] == "my-collection"
    assert rule_collection["priority"] == 200


def test_get_policy_network_rule_collection_not_found():
    """
    Given: A rule collection group that does not hold a rule collection with the requested name.
    When: get_policy_network_rule_collection is called.
    Then: A ValueError is raised instead of silently returning an unrelated collection.
    """
    from Azure import get_policy_network_rule_collection

    collection_group = policy_collection_group_with_multiple_collections()

    with pytest.raises(ValueError, match='Network rule collection "not-exists" was not found in the policy.'):
        get_policy_network_rule_collection(collection_group, "not-exists")


def test_firewall_policy_network_rule_update_command_multiple_collections(mocker):
    """
    Given: An AzureClient whose policy rule collection group holds several rule collections.
    When: firewall_policy_network_rule_update_command is called for a rule in the second collection.
    Then: Only the matching collection is updated and the other collection is left untouched.
    """
    from Azure import firewall_policy_network_rule_update_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_policy_rule_collection_group_get.return_value = policy_collection_group_with_multiple_collections()
    client.firewall_policy_rule_collection_group_create_or_update.return_value = policy_collection_group()

    args = {
        **FIREWALL_ARGS,
        "policy_name": "my-policy",
        "collection_name": "my-collection",
        "rule_name": "my-rule",
        "description": "updated",
    }

    firewall_policy_network_rule_update_command(args, client, {})

    sent_group = client.firewall_policy_rule_collection_group_create_or_update.call_args.kwargs["collection_data"]
    other_collection, updated_collection = sent_group["properties"]["ruleCollections"]
    assert updated_collection["name"] == "my-collection"
    assert updated_collection["rules"][0]["description"] == "updated"
    assert other_collection["name"] == "other-collection"
    assert other_collection["rules"][0]["description"] == "other"


def test_firewall_policy_network_rule_collection_exists_propagates_non_404_error(mocker):
    """
    Given: An AzureClient whose rule collection group lookup fails with an error that is not a 404.
    When: firewall_policy_network_rule_collection_exists is called.
    Then: The error is propagated instead of being reported as a missing rule collection group.
    """
    from Azure import firewall_policy_network_rule_collection_exists

    client = mocker.Mock(spec=AzureClient)
    client.firewall_policy_rule_collection_group_get.side_effect = ValueError("500 Internal Server Error")

    with pytest.raises(ValueError, match="500 Internal Server Error"):
        firewall_policy_network_rule_collection_exists(
            client=client,
            subscription_id="sub-id",
            resource_group_name="rg",
            policy_name="my-policy",
            collection_name="my-collection",
        )


def test_firewall_rule_collection_groups_update_command(mocker):
    """
    Given: An AzureClient whose firewall holds the requested network rule collection.
    When: firewall_rule_collection_groups_update_command is called with a new priority and action.
    Then: The collection properties are updated and the firewall is sent back to Azure.
    """
    from Azure import firewall_rule_collection_groups_update_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = firewall_with_collection()
    client.firewall_update.return_value = firewall_with_collection()

    args = {**FIREWALL_ARGS, "firewall_name": "xsoar-firewall", "collection_name": "my-collection", "priority": "200"}
    args["action"] = "Deny"

    result = firewall_rule_collection_groups_update_command(args, client, {})

    assert result.outputs_prefix == "Azure.Firewall.Firewalls"
    sent_collection = client.firewall_update.call_args.kwargs["firewall_data"]["properties"]["networkRuleCollections"][0]
    assert sent_collection["properties"]["priority"] == 200
    assert sent_collection["properties"]["action"] == {"type": "Deny"}


def test_firewall_policy_rule_collection_groups_update_command(mocker):
    """
    Given: An AzureClient whose policy holds the requested rule collection group.
    When: firewall_policy_rule_collection_groups_update_command is called with a new priority.
    Then: The priority is updated on both the rule collection and the rule collection group.
    """
    from Azure import firewall_policy_rule_collection_groups_update_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_policy_rule_collection_group_get.return_value = policy_collection_group()
    client.firewall_policy_rule_collection_group_create_or_update.return_value = policy_collection_group()

    args = {**FIREWALL_ARGS, "policy_name": "my-policy", "collection_name": "my-collection", "priority": "300"}

    result = firewall_policy_rule_collection_groups_update_command(args, client, {})

    assert result.outputs_prefix == "Azure.VirtualNetworks.FirewallPolicyRuleCollectionGroups"
    sent_group = client.firewall_policy_rule_collection_group_create_or_update.call_args.kwargs["collection_data"]
    assert sent_group["properties"]["priority"] == 300
    assert sent_group["properties"]["ruleCollections"][0]["priority"] == 300


def test_firewall_rule_collection_groups_update_command_collection_not_found(mocker):
    """
    Given: An AzureClient whose firewall does not hold the requested network rule collection.
    When: firewall_rule_collection_groups_update_command is called.
    Then: A ValueError is raised and the firewall is not updated.
    """
    from Azure import firewall_rule_collection_groups_update_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = {"name": "xsoar-firewall", "properties": {"networkRuleCollections": []}}

    args = {**FIREWALL_ARGS, "firewall_name": "xsoar-firewall", "collection_name": "not-exists", "priority": "200"}

    with pytest.raises(ValueError, match='Network rule collection "not-exists" was not found.'):
        firewall_rule_collection_groups_update_command(args, client, {})
    client.firewall_update.assert_not_called()


def test_firewall_rule_collection_groups_delete_command(mocker):
    """
    Given: An AzureClient whose firewall holds the requested network rule collection.
    When: firewall_rule_collection_groups_delete_command is called.
    Then: The collection is removed from the firewall and the firewall is sent back to Azure.
    """
    from Azure import firewall_rule_collection_groups_delete_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = firewall_with_collection()
    client.firewall_update.return_value = {
        "name": "xsoar-firewall",
        "properties": {"provisioningState": "Succeeded", "networkRuleCollections": []},
    }

    args = {**FIREWALL_ARGS, "firewall_name": "xsoar-firewall", "collection_name": "my-collection"}

    result = firewall_rule_collection_groups_delete_command(args, client, {})

    assert result.outputs_prefix == "Azure.Firewall.Firewalls"
    assert 'Successfully deleted network rule collection "my-collection"' in result.readable_output
    assert client.firewall_update.call_args.kwargs["firewall_data"]["properties"]["networkRuleCollections"] == []


def test_firewall_policy_rule_collection_groups_delete_command(mocker):
    """
    Given: An AzureClient and a policy that holds the requested rule collection group.
    When: firewall_policy_rule_collection_groups_delete_command is called.
    Then: The deletion is requested and another poll is scheduled to wait for the deletion to complete.
    """
    from Azure import firewall_policy_rule_collection_groups_delete_command

    client = mocker.Mock(spec=AzureClient)
    args = {**FIREWALL_ARGS, "policy_name": "my-policy", "collection_name": "my-collection"}

    result = firewall_policy_rule_collection_groups_delete_command(args, client, {})

    client.firewall_policy_rule_collection_group_delete.assert_called_once_with(
        subscription_id="sub-id", resource_group_name="rg", policy_name="my-policy", collection_name="my-collection"
    )
    assert 'The deletion of network rule collection "my-collection" was requested.' in result.readable_output
    assert result.scheduled_command is not None
    assert args["first_run"] is False


def test_firewall_policy_rule_collection_groups_delete_command_completes(mocker):
    """
    Given: An AzureClient whose policy no longer holds the rule collection group, on a polling run.
    When: firewall_policy_rule_collection_groups_delete_command is called.
    Then: A success message is returned and no further poll is scheduled.
    """
    from Azure import firewall_policy_rule_collection_groups_delete_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_policy_rule_collection_group_get.side_effect = ValueError("404 not found")
    args = {**FIREWALL_ARGS, "policy_name": "my-policy", "collection_name": "my-collection", "first_run": False}

    result = firewall_policy_rule_collection_groups_delete_command(args, client, {})

    assert 'Successfully deleted network rule collection "my-collection" from policy "my-policy".' in result.readable_output
    assert result.scheduled_command is None
    client.firewall_policy_rule_collection_group_delete.assert_not_called()


def test_firewall_policy_rule_collection_groups_delete_command_still_exists(mocker):
    """
    Given: An AzureClient whose policy still holds the rule collection group, on a polling run.
    When: firewall_policy_rule_collection_groups_delete_command is called.
    Then: Another poll is scheduled instead of reporting the deletion as complete.
    """
    from Azure import firewall_policy_rule_collection_groups_delete_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_policy_rule_collection_group_get.return_value = policy_collection_group()
    args = {**FIREWALL_ARGS, "policy_name": "my-policy", "collection_name": "my-collection", "first_run": False}

    result = firewall_policy_rule_collection_groups_delete_command(args, client, {})

    assert 'Waiting for network rule collection "my-collection" to be deleted.' in result.readable_output
    assert result.scheduled_command is not None


def test_firewall_rule_collection_groups_delete_command_collection_not_found(mocker):
    """
    Given: An AzureClient whose firewall does not hold the requested network rule collection.
    When: firewall_rule_collection_groups_delete_command is called.
    Then: A ValueError is raised and the firewall is not updated.
    """
    from Azure import firewall_rule_collection_groups_delete_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = {"name": "xsoar-firewall", "properties": {"networkRuleCollections": []}}

    args = {**FIREWALL_ARGS, "firewall_name": "xsoar-firewall", "collection_name": "not-exists"}

    with pytest.raises(ValueError, match='Network rule collection "not-exists" was not found.'):
        firewall_rule_collection_groups_delete_command(args, client, {})
    client.firewall_update.assert_not_called()


def test_firewall_network_rule_create_command_firewall(mocker):
    """
    Given: An AzureClient whose firewall holds the requested network rule collection.
    When: firewall_network_rule_create_command is called with a firewall_name.
    Then: The new rule is appended to the collection and the firewall is sent back to Azure.
    """
    from Azure import firewall_network_rule_create_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = firewall_with_collection()
    client.firewall_update.return_value = firewall_with_collection()

    args = {
        **FIREWALL_ARGS,
        "firewall_name": "xsoar-firewall",
        "collection_name": "my-collection",
        "rule_name": "new-rule",
        "description": "new rule",
        "protocols": "TCP",
        "source_type": "ip_address",
        "source_ips": "10.0.0.1",
        "destination_type": "service_tag",
        "destinations": "ApiManagement",
        "destination_ports": "8080",
    }

    result = firewall_network_rule_create_command(args, client, {})

    assert result.outputs_prefix == "Azure.Firewall.Firewalls"
    sent_collection = client.firewall_update.call_args.kwargs["firewall_data"]["properties"]["networkRuleCollections"][0]
    sent_rules = sent_collection["properties"]["rules"]
    assert [rule["name"] for rule in sent_rules] == ["my-rule", "new-rule"]
    assert sent_rules[1]["destinationAddresses"] == ["ApiManagement"]


def test_firewall_policy_network_rule_create_command(mocker):
    """
    Given: An AzureClient whose policy holds the requested rule collection group.
    When: firewall_policy_network_rule_create_command is called.
    Then: The new rule, in the policy schema, is appended to the rule collection.
    """
    from Azure import firewall_policy_network_rule_create_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_policy_rule_collection_group_get.return_value = policy_collection_group()
    client.firewall_policy_rule_collection_group_create_or_update.return_value = policy_collection_group()

    args = {
        **FIREWALL_ARGS,
        "policy_name": "my-policy",
        "collection_name": "my-collection",
        "rule_name": "new-rule",
        "protocols": "UDP",
        "source_type": "ip_address",
        "source_ips": "10.0.0.1",
        "destination_type": "ip_group",
        "destinations": "group-id",
        "destination_ports": "53",
    }

    result = firewall_policy_network_rule_create_command(args, client, {})

    assert result.outputs_prefix == "Azure.VirtualNetworks.FirewallPolicyRuleCollectionGroups"
    sent_group = client.firewall_policy_rule_collection_group_create_or_update.call_args.kwargs["collection_data"]
    sent_rules = sent_group["properties"]["ruleCollections"][0]["rules"]
    assert [rule["name"] for rule in sent_rules] == ["my-rule", "new-rule"]
    assert sent_rules[1]["ruleType"] == "NetworkRule"
    assert sent_rules[1]["destinationIpGroups"] == ["group-id"]


def test_firewall_network_rule_create_command_rule_already_exists(mocker):
    """
    Given: An AzureClient whose collection already holds a rule with the requested name.
    When: firewall_network_rule_create_command is called.
    Then: A ValueError is raised and the firewall is not updated.
    """
    from Azure import firewall_network_rule_create_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = firewall_with_collection()

    args = {
        **FIREWALL_ARGS,
        "firewall_name": "xsoar-firewall",
        "collection_name": "my-collection",
        "rule_name": "my-rule",
        "protocols": "TCP",
        "source_type": "ip_address",
        "source_ips": "10.0.0.1",
        "destination_type": "ip_address",
        "destinations": "10.0.0.2",
        "destination_ports": "8080",
    }

    with pytest.raises(ValueError, match='Network rule "my-rule" already exists'):
        firewall_network_rule_create_command(args, client, {})
    client.firewall_update.assert_not_called()


def test_firewall_network_rule_update_command_firewall(mocker):
    """
    Given: An AzureClient whose firewall holds the requested network rule.
    When: firewall_network_rule_update_command is called with new properties.
    Then: Only the provided properties are replaced on the rule and the firewall is sent back to Azure.
    """
    from Azure import firewall_network_rule_update_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = firewall_with_collection(
        rules=[{"name": "my-rule", "description": "original", "protocols": ["TCP"], "sourceAddresses": ["10.0.0.1"]}]
    )
    client.firewall_update.return_value = firewall_with_collection()

    args = {
        **FIREWALL_ARGS,
        "firewall_name": "xsoar-firewall",
        "collection_name": "my-collection",
        "rule_name": "my-rule",
        "description": "updated",
        "protocols": "UDP",
        "destination_ports": "443",
    }

    result = firewall_network_rule_update_command(args, client, {})

    assert result.outputs_prefix == "Azure.Firewall.Firewalls"
    sent_collection = client.firewall_update.call_args.kwargs["firewall_data"]["properties"]["networkRuleCollections"][0]
    sent_rule = sent_collection["properties"]["rules"][0]
    assert sent_rule["description"] == "updated"
    assert sent_rule["protocols"] == ["UDP"]
    assert sent_rule["destinationPorts"] == ["443"]
    # Untouched properties are preserved.
    assert sent_rule["sourceAddresses"] == ["10.0.0.1"]


def test_firewall_policy_network_rule_update_command(mocker):
    """
    Given: An AzureClient whose policy holds the requested network rule.
    When: firewall_policy_network_rule_update_command is called with a new source and destination.
    Then: The rule is updated using the policy schema fields.
    """
    from Azure import firewall_policy_network_rule_update_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_policy_rule_collection_group_get.return_value = policy_collection_group()
    client.firewall_policy_rule_collection_group_create_or_update.return_value = policy_collection_group()

    args = {
        **FIREWALL_ARGS,
        "policy_name": "my-policy",
        "collection_name": "my-collection",
        "rule_name": "my-rule",
        "protocols": "UDP",
        "source_type": "ip_group",
        "source_ip_group_ids": "group-id",
        "destination_type": "fqdn",
        "destinations": "example.com",
    }

    result = firewall_policy_network_rule_update_command(args, client, {})

    assert result.outputs_prefix == "Azure.VirtualNetworks.FirewallPolicyRuleCollectionGroups"
    sent_group = client.firewall_policy_rule_collection_group_create_or_update.call_args.kwargs["collection_data"]
    sent_rule = sent_group["properties"]["ruleCollections"][0]["rules"][0]
    assert sent_rule["ipProtocols"] == ["UDP"]
    assert sent_rule["sourceIpGroups"] == ["group-id"]
    assert sent_rule["destinationFqdns"] == ["example.com"]


def test_firewall_network_rule_update_command_rule_not_found(mocker):
    """
    Given: An AzureClient whose collection does not hold the requested network rule.
    When: firewall_network_rule_update_command is called.
    Then: A ValueError is raised and the firewall is not updated.
    """
    from Azure import firewall_network_rule_update_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = firewall_with_collection()

    args = {
        **FIREWALL_ARGS,
        "firewall_name": "xsoar-firewall",
        "collection_name": "my-collection",
        "rule_name": "not-exists",
        "description": "updated",
    }

    with pytest.raises(ValueError, match='Network rule "not-exists" was not found.'):
        firewall_network_rule_update_command(args, client, {})
    client.firewall_update.assert_not_called()


def test_firewall_network_rule_delete_command_firewall(mocker):
    """
    Given: An AzureClient whose collection holds the requested network rules.
    When: firewall_network_rule_delete_command is called with a firewall_name.
    Then: The rules are removed from the collection and the firewall is sent back to Azure.
    """
    from Azure import firewall_network_rule_delete_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = firewall_with_collection(rules=[{"name": "my-rule"}, {"name": "other-rule"}])
    client.firewall_update.return_value = firewall_with_collection()

    args = {
        **FIREWALL_ARGS,
        "firewall_name": "xsoar-firewall",
        "collection_name": "my-collection",
        "rule_names": "my-rule",
    }

    result = firewall_network_rule_delete_command(args, client, {})

    assert result.outputs_prefix == "Azure.Firewall.Firewalls"
    sent_collection = client.firewall_update.call_args.kwargs["firewall_data"]["properties"]["networkRuleCollections"][0]
    assert [rule["name"] for rule in sent_collection["properties"]["rules"]] == ["other-rule"]


def test_firewall_policy_network_rule_delete_command_partial(mocker):
    """
    Given: An AzureClient whose policy collection holds only some of the requested network rules.
    When: firewall_policy_network_rule_delete_command is called.
    Then: The existing rules are removed and the missing rule names are reported in the readable output.
    """
    from Azure import firewall_policy_network_rule_delete_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_policy_rule_collection_group_get.return_value = policy_collection_group(
        rules=[{"name": "my-rule"}, {"name": "other-rule"}]
    )
    client.firewall_policy_rule_collection_group_create_or_update.return_value = policy_collection_group()

    args = {
        **FIREWALL_ARGS,
        "policy_name": "my-policy",
        "collection_name": "my-collection",
        "rule_names": "my-rule,not-exists-rule",
    }

    result = firewall_policy_network_rule_delete_command(args, client, {})

    assert result.outputs_prefix == "Azure.VirtualNetworks.FirewallPolicyRuleCollectionGroups"
    assert "The following network rules were not found: not-exists-rule." in result.readable_output
    sent_group = client.firewall_policy_rule_collection_group_create_or_update.call_args.kwargs["collection_data"]
    assert [rule["name"] for rule in sent_group["properties"]["ruleCollections"][0]["rules"]] == ["other-rule"]


def test_firewall_network_rule_delete_command_no_rules_found(mocker):
    """
    Given: An AzureClient whose collection holds none of the requested network rules.
    When: firewall_network_rule_delete_command is called.
    Then: A ValueError is raised and the firewall is not updated.
    """
    from Azure import firewall_network_rule_delete_command

    client = mocker.Mock(spec=AzureClient)
    client.firewall_get.return_value = firewall_with_collection(rules=[{"name": "other-rule"}])

    args = {
        **FIREWALL_ARGS,
        "firewall_name": "xsoar-firewall",
        "collection_name": "my-collection",
        "rule_names": "not-exists-rule",
    }

    with pytest.raises(ValueError, match="None of the requested network rules were found: not-exists-rule."):
        firewall_network_rule_delete_command(args, client, {})
    client.firewall_update.assert_not_called()


@pytest.mark.parametrize(
    "method_name, method_kwargs, api_function_name, resource_type",
    [
        (
            "firewall_get",
            {"subscription_id": "sub-id", "resource_group_name": "rg", "firewall_name": "xsoar-firewall"},
            "firewall_get",
            "Firewall",
        ),
        (
            "firewall_update",
            {
                "subscription_id": "sub-id",
                "resource_group_name": "rg",
                "firewall_name": "xsoar-firewall",
                "firewall_data": {},
            },
            "firewall_update",
            "Firewall",
        ),
        (
            "firewall_policy_rule_collection_group_get",
            {
                "subscription_id": "sub-id",
                "resource_group_name": "rg",
                "policy_name": "my-policy",
                "collection_name": "my-collection",
            },
            "firewall_policy_rule_collection_group_get",
            "Firewall Policy Rule Collection Group",
        ),
        (
            "firewall_policy_rule_collection_group_create_or_update",
            {
                "subscription_id": "sub-id",
                "resource_group_name": "rg",
                "policy_name": "my-policy",
                "collection_name": "my-collection",
                "collection_data": {},
            },
            "firewall_policy_rule_collection_group_create_or_update",
            "Firewall Policy Rule Collection Group",
        ),
        (
            "firewall_policy_rule_collection_group_delete",
            {
                "subscription_id": "sub-id",
                "resource_group_name": "rg",
                "policy_name": "my-policy",
                "collection_name": "my-collection",
            },
            "firewall_policy_rule_collection_group_delete",
            "Firewall Policy Rule Collection Group",
        ),
    ],
)
def test_firewall_client_methods_handle_errors(mocker, method_name, method_kwargs, api_function_name, resource_type):
    """
    Given: An AzureClient whose http_request raises.
    When: One of the firewall client methods is called.
    Then: handle_azure_error is called with the matching api_function_name and resource_type.
    """
    client = AzureClient(app_id="app-id", subscription_id="sub-id", resource_group_name="rg")
    mocker.patch.object(client, "http_request", side_effect=Exception("403 Forbidden"))
    mock_handle_error = mocker.patch.object(client, "handle_azure_error")

    getattr(client, method_name)(**method_kwargs)

    mock_handle_error.assert_called_once()
    assert mock_handle_error.call_args.kwargs["api_function_name"] == api_function_name
    assert mock_handle_error.call_args.kwargs["resource_type"] == resource_type


def test_firewall_get_request(mocker):
    """
    Given: An AzureClient.
    When: firewall_get is called.
    Then: A GET request is sent to the Azure Firewall URL with the firewall api-version.
    """
    from Azure import FIREWALL_API_VERSION

    client = AzureClient(app_id="app-id", subscription_id="sub-id", resource_group_name="rg")
    mock_http_request = mocker.patch.object(client, "http_request", return_value={"name": "xsoar-firewall"})

    client.firewall_get(subscription_id="sub-id", resource_group_name="rg", firewall_name="xsoar-firewall")

    assert mock_http_request.call_args.kwargs["method"] == "GET"
    assert mock_http_request.call_args.kwargs["full_url"].endswith(
        "/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/xsoar-firewall"
    )
    assert mock_http_request.call_args.kwargs["params"] == {"api-version": FIREWALL_API_VERSION}


def test_firewall_policy_network_rule_collection_exists_not_found(mocker):
    """
    Given: An AzureClient whose firewall_policy_rule_collection_group_get raises a ValueError for a 404.
    When: firewall_policy_network_rule_collection_exists is called.
    Then: It returns False rather than propagating the error.
    """
    from Azure import firewall_policy_network_rule_collection_exists

    client = mocker.Mock(spec=AzureClient)
    client.firewall_policy_rule_collection_group_get.side_effect = ValueError("not found")

    assert (
        firewall_policy_network_rule_collection_exists(
            client=client,
            subscription_id="sub-id",
            resource_group_name="rg",
            policy_name="my-policy",
            collection_name="my-collection",
        )
        is False
    )


# ---------------------------------------------------------------------------
# YAML <-> Python wiring tests
#
# These tests read Azure.yml, extract the command names, argument names and
# output prefixes, and assert that each one is actually wired up in Azure.py.
#
# Everything below is derived *statically* (yaml.safe_load + ast.parse). No
# integration code is imported, instantiated or executed, so these tests make
# no network calls, read no environment variables and do not depend on the
# clock, the OS or the execution order of other tests.
# ---------------------------------------------------------------------------

# The name of the module-level dict in Azure.py that maps command name -> handler function.
DISPATCH_DICT_NAME = "COMMANDS_MAPPING"

# The integration class whose ``@<class>.register("<command>")`` decorator registers new commands.
REGISTRY_CLASS_NAME = "AzureIntegration"

# Commands intentionally excluded from these wiring tests.
#
# - "*-quick-action" commands and "test-module" are excluded by request.
# - Commands marked "deprecated: true" in the yml are excluded as well. They are
#   kept only so existing playbooks keep working, and are no longer expected to
#   hold their yml and their implementation in step.
# - The auth/control commands below are routed by AzureIntegration (test_module and
#   execute_auth_command in AzureCOOCApiModule) rather than through the dispatch dict,
#   and expose no yml arguments or context outputs of the kind these tests inspect.
QUICK_ACTION_SUFFIX = "-quick-action"

# Arguments that are legitimately not read by the command handler.
#
# These are consumed earlier in main(), when the AzureClient itself is built by
# get_azure_client(), and are also resolvable from the integration parameters
# rather than the command arguments. A handler may therefore never mention them
# even though the argument is fully wired up and honoured at runtime, so flagging
# them here would be a false positive rather than a real defect.
INFRASTRUCTURE_ARGUMENTS = frozenset(
    {
        "subscription_id",
        "resource_group_name",
    }
)
EXCLUDED_COMMANDS = frozenset(
    {
        "test-module",
        "azure-auth-start",
        "azure-auth-complete",
        "azure-auth-test",
        "azure-auth-reset",
        "azure-generate-login-url",
    }
)


def is_command_in_scope(command_name: str) -> bool:
    """Return True if the given command should be covered by the wiring tests.

    This is the single source of truth for test scope - every wiring test below
    filters through it, so the scope cannot drift between tests.

    Args:
        command_name (str): The command name as declared in Azure.yml or used as a
            key in the dispatch dict, for example "azure-storage-container-create".

    Returns:
        bool: True if the command should be checked by the wiring tests. False for
            "*-quick-action" commands, "test-module", and the auth/control commands
            listed in EXCLUDED_COMMANDS.
    """
    if command_name in EXCLUDED_COMMANDS:
        return False
    return not command_name.endswith(QUICK_ACTION_SUFFIX)


def load_raw_yml_commands() -> list[dict]:
    """Load Azure.yml and return its command list exactly as declared.

    Use the ``raw_yml_commands`` fixture rather than calling this directly, so Azure.yml
    is read and parsed only once for the whole module.

    Returns:
        list[dict]: Every command definition in the yml, with no filtering applied.
    """
    with YML_PATH.open(encoding="utf-8") as yml_file:
        yml_content = yaml.safe_load(yml_file)

    return yml_content.get("script", {}).get("commands") or []


def select_deprecated_command_names(raw_commands: list[dict]) -> set[str]:
    """Return the names of the commands marked ``deprecated: true``.

    Deprecated commands are excluded from the wiring tests, but they are still routed
    in main(), so the names are needed to keep test_dispatch_commands_exist_in_yml from
    reporting them as undocumented.

    Args:
        raw_commands (list[dict]): The unfiltered yml command list.

    Returns:
        set[str]: The names of every command whose yml definition sets
            ``deprecated: true`` at the command level.
    """
    return {command["name"] for command in raw_commands if command.get("deprecated") is True}


def select_in_scope_commands(raw_commands: list[dict]) -> dict[str, dict]:
    """Return the in-scope commands keyed by command name.

    Args:
        raw_commands (list[dict]): The unfiltered yml command list.

    Returns:
        dict[str, dict]: Mapping of command name to the raw yml command definition
            (including its "arguments" and "outputs" entries). Out-of-scope commands are
            filtered out via is_command_in_scope, and commands marked
            ``deprecated: true`` are dropped as well, since a deprecated command is no
            longer expected to keep its yml and its implementation in step.
    """
    return {
        command["name"]: command
        for command in raw_commands
        if is_command_in_scope(command.get("name", "")) and command.get("deprecated") is not True
    }


def visible_arguments(command: dict) -> list[dict]:
    """Return a command's declared arguments, excluding the hidden ones.

    Arguments marked ``hidden: true`` are not offered to the user, so they are outside
    the yml <-> py contract these tests enforce in either direction.

    Args:
        command (dict): A raw yml command definition.

    Returns:
        list[dict]: The command's argument definitions that are not marked hidden.
    """
    return [argument for argument in command.get("arguments") or [] if argument.get("hidden") is not True]


def load_py_source_and_tree() -> tuple[str, ast.Module]:
    """Read Azure.py and return its source text along with the parsed AST.

    Args:
        None. The Azure.py path is derived from this test file's own location.

    Returns:
        tuple[str, ast.Module]: The raw source text of Azure.py and its parsed AST.
            The module is only parsed, never imported or executed.
    """
    source = PY_PATH.read_text(encoding="utf-8")
    return source, ast.parse(source)


def extract_dispatch_map(tree: ast.Module) -> dict[str, str]:
    """Extract the command -> handler-function-name mapping from Azure.py.

    The dispatch dict is lifted straight out of the AST, so Azure.py is never imported
    or executed. Both a plain assignment and an annotated assignment
    (``COMMANDS_MAPPING: dict[str, Callable] = {...}``) are supported, at any nesting level.

    Args:
        tree (ast.Module): The parsed AST of Azure.py.

    Returns:
        dict[str, str]: Mapping of command name to the name of the handler function
            it is routed to, for example
            {"azure-storage-container-create": "storage_container_create_command"}.

    Raises:
        AssertionError: If the dispatch dict cannot be found in Azure.py, if any of its
            entries is in a shape this extractor cannot read (the offending entries are
            named in the message), or if it is found but yields no command -> handler
            pairs at all. In every case the dict shape has changed and this helper needs
            updating.
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            targets = [node.target.id]
        else:
            continue
        if DISPATCH_DICT_NAME not in targets or not isinstance(node.value, ast.Dict):
            continue

        dispatch: dict[str, str] = {}
        unreadable: list[str] = []
        for key, value in zip(node.value.keys, node.value.values):
            if isinstance(key, ast.Constant) and isinstance(key.value, str) and isinstance(value, ast.Name):
                dispatch[key.value] = value.id
            else:
                # A dict-unpacking entry (**other) has no key node at all.
                key_source = "**" if key is None else ast.unparse(key)
                unreadable.append(f"{key_source}: {ast.unparse(value)}")

        # Guard against the dict being found but containing entries this extractor
        # cannot read (e.g. values changed to lambdas or partials). Dropping them
        # silently would report their commands as "not routed", wrongly blaming the
        # integration instead of the extractor, so name them explicitly instead.
        assert not unreadable, (
            f"Found '{DISPATCH_DICT_NAME}' in Azure.py but could not read the following "
            "entries, so the commands they route would be wrongly reported as unrouted. "
            "The dict shape has changed and this test helper needs updating:\n" + "\n".join(unreadable)
        )
        assert dispatch, (
            f"Found '{DISPATCH_DICT_NAME}' in Azure.py but could not extract any "
            "command -> handler pairs from it. The dict shape has changed and this "
            "test helper needs updating."
        )
        return dispatch

    raise AssertionError(f"Could not find the '{DISPATCH_DICT_NAME}' dict inside Azure.py")


def read_register_decorator_command(decorator: ast.expr) -> str | None:
    """Return the command name of a ``@AzureIntegration.register(...)`` decorator, or None for any other decorator.

    Args:
        decorator (ast.expr): A decorator node of a function or method.

    Returns:
        str | None: The registered command name, or None when the decorator is not a register call.

    Raises:
        AssertionError: If the decorator is a register call whose command name is not a string literal,
            so its command would otherwise be wrongly reported as unrouted.
    """
    if not (
        isinstance(decorator, ast.Call)
        and isinstance(decorator.func, ast.Attribute)
        and decorator.func.attr == "register"
        and isinstance(decorator.func.value, ast.Name)
        and decorator.func.value.id == REGISTRY_CLASS_NAME
    ):
        return None
    command_node = decorator.args[0] if decorator.args else None
    for keyword in decorator.keywords:
        if keyword.arg == "command_name":
            command_node = keyword.value
    unreadable_command_message = (
        f"Could not read the command name of '@{ast.unparse(decorator)}' in Azure.py. "
        "The register decorator shape has changed and this test helper needs updating."
    )
    assert isinstance(command_node, ast.Constant), unreadable_command_message
    assert isinstance(command_node.value, str), unreadable_command_message
    return command_node.value


def extract_registered_commands(tree: ast.Module) -> dict[str, str]:
    """Extract the commands registered with ``@AzureIntegration.register("<command>")`` in Azure.py.

    Module-level functions and methods of any class (e.g. staticmethods of service classes) are read.

    Args:
        tree (ast.Module): The parsed AST of Azure.py.

    Returns:
        dict[str, str]: Mapping of registered command name to the name of the decorated function.

    Raises:
        AssertionError: If a register decorator cannot be read, or the same command is registered twice.
    """
    registered: dict[str, str] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        for decorator in node.decorator_list:
            command = read_register_decorator_command(decorator)
            if command is None:
                continue
            assert (
                command not in registered
            ), f"Command '{command}' is registered twice in Azure.py ({registered[command]} and {node.name})."
            registered[command] = node.name
    return registered


def build_dispatch_map(tree: ast.Module) -> dict[str, str]:
    """Return every routed command of Azure.py: the ``COMMANDS_MAPPING`` entries and the registered commands.

    Registered commands take precedence over ``COMMANDS_MAPPING`` entries, matching ``CloudIntegration.execute_command``.

    Args:
        tree (ast.Module): The parsed AST of Azure.py.

    Returns:
        dict[str, str]: Mapping of command name to the name of its handler function.
    """
    return extract_dispatch_map(tree) | extract_registered_commands(tree)


def build_symbol_index(tree: ast.Module) -> dict[str, ast.FunctionDef]:
    """Index module-level functions and AzureClient methods by name.

    Client methods are indexed under their bare name so that a handler calling
    ``client.storage_account_update_request(...)`` can be resolved.

    Args:
        tree (ast.Module): The parsed AST of Azure.py.

    Returns:
        dict[str, ast.FunctionDef]: Mapping of function/method name to its AST node.
            Module-level functions take precedence over class methods of the same
            name, since a bare call in a handler resolves to the module-level one.
    """
    index: dict[str, ast.FunctionDef] = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            index[node.name] = node
        elif isinstance(node, ast.ClassDef):
            for child in node.body:
                if isinstance(child, ast.FunctionDef):
                    index.setdefault(child.name, child)
    return index


def collect_called_names(func_node: ast.FunctionDef) -> set[str]:
    """Return the names of every function/method directly called by func_node.

    Args:
        func_node (ast.FunctionDef): The AST node of the function to inspect.

    Returns:
        set[str]: The bare names of all called callables. Attribute calls contribute
            only the final attribute, so ``client.get_rule(...)`` yields "get_rule",
            which is what allows AzureClient methods to be looked up in the symbol index.
    """
    called: set[str] = set()
    for node in ast.walk(func_node):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            called.add(func.id)
        elif isinstance(func, ast.Attribute):
            called.add(func.attr)
    return called


def collect_string_constants(func_node: ast.FunctionDef) -> set[str]:
    """Return every string literal appearing anywhere inside func_node.

    Args:
        func_node (ast.FunctionDef): The AST node of the function to inspect.

    Returns:
        set[str]: All string constants in the function body, including argument keys
            such as "account_name" and docstring text. Docstrings may add harmless
            extra entries; they can only mask a failure, never invent one.
    """
    return {node.value for node in ast.walk(func_node) if isinstance(node, ast.Constant) and isinstance(node.value, str)}


def collect_reachable_strings(handler_name: str, symbol_index: dict[str, ast.FunctionDef]) -> set[str]:
    """Collect string literals in a handler plus those in its direct callees.

    One level of call following is required for correctness: several handlers
    (for example storage_account_update_command) hand the raw ``args`` dict to an
    AzureClient method, and it is that method - not the handler - which reads the
    individual argument keys.

    Args:
        handler_name (str): Name of the command handler function to start from.
        symbol_index (dict[str, ast.FunctionDef]): Index produced by build_symbol_index,
            used to resolve both the handler and the functions it calls.

    Returns:
        set[str]: Union of the string literals in the handler and in every function it
            calls directly (one level deep). Returns an empty set if the handler name is
            not present in the index.
    """
    handler = symbol_index.get(handler_name)
    if handler is None:
        return set()

    strings = collect_string_constants(handler)
    for callee_name in collect_called_names(handler):
        callee = symbol_index.get(callee_name)
        if callee is not None and callee is not handler:
            strings |= collect_string_constants(callee)
    return strings


def collect_read_argument_names(func_node: ast.FunctionDef) -> set[str]:
    """Return the command-argument names a function reads out of its ``args`` mapping.

    Unlike collect_string_constants, which returns every string literal, this looks only
    at the three shapes Azure.py uses to read a command argument: ``args.get("name")``,
    ``args["name"]`` and ``"name" in args``. That precision is what makes it safe to
    assert in the yml -> py direction: an unrelated literal such as a URL fragment or a
    response key can never be mistaken for a command argument.

    Args:
        func_node (ast.FunctionDef): The AST node of the function to inspect.

    Returns:
        set[str]: The argument names read from the ``args`` mapping. Dynamic reads such
            as ``args.get(key)`` contribute nothing, since the name is not a literal.
    """
    read: set[str] = set()
    for node in ast.walk(func_node):
        # args.get("name") / args.get("name", default)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "args"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            read.add(node.args[0].value)

        # args["name"]
        elif (
            isinstance(node, ast.Subscript)
            and isinstance(node.value, ast.Name)
            and node.value.id == "args"
            and isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, str)
        ):
            read.add(node.slice.value)

        # "name" in args
        elif isinstance(node, ast.Compare) and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            for operator, comparator in zip(node.ops, node.comparators):
                if isinstance(operator, ast.In) and isinstance(comparator, ast.Name) and comparator.id == "args":
                    read.add(node.left.value)

    return read


def collect_reachable_read_arguments(handler_name: str, symbol_index: dict[str, ast.FunctionDef]) -> set[str]:
    """Collect the argument names read by a handler and by its direct callees.

    Mirrors collect_reachable_strings, but uses collect_read_argument_names so that only
    genuine ``args`` reads are returned. One level of call following is required for the
    same reason: several handlers pass the raw ``args`` dict to an AzureClient method,
    and it is that method which reads the individual keys.

    Args:
        handler_name (str): Name of the command handler function to start from.
        symbol_index (dict[str, ast.FunctionDef]): Index produced by build_symbol_index.

    Returns:
        set[str]: Argument names read by the handler or by any function it calls directly.
            Empty if the handler name is not present in the index.
    """
    handler = symbol_index.get(handler_name)
    if handler is None:
        return set()

    read = collect_read_argument_names(handler)
    for callee_name in collect_called_names(handler):
        callee = symbol_index.get(callee_name)
        if callee is not None and callee is not handler:
            read |= collect_read_argument_names(callee)
    return read


def extract_fallback_prefix(handler_name: str, symbol_index: dict[str, ast.FunctionDef]) -> set[str]:
    """Return the output prefixes a handler can produce, ignoring the lookup map.

    Covers both shapes used in Azure.py: the ``COMMANDS_TO_OUTPUTS_PREFIX.get(command,
    "<fallback>")`` pattern and a prefix passed directly as ``outputs_prefix=``.

    Args:
        handler_name (str): Name of the command handler function to inspect.
        symbol_index (dict[str, ast.FunctionDef]): Index produced by build_symbol_index.

    Returns:
        set[str]: Every context prefix the handler may write to, for example
            {"Azure.VirtualNetworks.SecurityRules"}. Empty if the handler is unknown or
            builds its context another way, such as returning a plain outputs dict.
    """
    handler = symbol_index.get(handler_name)
    if handler is None:
        return set()

    prefixes: set[str] = set()
    for node in ast.walk(handler):
        if not isinstance(node, ast.Call):
            continue

        # COMMANDS_TO_OUTPUTS_PREFIX.get(command, "Azure.Something")
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "get"
            and isinstance(func.value, ast.Name)
            and func.value.id == "COMMANDS_TO_OUTPUTS_PREFIX"
            and len(node.args) == 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            prefixes.add(node.args[1].value)

        # CommandResults(outputs_prefix="Azure.Something", ...)
        for keyword in node.keywords:
            if (
                keyword.arg == "outputs_prefix"
                and isinstance(keyword.value, ast.Constant)
                and isinstance(keyword.value.value, str)
            ):
                prefixes.add(keyword.value.value)

    return prefixes


@pytest.fixture(scope="module")
def raw_yml_commands() -> list[dict]:
    """Every command declared in Azure.yml, unfiltered.

    Azure.yml is read and parsed here once per module, and every other yml-derived
    fixture is built from this one rather than re-reading the file.
    """
    return load_raw_yml_commands()


@pytest.fixture(scope="module")
def yml_commands(raw_yml_commands: list[dict]) -> dict[str, dict]:
    """The in-scope, non-deprecated commands declared in Azure.yml, keyed by command name."""
    return select_in_scope_commands(raw_yml_commands)


@pytest.fixture(scope="module")
def deprecated_commands(raw_yml_commands: list[dict]) -> set[str]:
    """The names of the commands marked deprecated in Azure.yml."""
    return select_deprecated_command_names(raw_yml_commands)


@pytest.fixture(scope="module")
def py_tree() -> ast.Module:
    """The parsed AST of Azure.py."""
    _, tree = load_py_source_and_tree()
    return tree


@pytest.fixture(scope="module")
def dispatch_map(py_tree: ast.Module) -> dict[str, str]:
    """Mapping of command name -> handler function name, from COMMANDS_MAPPING and the registered commands."""
    return build_dispatch_map(py_tree)


@pytest.fixture(scope="module")
def symbol_index(py_tree: ast.Module) -> dict[str, ast.FunctionDef]:
    """Index of module-level functions and AzureClient methods by name."""
    return build_symbol_index(py_tree)


# ---------------------------------------------------------------------------
# The wiring tests themselves: Azure.yml checked against Azure.py.
# ---------------------------------------------------------------------------


def test_py_read_arguments_are_declared_in_yml(yml_commands, raw_yml_commands, dispatch_map, symbol_index):
    """
    Given:
        - yml_commands (dict[str, dict]): The arguments declared for each in-scope command in Azure.yml.
        - raw_yml_commands (list[dict]): Every command in the yml, used to resolve arguments
          declared only by a deprecated sibling that shares a handler.
        - dispatch_map (dict[str, str]): The handler each command is routed to.
        - symbol_index (dict[str, ast.FunctionDef]): Used to resolve the handler and its direct callees.
    When:
        - Every argument the handler reads out of its args mapping is looked up in the
          command's declared yml arguments.
    Then:
        - No argument is consumed by the code without being documented, so a user can
          discover every argument the command honours. This is the reverse of
          test_command_arguments_are_read_by_handler, which checks the yml -> py
          direction.
        - Infrastructure arguments resolvable from the integration parameters are exempt,
          matching the exemption applied in the other direction. An argument declared
          ``hidden: true`` still counts as declared, so reading it is not a failure.
        - When several commands share one handler, an argument declared by any of them
          counts as declared for all of them, including by a deprecated sibling. A
          shared handler routinely reads a renamed argument on behalf of its deprecated
          predecessor - for example update_security_rule_command reads "action" for
          azure-nsg-security-rule-update, while its replacement declares "access" -
          and blaming the current command for that alias would be a false positive.
    """
    # Given: a cache so each handler's reachable argument reads are computed once
    reachable_reads_cache: dict[str, set[str]] = {}
    undeclared_arguments: list[str] = []

    # Given: every argument name declared by any command sharing the same handler.
    # This spans the raw yml rather than the filtered map, so an argument kept only for
    # a deprecated sibling still counts as declared for the handler they share.
    declared_per_handler: dict[str, set[str]] = {}
    for command in raw_yml_commands:
        handler_name = dispatch_map.get(command.get("name", ""))
        if handler_name is None:
            continue
        declared_per_handler.setdefault(handler_name, set()).update(
            argument.get("name") for argument in command.get("arguments") or []
        )

    for command_name in sorted(yml_commands):
        handler_name = dispatch_map.get(command_name)
        if handler_name is None:
            continue  # covered by test_yml_commands_are_wired_in_dispatch

        if handler_name not in reachable_reads_cache:
            reachable_reads_cache[handler_name] = collect_reachable_read_arguments(handler_name, symbol_index)

        declared = declared_per_handler.get(handler_name, set())

        # When: checking each argument the code reads against the declared ones
        for argument_name in sorted(reachable_reads_cache[handler_name]):
            if argument_name in declared or argument_name in INFRASTRUCTURE_ARGUMENTS:
                continue
            undeclared_arguments.append(f"{command_name}: '{argument_name}' (handler: {handler_name})")

    # Then: every argument the code consumes is documented in the yml
    assert not undeclared_arguments, "Arguments read by the command handler but not declared in Azure.yml:\n" + "\n".join(
        undeclared_arguments
    )


def test_yml_commands_are_wired_in_dispatch(yml_commands, dispatch_map, symbol_index):
    """
    Given:
        - yml_commands (dict[str, dict]): The in-scope commands declared in Azure.yml.
        - dispatch_map (dict[str, str]): The command dispatch dict extracted from main() in Azure.py.
        - symbol_index (dict[str, ast.FunctionDef]): The index of every function and method defined in Azure.py.
    When:
        - Each yml command name is looked up in the dispatch dict, and the handler
          it points to is looked up in the symbol index.
    Then:
        - Every command resolves to a handler, so none would raise
          NotImplementedError at runtime.
        - Every resolved handler actually exists as a function in Azure.py.
    """
    # Given: the yml command names and the dispatch table
    yml_command_names = set(yml_commands)

    # When: resolving each command to its handler, then confirming that handler is
    # a real function in Azure.py rather than a stale or dangling name
    unrouted = sorted(name for name in yml_command_names if name not in dispatch_map)
    missing_handlers = sorted(
        f"{name} -> {dispatch_map[name]}"
        for name in yml_command_names
        if name in dispatch_map and dispatch_map[name] not in symbol_index
    )

    # Then: every command is routed to a handler that exists
    assert not unrouted, f"Commands declared in Azure.yml but not routed in main(): {unrouted}"
    assert not missing_handlers, f"Commands routed to functions that do not exist in Azure.py: {missing_handlers}"


def test_dispatch_commands_exist_in_yml(yml_commands, dispatch_map, deprecated_commands):
    """
    Given:
        - The command dispatch dict extracted from main() in Azure.py.
        - The in-scope, non-deprecated commands declared in Azure.yml.
        - deprecated_commands (set[str]): The commands the yml marks deprecated.
    When:
        - Each in-scope dispatch key is looked up in the yml.
    Then:
        - No dispatch entry is orphaned, i.e. every routed command is documented.
        - Deprecated commands are exempt: they are still routed in main() so that
          existing playbooks keep working, but they are intentionally absent from the
          filtered yml command map.
    """
    # Given: the in-scope dispatch keys, excluding the deprecated ones still routed
    in_scope_dispatch = {name for name in dispatch_map if is_command_in_scope(name) and name not in deprecated_commands}

    # When: checking them against the declared yml commands
    undocumented = sorted(in_scope_dispatch - set(yml_commands))

    # Then: every routed command is declared in the yml
    assert not undocumented, f"Commands routed in main() but not declared in Azure.yml: {undocumented}"


def test_command_arguments_are_read_by_handler(yml_commands, dispatch_map, symbol_index):
    """
    Given:
        - yml_commands (dict[str, dict]): The arguments declared for each in-scope command in Azure.yml.
        - dispatch_map (dict[str, str]): The handler each command is routed to.
        - symbol_index (dict[str, ast.FunctionDef]): Used to resolve the handler and its direct callees.
    When:
        - Each argument name is searched for as a string literal in the handler
          and in any AzureClient method or helper it calls directly.
    Then:
        - Every documented argument is read somewhere on the command's code path,
          proving no advertised argument is silently ignored.
        - Infrastructure arguments consumed before the handler runs are exempt, as are
          arguments marked ``hidden: true``, which are not offered to the user.
    """
    # Given: a cache so each handler's reachable strings are computed once
    reachable_strings_cache: dict[str, set[str]] = {}
    unread_arguments: list[str] = []

    for command_name, command in sorted(yml_commands.items()):
        handler_name = dispatch_map.get(command_name)
        if handler_name is None:
            continue  # covered by test_yml_commands_are_wired_in_dispatch

        if handler_name not in reachable_strings_cache:
            reachable_strings_cache[handler_name] = collect_reachable_strings(handler_name, symbol_index)
        reachable_strings = reachable_strings_cache[handler_name]

        # When: checking each declared argument against the reachable literals
        for argument in visible_arguments(command):
            argument_name = argument.get("name")
            if not argument_name or argument_name in INFRASTRUCTURE_ARGUMENTS:
                continue
            if argument_name not in reachable_strings:
                unread_arguments.append(f"{command_name}: '{argument_name}' (handler: {handler_name})")

    # Then: no documented argument is ignored by the code serving the command
    assert not unread_arguments, "Arguments declared in Azure.yml but never read by the command handler:\n" + "\n".join(
        unread_arguments
    )


def test_command_output_prefixes_are_wired(yml_commands, dispatch_map, symbol_index):
    """
    Given:
        - The contextPath outputs declared for each in-scope command in Azure.yml.
        - The output prefixes produced by the command's handler, either via the
          COMMANDS_TO_OUTPUTS_PREFIX map or a fallback/literal outputs_prefix.
    When:
        - The yml context paths are compared against the prefixes in the code.
    Then:
        - Every command whose handler declares a prefix writes context under a
          path the yml actually documents.
    """
    # Given: the explicit command -> prefix lookup used by most handlers
    from Azure import COMMANDS_TO_OUTPUTS_PREFIX

    mismatches: list[str] = []

    for command_name, command in sorted(yml_commands.items()):
        handler_name = dispatch_map.get(command_name)
        outputs = command.get("outputs") or []
        if handler_name is None or not outputs:
            continue

        context_paths = [output.get("contextPath", "") for output in outputs]

        # When: resolving the prefix the code will actually use
        mapped_prefix = COMMANDS_TO_OUTPUTS_PREFIX.get(command_name)
        candidate_prefixes = {mapped_prefix} if mapped_prefix else extract_fallback_prefix(handler_name, symbol_index)
        if not candidate_prefixes:
            continue  # handler builds context another way, e.g. a plain outputs dict

        # Then: at least one produced prefix must match a documented context path
        if not any(path == prefix or path.startswith(f"{prefix}.") for prefix in candidate_prefixes for path in context_paths):
            mismatches.append(
                f"{command_name}: code writes to {sorted(candidate_prefixes)} "
                f"but Azure.yml documents "
                f"{sorted({path.split('.')[0] + '.' + path.split('.')[1] for path in context_paths if '.' in path})}"
            )

    assert not mismatches, "Output prefixes in Azure.py do not match the contextPath declared in Azure.yml:\n" + "\n".join(
        mismatches
    )


# ---------------------------------------------------------------------------
# Unit tests for the helpers above.
#
# These guard the extractors themselves, so that a helper which silently stops
# reading Azure.py is reported as a helper bug rather than surfacing as a
# misleading failure - or a vacuous pass - in the wiring tests above.
# ---------------------------------------------------------------------------


def test_select_in_scope_commands_is_not_vacuous(yml_commands, raw_yml_commands, deprecated_commands):
    """
    Given:
        - yml_commands (dict[str, dict]): The result of select_in_scope_commands() over the
          real Azure.yml, which filters out both out-of-scope and deprecated commands.
        - raw_yml_commands (list[dict]): The same yml before any filtering.
        - deprecated_commands (set[str]): The names the yml marks deprecated.
    When:
        - The loaded map is compared against the raw command list in Azure.yml.
    Then:
        - The map is not empty, so the wiring tests below cannot pass vacuously by
          silently iterating over nothing.
        - The out-of-scope and deprecated commands that really exist in the yml were
          dropped, and everything else was kept, proving both filters are applied.
        - The raw yml definitions are preserved intact, so the arguments and outputs
          the wiring tests inspect are present rather than skipped over.
    """
    # Given: the raw, unfiltered command list straight from the yml
    raw_names = {command["name"] for command in raw_yml_commands}
    out_of_scope_names = {name for name in raw_names if not is_command_in_scope(name)}

    # When / Then: the selector returned something for the other tests to work on
    assert yml_commands, f"select_in_scope_commands() returned no commands - is {YML_PATH.name} readable and non-empty?"

    # Then: both filters kept the right commands and dropped the wrong ones
    assert out_of_scope_names, (
        "Azure.yml no longer declares any out-of-scope commands, so this test can no "
        "longer prove that is_command_in_scope filtering is applied."
    )
    assert deprecated_commands, (
        "Azure.yml no longer declares any deprecated commands, so this test can no "
        "longer prove that deprecated commands are filtered out."
    )
    assert set(yml_commands) == raw_names - out_of_scope_names - deprecated_commands

    # Then: the definitions kept their arguments and outputs, which the wiring tests
    # below silently skip when absent
    assert any(
        command.get("arguments") for command in yml_commands.values()
    ), "No loaded command declares 'arguments' - test_command_arguments_are_read_by_handler would pass vacuously."
    assert any(
        command.get("outputs") for command in yml_commands.values()
    ), "No loaded command declares 'outputs' - test_command_output_prefixes_are_wired would pass vacuously."


def test_visible_arguments_drops_only_hidden_arguments():
    """
    Given:
        - A command declaring a plain argument, one explicitly marked hidden, and one
          explicitly marked not hidden.
    When:
        - visible_arguments is called on the command.
    Then:
        - Only the hidden argument is dropped. An argument the user cannot supply is
          outside the yml <-> py contract, while everything else must still be checked.
        - The surviving definitions are returned unchanged, so callers can still read
          their names.
    """
    # Given: a command mixing hidden and visible arguments
    command = {
        "name": "azure-disk-update",
        "arguments": [
            {"name": "disk_name"},
            {"name": "internal_token", "hidden": True},
            {"name": "public_network_access", "hidden": False},
        ],
    }

    # When: filtering out the hidden arguments
    visible = visible_arguments(command)

    # Then: only the hidden one is gone, and the rest are untouched
    assert [argument["name"] for argument in visible] == ["disk_name", "public_network_access"]


def test_visible_arguments_handles_command_without_arguments():
    """
    Given:
        - A command that declares no arguments at all, such as a simple list command.
    When:
        - visible_arguments is called on it.
    Then:
        - An empty list is returned rather than raising, so the wiring tests simply
          find nothing to check for that command.
    """
    # Given / When / Then: a command with no arguments key yields nothing
    assert visible_arguments({"name": "azure-resource-group-list"}) == []


def test_extract_dispatch_map_reads_command_to_handler_pairs():
    """
    Given:
        - A parsed main() containing a dispatch dict of the shape Azure.py uses,
          mapping string command names to bare handler function names.
    When:
        - extract_dispatch_map is called on the tree.
    Then:
        - Every command name is mapped to the exact handler identifier it points to,
          which is the contract the wiring tests below depend on.
    """
    # Given: a minimal main() holding a well-formed dispatch dict
    source = (
        "def main():\n"
        f"    {DISPATCH_DICT_NAME} = {{\n"
        "        'azure-storage-account-update': storage_account_update_command,\n"
        "        'azure-disk-update': disk_update_command,\n"
        "    }\n"
    )

    # When: lifting the dispatch table out of the AST
    dispatch = extract_dispatch_map(ast.parse(source))

    # Then: both commands resolve to their handler names
    assert dispatch == {
        "azure-storage-account-update": "storage_account_update_command",
        "azure-disk-update": "disk_update_command",
    }


def test_extract_dispatch_map_raises_naming_entries_it_cannot_read():
    """
    Given:
        - A dispatch dict mixing a readable "command": handler entry with entries this
          extractor does not support: a non-string key and a value that is a call
          expression rather than a bare function name.
    When:
        - extract_dispatch_map is called on the tree.
    Then:
        - An AssertionError is raised rather than the unsupported entries being dropped,
          so their commands are never wrongly reported as unrouted.
        - The message names every offending entry, pointing straight at what to fix.
    """
    # Given: a dispatch dict containing entry shapes the extractor cannot read
    source = (
        "def main():\n"
        f"    {DISPATCH_DICT_NAME} = {{\n"
        "        'azure-disk-update': disk_update_command,\n"
        "        SOME_CONSTANT: acr_update_command,\n"
        "        'azure-acr-update': partial(acr_update_command),\n"
        "    }\n"
    )

    # When: lifting the dispatch table out of the AST
    with pytest.raises(AssertionError) as error:
        extract_dispatch_map(ast.parse(source))

    # Then: both unreadable entries are named, and the readable one is not blamed
    message = str(error.value)
    assert "SOME_CONSTANT: acr_update_command" in message
    assert "'azure-acr-update': partial(acr_update_command)" in message
    assert "disk_update_command" not in message.split("updating:")[-1]


def test_extract_dispatch_map_raises_when_dict_is_missing():
    """
    Given:
        - A parsed main() that contains no dispatch dict at all, simulating the dict
          being renamed or removed from Azure.py.
    When:
        - extract_dispatch_map is called on the tree.
    Then:
        - An AssertionError naming the expected dict is raised, so the wiring tests
          fail loudly instead of reporting every command as unrouted.
    """
    # Given: a main() with no dispatch dict
    source = "def main():\n    some_other_mapping = {'azure-disk-update': disk_update_command}\n"

    # When / Then: the missing dict is reported explicitly
    with pytest.raises(AssertionError, match=DISPATCH_DICT_NAME):
        extract_dispatch_map(ast.parse(source))


def test_extract_dispatch_map_raises_when_dict_is_empty():
    """
    Given:
        - A dispatch dict that exists but is empty, simulating the routing being moved
          out of the dict entirely.
    When:
        - extract_dispatch_map is called on the tree.
    Then:
        - An AssertionError is raised rather than an empty map being returned, so the
          failure blames this helper instead of wrongly reporting every command in
          Azure.yml as unrouted.
    """
    # Given: a main() whose dispatch dict has no entries
    source = f"def main():\n    {DISPATCH_DICT_NAME} = {{}}\n"

    # When / Then: the empty dict is reported as a helper problem
    with pytest.raises(AssertionError, match="could not extract any"):
        extract_dispatch_map(ast.parse(source))


def test_extract_registered_commands_reads_module_function():
    """
    Given:
        - A module-level function decorated with @AzureIntegration.register("<command>").
    When:
        - extract_registered_commands is called on the tree.
    Then:
        - The command is mapped to the decorated function name.
    """
    source = "@AzureIntegration.register('azure-new-command')\n" "def new_command(client, args):\n" "    return None\n"

    assert extract_registered_commands(ast.parse(source)) == {"azure-new-command": "new_command"}


def test_extract_registered_commands_reads_service_class_staticmethod():
    """
    Given:
        - A staticmethod of a service class, decorated below @staticmethod and registered with polling=True.
    When:
        - extract_registered_commands is called on the tree.
    Then:
        - The command is mapped to the method name, and the polling keyword is ignored.
    """
    source = (
        "class Storage:\n"
        "    @staticmethod\n"
        "    @AzureIntegration.register('azure-storage-new-command', polling=True)\n"
        "    def new_storage_command(args, client):\n"
        "        return None\n"
    )

    assert extract_registered_commands(ast.parse(source)) == {"azure-storage-new-command": "new_storage_command"}


def test_extract_registered_commands_reads_command_name_keyword():
    """
    Given:
        - A register decorator that passes the command with the command_name keyword.
    When:
        - extract_registered_commands is called on the tree.
    Then:
        - The keyword command name is read.
    """
    source = (
        "@AzureIntegration.register(command_name='azure-keyword-command')\n"
        "def keyword_command(client, args):\n"
        "    return None\n"
    )

    assert extract_registered_commands(ast.parse(source)) == {"azure-keyword-command": "keyword_command"}


def test_extract_registered_commands_ignores_other_decorators():
    """
    Given:
        - Functions decorated with @polling_function and with another class's register decorator.
    When:
        - extract_registered_commands is called on the tree.
    Then:
        - No command is returned.
    """
    source = (
        "@polling_function('azure-polling-command')\n"
        "def polling_command(args, client):\n"
        "    return None\n"
        "@OtherIntegration.register('other-command')\n"
        "def other_command(client, args):\n"
        "    return None\n"
    )

    assert extract_registered_commands(ast.parse(source)) == {}


def test_extract_registered_commands_raises_on_unreadable_command_name():
    """
    Given:
        - A register decorator whose command name is a variable rather than a string literal.
    When:
        - extract_registered_commands is called on the tree.
    Then:
        - An AssertionError naming the decorator is raised, instead of the command being dropped.
    """
    source = "@AzureIntegration.register(COMMAND_NAME)\ndef unreadable_command(client, args):\n    return None\n"

    with pytest.raises(AssertionError, match="AzureIntegration.register\\(COMMAND_NAME\\)"):
        extract_registered_commands(ast.parse(source))


def test_extract_registered_commands_raises_on_duplicate_command():
    """
    Given:
        - Two functions registered for the same command.
    When:
        - extract_registered_commands is called on the tree.
    Then:
        - An AssertionError naming both functions is raised.
    """
    source = (
        "@AzureIntegration.register('azure-dup-command')\n"
        "def first(client, args):\n"
        "    return None\n"
        "@AzureIntegration.register('azure-dup-command')\n"
        "def second(client, args):\n"
        "    return None\n"
    )

    with pytest.raises(AssertionError, match="first and second"):
        extract_registered_commands(ast.parse(source))


def test_build_dispatch_map_merges_mapping_and_registered_commands():
    """
    Given:
        - A COMMANDS_MAPPING dict and a registered command, where one command is in both.
    When:
        - build_dispatch_map is called on the tree.
    Then:
        - Both sources are merged, and the registered handler wins for the command in both,
          matching the runtime precedence of CloudIntegration.execute_command.
    """
    source = (
        f"{DISPATCH_DICT_NAME} = {{\n"
        "    'azure-disk-update': disk_update_command,\n"
        "    'azure-acr-update': acr_update_command,\n"
        "}\n"
        "@AzureIntegration.register('azure-acr-update')\n"
        "def new_acr_update_command(client, args):\n"
        "    return None\n"
        "@AzureIntegration.register('azure-new-command')\n"
        "def new_command(client, args):\n"
        "    return None\n"
    )

    assert build_dispatch_map(ast.parse(source)) == {
        "azure-disk-update": "disk_update_command",
        "azure-acr-update": "new_acr_update_command",
        "azure-new-command": "new_command",
    }


def test_build_symbol_index_indexes_module_functions_and_client_methods():
    """
    Given:
        - A module defining a top-level handler function alongside a client class whose
          methods are called as client.<method>(...) by that handler.
    When:
        - build_symbol_index is called on the tree.
    Then:
        - Both the module-level function and the class methods are indexed under their
          bare names, which is what lets an attribute call be resolved back to its
          definition.
        - Each entry is the FunctionDef node itself, since callers walk its body.
    """
    # Given: a module with a top-level function and a client class
    source = (
        "def disk_update_command(client, params, args):\n"
        "    pass\n"
        "\n"
        "class AzureClient:\n"
        "    def disk_update_request(self, args):\n"
        "        pass\n"
        "\n"
        "    def storage_account_update_request(self, args):\n"
        "        pass\n"
    )

    # When: indexing the module
    index = build_symbol_index(ast.parse(source))

    # Then: both kinds of definition are reachable by bare name, as AST nodes
    assert set(index) == {"disk_update_command", "disk_update_request", "storage_account_update_request"}
    assert all(isinstance(node, ast.FunctionDef) for node in index.values())
    assert index["disk_update_command"].name == "disk_update_command"


def test_build_symbol_index_prefers_module_function_over_class_method():
    """
    Given:
        - A module where a top-level function and a class method share the same name.
    When:
        - build_symbol_index is called on the tree.
    Then:
        - The module-level function wins, matching how Python resolves the bare call
          format_rule(...) inside a handler. Indexing the method instead would make the
          wiring tests inspect the wrong body.
    """
    # Given: a name defined both at module level and as a class method
    source = (
        "def format_rule(rule):\n"
        "    module_level_marker = 1\n"
        "\n"
        "class AzureClient:\n"
        "    def format_rule(self, rule):\n"
        "        class_level_marker = 2\n"
    )

    # When: indexing the module
    index = build_symbol_index(ast.parse(source))

    # Then: the module-level definition is the one that was kept
    assert "module_level_marker" in {
        target.id
        for node in ast.walk(index["format_rule"])
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name)
    }


def test_build_symbol_index_ignores_nested_functions():
    """
    Given:
        - A module-level function containing a nested inner function.
    When:
        - build_symbol_index is called on the tree.
    Then:
        - Only the outer function is indexed. Nested helpers are not callable by bare
          name from a handler, so indexing them could resolve a call to a definition
          that is not actually in scope at the call site.
    """
    # Given: a function with a closure defined inside it
    source = "def disk_update_command(client, args):\n    def inner_helper():\n        pass\n\n    return inner_helper()\n"

    # When: indexing the module
    index = build_symbol_index(ast.parse(source))

    # Then: the nested definition was not indexed
    assert set(index) == {"disk_update_command"}


def test_build_symbol_index_returns_empty_for_module_without_functions():
    """
    Given:
        - A module that defines no functions at all, only constants.
    When:
        - build_symbol_index is called on the tree.
    Then:
        - An empty index is returned without raising, since this helper reports what it
          finds and leaves the "handler does not exist" verdict to the wiring tests.
    """
    # Given: a module with no function definitions
    source = "API_VERSION = '2023-01-01'\nCOMMANDS_TO_OUTPUTS_PREFIX = {}\n"

    # When: indexing the module
    index = build_symbol_index(ast.parse(source))

    # Then: nothing is indexed, and no error is raised
    assert index == {}


def test_collect_called_names_collects_bare_and_attribute_calls():
    """
    Given:
        - A handler that calls a module-level helper by bare name and an AzureClient
          method through the client attribute, which are the two call shapes used
          throughout Azure.py.
    When:
        - collect_called_names is called on the handler.
    Then:
        - Both are returned, with the attribute call reduced to its final attribute.
          That reduction is what lets a client.<method>(...) call be looked up in the
          symbol index, which indexes methods under their bare names.
    """
    # Given: a handler using both call shapes
    source = (
        "def disk_update_command(client, params, args):\n"
        "    response = client.disk_update_request(args)\n"
        "    return format_rule(response)\n"
    )
    handler = ast.parse(source).body[0]

    # When: collecting the names it calls
    called = collect_called_names(handler)

    # Then: the bare call and the reduced attribute call are both present
    assert called == {"disk_update_request", "format_rule"}


def test_collect_called_names_reduces_chained_calls_to_final_attribute():
    """
    Given:
        - A function using the chained attribute calls that Azure.py really makes, such
          as self.ms_client.http_request(...) and urllib.parse.urljoin(...).
    When:
        - collect_called_names is called on it.
    Then:
        - Each call contributes only its final attribute, and the intermediate
          attributes are not reported as calls. Treating an intermediate such as
          'ms_client' or 'parse' as a call could resolve it to an unrelated same-named
          function in the symbol index.
    """
    # Given: a client method using the chained call shapes found in Azure.py
    source = (
        "def http_request(self, method, url_suffix, azure_ad_endpoint):\n"
        "    token_url = urllib.parse.urljoin(azure_ad_endpoint, url_suffix)\n"
        "    return self.ms_client.http_request(method=method, full_url=token_url)\n"
    )
    handler = ast.parse(source).body[0]

    # When: collecting the names it calls
    called = collect_called_names(handler)

    # Then: only the final attributes are reported, not 'parse' or 'ms_client'
    assert called == {"urljoin", "http_request"}


def test_collect_called_names_includes_nested_and_argument_calls():
    """
    Given:
        - A handler whose calls appear inside a nested block and as an argument to
          another call, rather than as plain top-level statements.
    When:
        - collect_called_names is called on the handler.
    Then:
        - Every call is found regardless of nesting depth, because the whole function
          body is walked. A handler that only reaches its client inside an if branch
          must still be seen, or the argument wiring test would report false failures.
    """
    # Given: a handler with calls nested in a branch and inside another call
    source = (
        "def acr_update_command(client, args):\n"
        "    if args.get('enabled'):\n"
        "        for item in build_items(args):\n"
        "            client.acr_update_request(format_rule(item))\n"
    )
    handler = ast.parse(source).body[0]

    # When: collecting the names it calls
    called = collect_called_names(handler)

    # Then: nested and nested-as-argument calls are all collected
    assert called == {"get", "build_items", "acr_update_request", "format_rule"}


def test_collect_called_names_returns_empty_for_handler_without_calls():
    """
    Given:
        - A handler that makes no calls at all.
    When:
        - collect_called_names is called on it.
    Then:
        - An empty set is returned without raising, so collect_reachable_strings simply
          falls back to the handler's own string literals.
    """
    # Given: a handler with no calls in its body
    source = "def disk_update_command(client, args):\n    return args\n"
    handler = ast.parse(source).body[0]

    # When / Then: nothing is collected, and no error is raised
    assert collect_called_names(handler) == set()


def test_collect_string_constants_collects_argument_keys_at_any_depth():
    """
    Given:
        - A handler that reads its argument keys inside a branch, a nested dict literal
          and a subscript, which is how Azure.py handlers build request payloads.
    When:
        - collect_string_constants is called on the handler.
    Then:
        - Every string literal is returned regardless of nesting depth, since the
          argument wiring test relies on finding an argument name anywhere on the
          handler's code path.
    """
    # Given: a handler reading argument keys at several nesting depths
    source = (
        "def disk_update_command(client, args):\n"
        '    if args.get("public_network_access"):\n'
        '        payload = {"properties": {"networkAccessPolicy": args["network_access_policy"]}}\n'
        "    return client.disk_update_request(payload)\n"
    )
    handler = ast.parse(source).body[0]

    # When: collecting its string literals
    strings = collect_string_constants(handler)

    # Then: keys nested in a branch, a dict literal and a subscript are all found
    assert strings == {"public_network_access", "properties", "networkAccessPolicy", "network_access_policy"}


def test_collect_string_constants_ignores_non_string_constants():
    """
    Given:
        - A handler containing numeric, boolean and None constants alongside a single
          argument key.
    When:
        - collect_string_constants is called on the handler.
    Then:
        - Only the string literal is returned. Non-string constants can never match an
          argument name, so including them would only add noise that might mask a real
          unread argument.
    """
    # Given: a handler mixing string and non-string constants
    source = (
        "def disk_update_command(client, args):\n"
        "    timeout = 30\n"
        "    enabled = True\n"
        "    missing = None\n"
        '    return client.disk_update_request(args["disk_name"], timeout, enabled, missing)\n'
    )
    handler = ast.parse(source).body[0]

    # When: collecting its string literals
    strings = collect_string_constants(handler)

    # Then: only the argument key is returned
    assert strings == {"disk_name"}


def test_collect_string_constants_includes_docstring_text():
    """
    Given:
        - A handler whose docstring mentions an argument name that the body never reads.
    When:
        - collect_string_constants is called on the handler.
    Then:
        - The docstring is returned along with the real literals, confirming the
          documented caveat that docstrings add harmless extra entries. They can only
          mask a failure, never invent one, so this is a known limitation of the
          argument wiring test rather than a defect.
    """
    # Given: a handler documenting an argument it does not actually read
    source = (
        "def disk_update_command(client, args):\n"
        '    """Update a disk, honouring data_access_auth_mode."""\n'
        '    return client.disk_update_request(args["disk_name"])\n'
    )
    handler = ast.parse(source).body[0]

    # When: collecting its string literals
    strings = collect_string_constants(handler)

    # Then: the real key is found, and the docstring text is included as documented
    assert "disk_name" in strings
    assert any("data_access_auth_mode" in text for text in strings)


def test_collect_string_constants_collects_fstring_literal_parts_only():
    """
    Given:
        - A client method building a URL with an f-string, the shape Azure.py uses for
          every request path.
    When:
        - collect_string_constants is called on it.
    Then:
        - The literal fragments around the placeholders are returned, and the
          interpolated names are not, since those are Name nodes rather than string
          constants. An argument referenced only by interpolation is therefore not
          matched by its fragment, which is why the handler must still read the
          argument key itself somewhere on the path.
    """
    # Given: a client method interpolating a value into a request path
    source = (
        "def disk_update_request(self, subscription_id, args):\n"
        '    url = f"/subscriptions/{subscription_id}/disks"\n'
        "    return self.http_request(url)\n"
    )
    handler = ast.parse(source).body[0]

    # When: collecting its string literals
    strings = collect_string_constants(handler)

    # Then: only the literal fragments are collected, not the interpolated name
    assert strings == {"/subscriptions/", "/disks"}


def test_collect_read_argument_names_collects_the_three_read_shapes():
    """
    Given:
        - A handler reading arguments via args.get("x"), args.get("x", default),
          args["x"] and "x" in args, which are the shapes Azure.py uses.
    When:
        - collect_read_argument_names is called on the handler.
    Then:
        - Every argument name is returned, so the py -> yml test below sees the full
          set of arguments the code actually consumes.
    """
    # Given: a handler using all four read forms
    source = (
        "def storage_account_update_command(client, args):\n"
        '    account_name = args.get("account_name", "")\n'
        '    kind = args.get("kind")\n'
        '    tags = args["tags"].split(",")\n'
        '    if "use_sub_domain_name" in args:\n'
        "        pass\n"
    )
    handler = ast.parse(source).body[0]

    # When: collecting the argument names it reads
    read = collect_read_argument_names(handler)

    # Then: all four are found
    assert read == {"account_name", "kind", "tags", "use_sub_domain_name"}


def test_collect_read_argument_names_ignores_unrelated_literals_and_mappings():
    """
    Given:
        - A handler containing string literals that are not command arguments: a read
          from the params mapping, a response key, a URL fragment, and a dynamic
          args.get(key) whose name is not a literal.
    When:
        - collect_read_argument_names is called on the handler.
    Then:
        - Only the genuine args read is returned. This precision is what makes the
          py -> yml assertion safe, since a stray literal would otherwise be reported
          as an argument missing from the yml.
    """
    # Given: a handler mixing a real args read with unrelated literals
    source = (
        "def disk_update_command(client, params, args, key):\n"
        '    subscription_id = params.get("subscription_id")\n'
        '    disk_name = args.get("disk_name")\n'
        "    dynamic = args.get(key)\n"
        '    url = "/providers/Microsoft.Compute/disks"\n'
        '    return response["properties"]["diskState"]\n'
    )
    handler = ast.parse(source).body[0]

    # When: collecting the argument names it reads
    read = collect_read_argument_names(handler)

    # Then: only the real args read is reported
    assert read == {"disk_name"}


def test_extract_fallback_prefix_reads_both_prefix_shapes():
    """
    Given:
        - A handler using the COMMANDS_TO_OUTPUTS_PREFIX.get(command, "<fallback>")
          lookup, and another passing outputs_prefix= directly to CommandResults, which
          are the two shapes Azure.py uses to declare a context prefix.
    When:
        - extract_fallback_prefix is called on each handler.
    Then:
        - The prefix is recovered from both shapes, so the output wiring test can
          compare it against the contextPath declared in the yml.
    """
    # Given: one handler per prefix shape, indexed as build_symbol_index would
    source = (
        "def disk_update_command(client, args):\n"
        '    prefix = COMMANDS_TO_OUTPUTS_PREFIX.get(command, "Azure.Compute.Disks")\n'
        "    return CommandResults(outputs_prefix=prefix, outputs=response)\n"
        "\n"
        "def acr_update_command(client, args):\n"
        '    return CommandResults(outputs_prefix="Azure.ContainerRegistry", outputs=response)\n'
    )
    symbol_index = build_symbol_index(ast.parse(source))

    # When / Then: each shape yields its prefix
    assert extract_fallback_prefix("disk_update_command", symbol_index) == {"Azure.Compute.Disks"}
    assert extract_fallback_prefix("acr_update_command", symbol_index) == {"Azure.ContainerRegistry"}


def test_extract_fallback_prefix_ignores_non_literal_and_unrelated_lookups():
    """
    Given:
        - A handler whose outputs_prefix is a variable rather than a literal, whose
          COMMANDS_TO_OUTPUTS_PREFIX lookup has no fallback argument, and which calls
          .get on an unrelated mapping.
    When:
        - extract_fallback_prefix is called on the handler.
    Then:
        - Nothing is returned, so the output wiring test skips the command rather than
          comparing the yml against a prefix that was never actually declared.
    """
    # Given: a handler declaring its prefix in ways this extractor cannot read
    source = (
        "def disk_update_command(client, args):\n"
        "    prefix = COMMANDS_TO_OUTPUTS_PREFIX.get(command)\n"
        '    other = SOME_OTHER_MAP.get(command, "Azure.NotAPrefix")\n'
        "    return CommandResults(outputs_prefix=prefix, outputs=response)\n"
    )
    symbol_index = build_symbol_index(ast.parse(source))

    # When / Then: no prefix is claimed
    assert extract_fallback_prefix("disk_update_command", symbol_index) == set()


def test_extract_fallback_prefix_collects_every_prefix_a_handler_may_write():
    """
    Given:
        - A handler that returns a different context prefix on each branch, so more
          than one prefix is reachable at runtime.
    When:
        - extract_fallback_prefix is called on the handler.
    Then:
        - Every reachable prefix is returned. The output wiring test then passes if any
          of them matches the yml, which is the intended behaviour for a handler that
          serves several commands.
    """
    # Given: a handler writing to two different prefixes
    source = (
        "def storage_account_update_command(client, args):\n"
        '    if args.get("container_name"):\n'
        '        return CommandResults(outputs_prefix="Azure.Storage.Containers", outputs=response)\n'
        '    return CommandResults(outputs_prefix="Azure.Storage.StorageAccounts", outputs=response)\n'
    )
    symbol_index = build_symbol_index(ast.parse(source))

    # When / Then: both branches contribute their prefix
    assert extract_fallback_prefix("storage_account_update_command", symbol_index) == {
        "Azure.Storage.Containers",
        "Azure.Storage.StorageAccounts",
    }


def test_extract_fallback_prefix_returns_empty_for_unknown_handler():
    """
    Given:
        - A handler name that is not present in the symbol index, which happens when a
          command is routed to a function that does not exist.
    When:
        - extract_fallback_prefix is called with that name.
    Then:
        - An empty set is returned rather than raising, leaving the missing-handler
          verdict to test_yml_commands_are_wired_in_dispatch, which reports it with a
          far clearer message.
    """
    # Given: an index that does not contain the requested handler
    symbol_index = build_symbol_index(ast.parse("def disk_update_command(client, args):\n    pass\n"))

    # When / Then: the unknown name yields nothing, and no error is raised
    assert extract_fallback_prefix("no_such_command", symbol_index) == set()


# ---------------------------------------------------------------------------
# Storage FileShare command tests (migrated from AzureStorageFileShare pack)
# ---------------------------------------------------------------------------


def test_storage_fileshare_create_command_success(mocker, client, mock_params):
    """
    Given: An Azure client whose create_share_request (Microsoft.Storage ARM) creates the share.
    When: The storage_fileshare_create_command function is called with valid snake_case args.
    Then: The function calls create_share_request on the ARM control plane and returns a success message only.
    """
    from Azure import storage_fileshare_create_command

    args = {
        "subscription_id": "mock_subscription_id",
        "resource_group_name": "mock_resource_group",
        "account_name": "mockaccount",
        "share_name": "mock-share",
    }
    mocker.patch.object(client, "create_share_request")

    result = storage_fileshare_create_command(client, mock_params, args)

    client.create_share_request.assert_called_once_with(
        "mock_subscription_id", "mock_resource_group", "mockaccount", "mock-share"
    )
    assert isinstance(result, CommandResults)
    assert result.outputs is None
    assert result.readable_output == "Share mock-share successfully created."


def test_storage_fileshare_create_command_invalid_name(mocker, client, mock_params):
    """
    Given: An Azure client and a request to create a file share with an invalid share name.
    When: The storage_fileshare_create_command function is called with an invalid share name.
    Then: The function raises an exception about the invalid share name.
    """
    from Azure import storage_fileshare_create_command

    args = {
        "subscription_id": "mock_subscription_id",
        "resource_group_name": "mock_resource_group",
        "account_name": "mockaccount",
        "share_name": "mock--share",
    }

    with pytest.raises(Exception) as excinfo:
        storage_fileshare_create_command(client, mock_params, args)

    assert "The specified share name is invalid" in str(excinfo.value)


def test_storage_fileshare_delete_command_success(mocker, client, mock_params):
    """
    Given: An Azure client and a request to delete a file share via the Microsoft.Storage ARM control plane.
    When: The storage_fileshare_delete_command function is called with valid snake_case args.
    Then: The function calls delete_share_request on the ARM control plane and returns a success message.
    """
    from Azure import storage_fileshare_delete_command

    args = {
        "subscription_id": "mock_subscription_id",
        "resource_group_name": "mock_resource_group",
        "account_name": "mockaccount",
        "share_name": "mock-share",
    }
    mocker.patch.object(client, "delete_share_request")

    result = storage_fileshare_delete_command(client, mock_params, args)

    client.delete_share_request.assert_called_once_with(
        "mock_subscription_id", "mock_resource_group", "mockaccount", "mock-share"
    )
    assert isinstance(result, CommandResults)
    assert result.readable_output == "Share mock-share successfully deleted."


def test_storage_fileshare_list_command_success(mocker, client, mock_params):
    """
    Given: An Azure client whose list_shares_request (Microsoft.Storage ARM) returns a JSON share list.
    When: The storage_fileshare_list_command function is called.
    Then: The function returns CommandResults with the Azure.Storage.FileShares prefix and parsed share names.
    """
    from Azure import storage_fileshare_list_command

    json_response = {
        "value": [
            {
                "id": "/subscriptions/mock_subscription_id/resourceGroups/mock_resource_group/providers/"
                "Microsoft.Storage/storageAccounts/mockaccount/fileServices/default/shares/my-file-share",
                "name": "my-file-share",
                "type": "Microsoft.Storage/storageAccounts/fileServices/shares",
                "etag": '"0x8DABCDEF"',
                "properties": {
                    "accessTier": "TransactionOptimized",
                    "shareQuota": 100,
                    "lastModifiedTime": "2025-01-01T00:00:00.0000000Z",
                    "enabledProtocols": "SMB",
                    "leaseState": "Available",
                },
            },
            {
                "id": "/subscriptions/mock_subscription_id/resourceGroups/mock_resource_group/providers/"
                "Microsoft.Storage/storageAccounts/mockaccount/fileServices/default/shares/my-share",
                "name": "my-share",
                "type": "Microsoft.Storage/storageAccounts/fileServices/shares",
                "etag": '"0x8DFEDCBA"',
                "properties": {
                    "accessTier": "Hot",
                    "shareQuota": 5120,
                    "lastModifiedTime": "2025-02-02T00:00:00.0000000Z",
                    "enabledProtocols": "SMB",
                    "leaseState": "Available",
                },
            },
        ]
    }
    mocker.patch.object(client, "list_shares_request", return_value=json_response)

    args = {
        "subscription_id": "mock_subscription_id",
        "resource_group_name": "mock_resource_group",
        "account_name": "mockaccount",
    }
    result = storage_fileshare_list_command(client, mock_params, args)

    client.list_shares_request.assert_called_once_with("mock_subscription_id", "mock_resource_group", "mockaccount", "50", "")
    assert isinstance(result, CommandResults)
    shares = result.outputs["Azure.Storage.FileShares(val.id && val.id == obj.id)"]
    assert len(shares) == 2
    # Full share objects are passed through as-is with native camelCase keys.
    assert shares[0].get("name") == "my-file-share"
    assert shares[1].get("name") == "my-share"
    assert shares[0].get("properties", {}).get("accessTier") == "TransactionOptimized"
    assert shares[0].get("properties", {}).get("shareQuota") == 100
    assert shares[1].get("etag") == '"0x8DFEDCBA"'
    # No nextLink in the response -> next token is None and no pagination hint.
    assert result.outputs["Azure.Storage(true)"] == {"FileSharesNextToken": None}
    assert "next_token" not in result.readable_output
    # Readable output only surfaces Name/Id/Type.
    assert "Access Tier" not in result.readable_output
    assert "my-file-share" in result.readable_output


def test_storage_fileshare_list_command_with_next_link(mocker, client, mock_params):
    """
    Given: An Azure client whose list_shares_request returns a page of shares along with a nextLink.
    When: The storage_fileshare_list_command function is called.
    Then: The shares are returned under Azure.Storage.FileShares and the nextLink under Azure.Storage.FileSharesNextToken,
          and the readable output instructs the user how to fetch the next page.
    """
    from Azure import storage_fileshare_list_command

    next_link = (
        "https://management.azure.com/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/res9290/providers/"
        "Microsoft.Storage/storageAccounts/sto1590/fileServices/default/shares?api-version=2022-09-01"
        "&$maxpagesize=2&$skipToken=/sto1590/share5103"
    )
    share_id_prefix = (
        "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/res9290/providers/"
        "Microsoft.Storage/storageAccounts/sto1590/fileServices/default/shares/"
    )
    paid_bursting = {
        "paidBurstingEnabled": True,
        "paidBurstingMaxBandwidthMibps": 10340,
        "paidBurstingMaxIops": 102400,
    }
    json_response = {
        "nextLink": next_link,
        "value": [
            {
                "name": "share1644",
                "type": "Microsoft.Storage/storageAccounts/fileServices/shares",
                "etag": '"0x8D589847D51C7DE"',
                "id": f"{share_id_prefix}share1644",
                "properties": {
                    "fileSharePaidBursting": paid_bursting,
                    "lastModifiedTime": "2019-05-14T08:20:47Z",
                    "shareQuota": 1024,
                },
            },
            {
                "name": "share4052",
                "type": "Microsoft.Storage/storageAccounts/fileServices/shares",
                "etag": '"0x8D589847DAB5AF9"',
                "id": f"{share_id_prefix}share4052",
                "properties": {
                    "fileSharePaidBursting": paid_bursting,
                    "lastModifiedTime": "2019-05-14T08:20:47Z",
                    "shareQuota": 1024,
                },
            },
        ],
    }
    mocker.patch.object(client, "list_shares_request", return_value=json_response)

    args = {
        "subscription_id": "00000000-0000-0000-0000-000000000000",
        "resource_group_name": "res9290",
        "account_name": "sto1590",
        "limit": "2",
    }
    result = storage_fileshare_list_command(client, mock_params, args)

    client.list_shares_request.assert_called_once_with("00000000-0000-0000-0000-000000000000", "res9290", "sto1590", "2", "")
    shares = result.outputs["Azure.Storage.FileShares(val.id && val.id == obj.id)"]
    assert [share["name"] for share in shares] == ["share1644", "share4052"]
    assert shares[0]["properties"]["fileSharePaidBursting"]["paidBurstingMaxIops"] == 102400
    assert result.outputs["Azure.Storage(true)"] == {"FileSharesNextToken": next_link}
    assert result.raw_response == json_response


def test_storage_fileshare_list_command_forwards_next_token(mocker, client, mock_params):
    """
    Given: A next_token argument holding the nextLink of a previous page, and a response that is the last page.
    When: The storage_fileshare_list_command function is called.
    Then: The next_token is forwarded to list_shares_request, and the stale token is cleared from the context.
    """
    from Azure import storage_fileshare_list_command

    next_link = "https://management.azure.com/subscriptions/sub/next?api-version=2022-09-01&$skipToken=/acc/share2"
    share = {"id": "share-2-id", "name": "share2", "type": "Microsoft.Storage/storageAccounts/fileServices/shares"}
    mocker.patch.object(client, "list_shares_request", return_value={"value": [share]})

    args = {
        "subscription_id": "sub",
        "resource_group_name": "rg",
        "account_name": "acc",
        "next_token": next_link,
    }
    result = storage_fileshare_list_command(client, mock_params, args)

    client.list_shares_request.assert_called_once_with("sub", "rg", "acc", "50", next_link)
    assert result.outputs["Azure.Storage.FileShares(val.id && val.id == obj.id)"] == [share]
    assert result.outputs["Azure.Storage(true)"] == {"FileSharesNextToken": None}


def test_list_shares_request_uses_next_token(mocker, client):
    """
    Given: A next_token (nextLink URI) from a previous page.
    When: list_shares_request is called with the next_token.
    Then: The request is sent to the nextLink URI as-is, without adding api-version/$maxpagesize params.
    """
    next_link = "https://management.azure.com/next?api-version=2022-09-01&$maxpagesize=2&$skipToken=/sto1590/share5103"
    http_mock = mocker.patch.object(client, "http_request", return_value={"value": []})

    client.list_shares_request("sub", "rg", "account", "2", next_link)

    http_mock.assert_called_once_with(method="GET", full_url=next_link, params={})


def test_list_shares_request_rejects_foreign_next_token(mocker, client):
    """
    Given: A next_token pointing at a host other than the configured Azure management endpoint.
    When: list_shares_request is called with the next_token.
    Then: A DemistoException is raised and no HTTP request is sent.
    """
    http_mock = mocker.patch.object(client, "http_request", return_value={"value": []})

    with pytest.raises(DemistoException, match="Invalid next_token"):
        client.list_shares_request("sub", "rg", "account", "2", "https://attacker.example.com/next?$skipToken=abc")

    http_mock.assert_not_called()


def test_list_shares_request_without_next_token(mocker, client):
    """
    Given: No next_token.
    When: list_shares_request is called.
    Then: The request is sent to the ARM shares URL with api-version and $maxpagesize params.
    """
    from Azure import FILESHARE_ARM_API_VERSION

    http_mock = mocker.patch.object(client, "http_request", return_value={"value": []})

    client.list_shares_request("sub", "rg", "account", "2")

    call_kwargs = http_mock.call_args.kwargs
    assert call_kwargs["full_url"].endswith("/storageAccounts/account/fileServices/default/shares")
    assert call_kwargs["params"] == {"api-version": FILESHARE_ARM_API_VERSION, "$maxpagesize": "2"}


def test_storage_fileshare_content_list_command_success(mocker, client, mock_params):
    """
    Given: An Azure client with a mocked list_directories_and_files_request returning directory content XML.
    When: The storage_fileshare_content_list_command function is called with a share name.
    Then: The function returns CommandResults with the Azure.Storage.FileShares prefix and parsed content.
    """
    from Azure import storage_fileshare_content_list_command

    xml_response = (
        '<?xml version="1.0" encoding="utf-8"?>'
        "<EnumerationResults>"
        "<DirectoryId>mock_dir_id</DirectoryId>"
        "<Entries>"
        "<File><Name>mock_file.png</Name><FileId>mock_file_id</FileId>"
        "<Properties>"
        "<Content-Length>10</Content-Length>"
        "<CreationTime>2025-01-01T00:00:00.0000000Z</CreationTime>"
        "<LastAccessTime>2025-01-01T00:00:00.0000000Z</LastAccessTime>"
        "<LastWriteTime>2025-01-01T00:00:00.0000000Z</LastWriteTime>"
        "<ChangeTime>2025-01-01T00:00:00.0000000Z</ChangeTime>"
        "<Last-Modified>Wed, 01 Jan 2025 00:00:00 GMT</Last-Modified>"
        "</Properties></File>"
        "<Directory><Name>mock_directory</Name><FileId>mock_directory_id</FileId>"
        "<Properties>"
        "<CreationTime>2025-01-01T00:00:00.0000000Z</CreationTime>"
        "<LastAccessTime>2025-01-01T00:00:00.0000000Z</LastAccessTime>"
        "<LastWriteTime>2025-01-01T00:00:00.0000000Z</LastWriteTime>"
        "<ChangeTime>2025-01-01T00:00:00.0000000Z</ChangeTime>"
        "<Last-Modified>Wed, 01 Jan 2025 00:00:00 GMT</Last-Modified>"
        "</Properties></Directory>"
        "</Entries>"
        "<NextMarker/>"
        "</EnumerationResults>"
    )
    mocker.patch.object(client, "list_directories_and_files_request", return_value=xml_response)

    args = {"subscription_id": "mock_subscription_id", "account_name": "mockaccount", "share_name": "mock-share"}
    result = storage_fileshare_content_list_command(client, mock_params, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.Storage.FileShares"
    assert result.outputs.get("name") == "mock-share"
    assert result.outputs.get("Content").get("File")[0].get("Name") == "mock_file.png"
    assert result.outputs.get("Content").get("Directory")[0].get("Name") == "mock_directory"
    assert result.outputs.get("ContentNextToken") is None
    assert "NextToken" not in result.outputs.get("Content")
    assert "next_token" not in result.readable_output


def test_storage_fileshare_content_list_command_with_next_token(mocker, client, mock_params):
    """
    Given: An Azure client and a next_token argument, with a response containing a NextMarker value.
    When: The storage_fileshare_content_list_command function is called with the next_token argument.
    Then: The next_token value is passed to the client request as the marker, and the returned
          NextMarker is exposed as ContentNextToken and mentioned in the readable output.
    """
    from Azure import storage_fileshare_content_list_command

    xml_response = (
        '<?xml version="1.0" encoding="utf-8"?>'
        "<EnumerationResults>"
        "<DirectoryId>mock_dir_id</DirectoryId>"
        "<Entries></Entries>"
        "<NextMarker>mock-next-marker</NextMarker>"
        "</EnumerationResults>"
    )
    request_mock = mocker.patch.object(client, "list_directories_and_files_request", return_value=xml_response)

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "share_name": "mock-share",
        "next_token": "mock-marker",
    }
    result = storage_fileshare_content_list_command(client, mock_params, args)

    request_mock.assert_called_once_with("mockaccount", "mock-share", "", None, "50", "mock-marker")
    assert result.outputs.get("ContentNextToken") == "mock-next-marker"
    assert "next_token" in result.readable_output


def test_storage_fileshare_directory_create_command_success(mocker, client, mock_params):
    """
    Given: An Azure client and a request to create a directory with a valid name.
    When: The storage_fileshare_directory_create_command function is called with valid snake_case args.
    Then: The function calls the client's create_directory_request and returns a success message.
    """
    from Azure import storage_fileshare_directory_create_command

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "share_name": "mock-share",
        "directory_name": "mock_directory",
    }
    mocker.patch.object(client, "create_directory_request")

    result = storage_fileshare_directory_create_command(client, mock_params, args)

    assert isinstance(result, CommandResults)
    assert result.readable_output == "mock_directory Directory successfully created in mock-share."


def test_storage_fileshare_directory_create_command_invalid_name(mocker, client, mock_params):
    """
    Given: An Azure client and a request to create a directory with an invalid name.
    When: The storage_fileshare_directory_create_command function is called with an invalid directory name.
    Then: The function raises an exception about the invalid directory name.
    """
    from Azure import storage_fileshare_directory_create_command

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "share_name": "mock-share",
        "directory_name": "mock<directory",
    }

    with pytest.raises(Exception) as excinfo:
        storage_fileshare_directory_create_command(client, mock_params, args)

    assert "The specified directory name is invalid" in str(excinfo.value)


def test_storage_fileshare_directory_delete_command_success(mocker, client, mock_params):
    """
    Given: An Azure client and a request to delete a directory.
    When: The storage_fileshare_directory_delete_command function is called with valid snake_case args.
    Then: The function calls the client's delete_directory_request and returns a success message.
    """
    from Azure import storage_fileshare_directory_delete_command

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "share_name": "mock-share",
        "directory_name": "mock_directory",
    }
    mocker.patch.object(client, "delete_directory_request")

    result = storage_fileshare_directory_delete_command(client, mock_params, args)

    assert isinstance(result, CommandResults)
    assert result.readable_output == "mock_directory Directory successfully deleted from mock-share."


def test_storage_fileshare_file_create_command_success(mocker, client, mock_params):
    """
    Given: An Azure client and a request to create a file in a share from a War Room entry ID.
    When: The storage_fileshare_file_create_command function is called with valid snake_case args.
    Then: The function calls create_file_request and add_file_content_request and returns a success message.
    """
    from Azure import storage_fileshare_file_create_command

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "share_name": "mock-share",
        "file_entry_id": "mock_entry_id",
        "file_name": "mock_file.txt",
        "directory_path": "mock/path",
    }
    mocker.patch.object(demisto, "getFilePath", return_value={"path": "mock_path", "name": "mock_file.txt"})
    mock_stat = mocker.MagicMock()
    mock_stat.st_size = 1024
    mocker.patch("Azure.Path.stat", return_value=mock_stat)
    mock_open = mocker.patch("Azure.Path.open", mocker.mock_open(read_data=b"mock_data"))
    mocker.patch.object(client, "create_file_request")
    mocker.patch.object(client, "add_file_content_request")

    result = storage_fileshare_file_create_command(client, mock_params, args)

    client.create_file_request.assert_called_once_with("mockaccount", "mock-share", "mock_file.txt", 1024, "mock/path")
    client.add_file_content_request.assert_called_once_with(
        "mockaccount", "mock-share", "mock_file.txt", mock_open.return_value, 1024, "mock/path"
    )
    assert isinstance(result, CommandResults)
    assert result.readable_output == "File successfully created in mock-share."


def test_storage_fileshare_file_get_command_success(mocker, client, mock_params):
    """
    Given: An Azure client and a request to get a file from a share.
    When: The storage_fileshare_file_get_command function is called with valid snake_case args.
    Then: The function calls the client's get_file_request and returns a fileResult.
    """
    from Azure import storage_fileshare_file_get_command

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "share_name": "mock-share",
        "file_name": "mock_file.txt",
    }
    mock_response = mocker.Mock()
    mock_response.content = b"mock file content"
    mocker.patch.object(client, "get_file_request", return_value=mock_response)
    mock_file_result = mocker.patch("Azure.fileResult", return_value="file_result_object")

    result = storage_fileshare_file_get_command(client, mock_params, args)

    mock_file_result.assert_called_once_with(filename="mock_file.txt", data=b"mock file content")
    assert result == "file_result_object"


def test_storage_fileshare_file_delete_command_success(mocker, client, mock_params):
    """
    Given: An Azure client and a request to delete a file from a share.
    When: The storage_fileshare_file_delete_command function is called with valid snake_case args.
    Then: The function calls the client's delete_file_request and returns a success message.
    """
    from Azure import storage_fileshare_file_delete_command

    args = {
        "subscription_id": "mock_subscription_id",
        "account_name": "mockaccount",
        "share_name": "mock-share",
        "file_name": "mock_file.txt",
    }
    mocker.patch.object(client, "delete_file_request")

    result = storage_fileshare_file_delete_command(client, mock_params, args)

    assert isinstance(result, CommandResults)
    assert result.readable_output == "File mock_file.txt successfully deleted from mock-share."


@pytest.mark.parametrize(
    "method_name, method_kwargs",
    [
        ("list_directories_and_files_request", {}),
        ("create_directory_request", {"directory_name": "mock-dir"}),
        ("delete_directory_request", {"directory_name": "mock-dir"}),
        ("create_file_request", {"file_name": "mock_file.txt", "content_length": 10}),
        ("add_file_content_request", {"file_name": "mock_file.txt", "file_data": b"0123456789", "content_length": 10}),
        ("get_file_request", {"file_name": "mock_file.txt"}),
        ("delete_file_request", {"file_name": "mock_file.txt"}),
    ],
)
def test_fileshare_data_plane_requests_send_file_request_intent(mocker, client, method_name, method_kwargs):
    """
    Given: An Azure client calling an Azure Files data-plane (file.core.windows.net) request method.
    When: The request is sent with an OAuth token.
    Then: The x-ms-file-request-intent header required by Azure Files for OAuth requests is set to "backup".
    """
    mocker.patch.object(client, "http_request")

    getattr(client, method_name)(account_name="mockaccount", share_name="mock-share", **method_kwargs)

    client.http_request.assert_called_once()
    assert client.headers["x-ms-file-request-intent"] == "backup"


""" LOG ANALYTICS TESTS (migrated from the standalone Azure Log Analytics pack) """

LOG_ANALYTICS_ARGS = {
    "subscription_id": "mock_subscription_id",
    "resource_group_name": "mock_resource_group",
    "workspace_name": "mock_workspace",
}

MOCKED_LA_SAVED_SEARCHES_OUTPUT = {
    "value": [
        {
            "id": "mock_id/mock_saved_search",
            "etag": "mock_etag",
            "properties": {"displayName": "mock saved search", "query": "mock_query"},
        },
        {"id": "mock_id/another_saved_search", "properties": {"displayName": "another"}},
    ]
}

MOCKED_LA_SAVED_SEARCH_OUTPUT = {
    "id": "mock_id/mock_saved_search",
    "etag": "mock_etag",
    "type": "Microsoft.OperationalInsights/savedSearches",
    "properties": {"category": "mock_category", "displayName": "mock display", "query": "mock_query", "version": 2},
}


def test_log_analytics_saved_searches_list_command_success(mocker):
    """
    Given:
        - An Azure client whose log_analytics_saved_searches_list returns saved searches.
    When:
        - log_analytics_saved_searches_list_command is called.
    Then:
        - It returns CommandResults with the Azure.LogAnalytics.SavedSearches prefix and the raw API outputs.
    """
    from Azure import log_analytics_saved_searches_list_command

    client = mocker.MagicMock()
    mocker.patch.object(client, "log_analytics_saved_searches_list", return_value=MOCKED_LA_SAVED_SEARCHES_OUTPUT)

    result = log_analytics_saved_searches_list_command(client, {}, dict(LOG_ANALYTICS_ARGS))

    assert result.outputs_prefix == "Azure.LogAnalytics.SavedSearches"
    assert len(result.outputs) == 2
    assert result.outputs[0]["id"] == "mock_id/mock_saved_search"
    assert result.outputs[0]["properties"]["displayName"] == "mock saved search"


def test_log_analytics_saved_search_get_command_success(mocker):
    """
    Given:
        - An Azure client whose log_analytics_saved_search_get returns a saved search.
    When:
        - log_analytics_saved_search_get_command is called with saved_search_id.
    Then:
        - It returns CommandResults with the raw saved search.
    """
    from Azure import log_analytics_saved_search_get_command

    client = mocker.MagicMock()
    mocker.patch.object(client, "log_analytics_saved_search_get", return_value=MOCKED_LA_SAVED_SEARCH_OUTPUT)

    args = dict(LOG_ANALYTICS_ARGS) | {"saved_search_id": "mock_saved_search"}
    result = log_analytics_saved_search_get_command(client, {}, args)

    assert result.outputs_prefix == "Azure.LogAnalytics.SavedSearches"
    assert result.outputs["id"] == "mock_id/mock_saved_search"
    assert result.outputs["properties"]["category"] == "mock_category"


def test_log_analytics_saved_search_create_update_command_success(mocker):
    """
    Given:
        - An Azure client whose log_analytics_saved_search_create_update returns a saved search.
    When:
        - log_analytics_saved_search_create_update_command is called with all required args.
    Then:
        - It returns CommandResults and passes the correct properties body to the client.
    """
    from Azure import log_analytics_saved_search_create_update_command

    client = mocker.MagicMock()
    mocker.patch.object(client, "log_analytics_saved_search_create_update", return_value=MOCKED_LA_SAVED_SEARCH_OUTPUT)

    args = dict(LOG_ANALYTICS_ARGS) | {
        "saved_search_id": "mock_saved_search",
        "category": "mock_category",
        "display_name": "mock display",
        "query": "mock_query",
    }
    result = log_analytics_saved_search_create_update_command(client, {}, args)

    assert result.outputs_prefix == "Azure.LogAnalytics.SavedSearches"
    body = client.log_analytics_saved_search_create_update.call_args[1]["data"]
    assert body["properties"]["category"] == "mock_category"
    assert body["properties"]["query"] == "mock_query"


def test_log_analytics_saved_search_create_update_command_missing_args(mocker):
    """
    Given:
        - An Azure client and args missing category/query/display_name and etag.
    When:
        - log_analytics_saved_search_create_update_command is called.
    Then:
        - It raises a DemistoException requiring the create fields.
    """
    from Azure import log_analytics_saved_search_create_update_command

    client = mocker.MagicMock()
    args = dict(LOG_ANALYTICS_ARGS) | {"saved_search_id": "mock_saved_search"}
    with pytest.raises(DemistoException, match="You must specify category"):
        log_analytics_saved_search_create_update_command(client, {}, args)


def test_log_analytics_saved_search_delete_command_success(mocker):
    """
    Given:
        - An Azure client whose log_analytics_saved_search_delete succeeds.
    When:
        - log_analytics_saved_search_delete_command is called with saved_search_id.
    Then:
        - It returns a success readable output.
    """
    from Azure import log_analytics_saved_search_delete_command

    client = mocker.MagicMock()
    mocker.patch.object(client, "log_analytics_saved_search_delete", return_value=None)

    args = dict(LOG_ANALYTICS_ARGS) | {"saved_search_id": "mock_saved_search"}
    result = log_analytics_saved_search_delete_command(client, {}, args)

    assert "Successfully deleted the saved search mock_saved_search" in result.readable_output


def test_log_analytics_workspaces_list_command_success(mocker):
    """
    Given:
        - An Azure client whose log_analytics_workspaces_list returns workspaces.
    When:
        - log_analytics_workspaces_list_command is called.
    Then:
        - It returns CommandResults with the Azure.LogAnalytics.Workspaces prefix.
    """
    from Azure import log_analytics_workspaces_list_command

    client = mocker.MagicMock()
    mocker.patch.object(
        client,
        "log_analytics_workspaces_list",
        return_value={
            "value": [{"name": "mock_workspace", "location": "eastus", "properties": {"provisioningState": "Succeeded"}}]
        },
    )

    result = log_analytics_workspaces_list_command(client, {}, dict(LOG_ANALYTICS_ARGS))

    assert result.outputs_prefix == "Azure.LogAnalytics.Workspaces"
    assert result.outputs[0]["name"] == "mock_workspace"


def test_log_analytics_table_get_command_success(mocker):
    """
    Given:
        - An Azure client whose log_analytics_table_get returns a table with search results.
    When:
        - log_analytics_table_get_command is called with table_name.
    Then:
        - It returns CommandResults with the Azure.LogAnalytics.Tables prefix.
    """
    from Azure import log_analytics_table_get_command

    client = mocker.MagicMock()
    mock_response = {
        "id": "mock_id",
        "name": "mock_SRCH",
        "properties": {
            "createDate": "2024-01-01",
            "plan": "Analytics",
            "provisioningState": "Succeeded",
            "schema": {
                "name": "mock_SRCH",
                "searchResults": {
                    "query": "AuditLogs",
                    "description": "mock",
                    "startSearchTime": "2024-01-01",
                    "endSearchTime": "2024-01-02",
                },
            },
        },
    }
    mocker.patch.object(client, "log_analytics_table_get", return_value=mock_response)

    args = dict(LOG_ANALYTICS_ARGS) | {"table_name": "mock_SRCH"}
    result = log_analytics_table_get_command(client, {}, args)

    assert result.outputs_prefix == "Azure.LogAnalytics.Tables"
    assert result.outputs["name"] == "mock_SRCH"


def test_log_analytics_table_run_command_first_run(mocker):
    """
    Given:
        - An Azure client and a valid _SRCH table name on the first polling run.
    When:
        - log_analytics_table_run_command is called with first_run=True.
    Then:
        - It sends the create request and returns a PollResult that continues polling.
    """
    from Azure import log_analytics_table_run_command

    client = mocker.MagicMock()
    mocker.patch.object(client, "log_analytics_table_run", return_value=None)

    args = dict(LOG_ANALYTICS_ARGS) | {"table_name": "mock_SRCH", "query": "AuditLogs", "first_run": "true"}
    result = log_analytics_table_run_command(args, client, {})

    assert result.scheduled_command._args["first_run"] is False
    client.log_analytics_table_run.assert_called_once()


def test_log_analytics_table_run_command_polling_succeeded(mocker):
    """
    Given:
        - An Azure client returning a Succeeded provisioning state on a subsequent polling run.
    When:
        - log_analytics_table_run_command is called with first_run=False.
    Then:
        - It stops polling and returns CommandResults with the Azure.LogAnalytics.Tables prefix.
    """
    from Azure import log_analytics_table_run_command

    client = mocker.MagicMock()
    mocker.patch.object(client, "log_analytics_table_get", return_value={"properties": {"provisioningState": "Succeeded"}})

    args = dict(LOG_ANALYTICS_ARGS) | {"table_name": "mock_SRCH", "query": "AuditLogs", "first_run": "false"}
    result = log_analytics_table_run_command(args, client, {})

    assert result.outputs_prefix == "Azure.LogAnalytics.Tables"
    assert result.outputs["TableName"] == "mock_SRCH"


def test_log_analytics_table_run_command_invalid_table_name(mocker):
    """
    Given:
        - An Azure client and a table_name missing the required _SRCH suffix.
    When:
        - log_analytics_table_run_command is called.
    Then:
        - It raises a DemistoException about the required suffix.
    """
    from Azure import log_analytics_table_run_command

    client = mocker.MagicMock()
    args = dict(LOG_ANALYTICS_ARGS) | {"table_name": "mock_table", "query": "AuditLogs", "first_run": "true"}
    with pytest.raises(DemistoException, match="_SRCH"):
        log_analytics_table_run_command(args, client, {})


def test_log_analytics_table_run_command_api_failure(mocker):
    """
    Given:
        - An Azure client whose log_analytics_table_run raises an error from the API call.
    When:
        - log_analytics_table_run_command is called with first_run=True.
    Then:
        - The raised exception propagates out of the command (terminal failure).
    """
    from Azure import log_analytics_table_run_command

    client = mocker.MagicMock()
    mocker.patch.object(client, "log_analytics_table_run", side_effect=DemistoException("API error"))

    args = dict(LOG_ANALYTICS_ARGS) | {"table_name": "mock_SRCH", "query": "AuditLogs", "first_run": "true"}
    with pytest.raises(DemistoException, match="API error"):
        log_analytics_table_run_command(args, client, {})


def test_log_analytics_table_delete_command_success(mocker):
    """
    Given:
        - An Azure client whose log_analytics_table_delete succeeds and a valid _SRCH table name.
    When:
        - log_analytics_table_delete_command is called.
    Then:
        - It returns a success readable output.
    """
    from Azure import log_analytics_table_delete_command

    client = mocker.MagicMock()
    mocker.patch.object(client, "log_analytics_table_delete", return_value=None)

    args = dict(LOG_ANALYTICS_ARGS) | {"table_name": "mock_SRCH"}
    result = log_analytics_table_delete_command(client, {}, args)

    assert "Search job mock_SRCH deleted successfully" in result.readable_output


def test_log_analytics_table_delete_command_invalid_table_name(mocker):
    """
    Given:
        - An Azure client and a table_name missing the required _SRCH suffix.
    When:
        - log_analytics_table_delete_command is called.
    Then:
        - It raises a DemistoException about the disallowed suffix.
    """
    from Azure import log_analytics_table_delete_command

    client = mocker.MagicMock()
    args = dict(LOG_ANALYTICS_ARGS) | {"table_name": "mock_table"}
    with pytest.raises(DemistoException, match="_SRCH"):
        log_analytics_table_delete_command(client, {}, args)


def test_log_analytics_tags_arg_to_request_format():
    """
    Given:
        - A well-formed 'name=value;name=value' tags string and a malformed one.
    When:
        - log_analytics_tags_arg_to_request_format is called.
    Then:
        - The well-formed string is parsed to the API list format and the malformed one raises.
    """
    from Azure import log_analytics_tags_arg_to_request_format

    assert log_analytics_tags_arg_to_request_format("a=1;b=2") == [
        {"name": "a", "value": "1"},
        {"name": "b", "value": "2"},
    ]
    assert log_analytics_tags_arg_to_request_format(None) is None
    with pytest.raises(DemistoException, match="malformed"):
        log_analytics_tags_arg_to_request_format("a=1;bad")


# ---------------------------------------------------------------------------
# WAF policy commands (Application Gateway and Front Door).
# ---------------------------------------------------------------------------

WAF_POLICY = {
    "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network"
    "/ApplicationGatewayWebApplicationFirewallPolicies/policy1",
    "name": "policy1",
    "type": "Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies",
    "location": "westus2",
    "properties": {
        "provisioningState": "Succeeded",
        "resourceState": "Enabled",
        "policySettings": {"mode": "Prevention", "state": "Enabled"},
        "managedRules": {"managedRuleSets": [{"ruleSetType": "OWASP", "ruleSetVersion": "3.2"}]},
    },
}

FRONT_DOOR_POLICY = {
    "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network"
    "/FrontDoorWebApplicationFirewallPolicies/fdpolicy1",
    "name": "fdpolicy1",
    "type": "Microsoft.Network/FrontDoorWebApplicationFirewallPolicies",
    "location": "Global",
    "sku": {"name": "Classic_AzureFrontDoor"},
    "properties": {
        "provisioningState": "Succeeded",
        "resourceState": "Enabled",
        "policySettings": {"mode": "Prevention", "enabledState": "Enabled"},
        "managedRules": {"managedRuleSets": [{"ruleSetType": "DefaultRuleSet", "ruleSetVersion": "1.0"}]},
    },
}


def test_waf_policy_get_command_success(mocker):
    """
    Given: An AzureClient whose waf_policy_get returns a WAF policy.
    When: waf_policy_get_command is called with a policy name.
    Then: The policy is returned under the Azure.ApplicationGateway.WAFPolicies prefix and the client is
          called with the resolved subscription and resource group.
    """
    from Azure import waf_policy_get_command

    mock_client = mocker.Mock()
    mock_client.waf_policy_get.return_value = WAF_POLICY

    args = {"subscription_id": "sub1", "resource_group_name": "rg1", "policy_name": "policy1"}
    result = waf_policy_get_command(mock_client, {}, args)

    assert isinstance(result, CommandResults)
    assert result.outputs_prefix == "Azure.ApplicationGateway.WAFPolicies"
    assert result.outputs_key_field == "id"
    assert result.outputs == WAF_POLICY
    assert "policy1" in result.readable_output
    mock_client.waf_policy_get.assert_called_once_with(policy_name="policy1", subscription_id="sub1", resource_group_name="rg1")


def test_waf_policy_list_command_success(mocker):
    """
    Given: An AzureClient whose waf_policy_list returns one policy and a next link.
    When: waf_policy_list_command is called for a resource group.
    Then: The policies and the continuation token are placed in the context outputs.
    """
    from Azure import waf_policy_list_command

    mock_client = mocker.Mock()
    mock_client.waf_policy_list.return_value = {"value": [WAF_POLICY], "nextLink": "next-page-token"}

    args = {"subscription_id": "sub1", "resource_group_name": "rg1"}
    result = waf_policy_list_command(mock_client, {}, args)

    assert result.outputs["Azure.ApplicationGateway.WAFPolicies(val.id && val.id == obj.id)"] == [WAF_POLICY]
    assert result.outputs["Azure.ApplicationGateway(true)"] == {"WAFPoliciesNextToken": "next-page-token"}
    assert "policy1" in result.readable_output
    mock_client.waf_policy_list.assert_called_once_with(subscription_id="sub1", resource_group_name="rg1", next_token="")


def test_waf_policy_list_command_subscription_scope(mocker):
    """
    Given: No resource group, and several policies returned by the API.
    When: waf_policy_list_command is called.
    Then: The client is called with an empty resource group, so the whole subscription is
          listed, and all the returned policies are placed in the context outputs.
    """
    from Azure import waf_policy_list_command

    mock_client = mocker.Mock()
    second_policy = {**WAF_POLICY, "name": "policy2", "id": "policy2-id"}
    mock_client.waf_policy_list.return_value = {"value": [WAF_POLICY, second_policy]}

    result = waf_policy_list_command(mock_client, {}, {"subscription_id": "sub1"})

    assert result.outputs["Azure.ApplicationGateway.WAFPolicies(val.id && val.id == obj.id)"] == [WAF_POLICY, second_policy]
    mock_client.waf_policy_list.assert_called_once_with(subscription_id="sub1", resource_group_name="", next_token="")


def test_waf_policy_list_command_ignores_the_resource_group_parameter(mocker):
    """
    Given: An instance configured with a default resource group, and a command call that does
           not pass one.
    When: waf_policy_list_command is called.
    Then: The client is called with an empty resource group, so the instance default does not
          prevent listing the policies of the whole subscription.
    """
    from Azure import waf_policy_list_command

    mock_client = mocker.Mock()
    mock_client.waf_policy_list.return_value = {"value": [WAF_POLICY]}

    waf_policy_list_command(mock_client, {"resource_group_name": "default-rg"}, {"subscription_id": "sub1"})

    mock_client.waf_policy_list.assert_called_once_with(subscription_id="sub1", resource_group_name="", next_token="")


def test_waf_front_door_policy_list_command_ignores_the_resource_group_parameter(mocker):
    """
    Given: An instance configured with a default resource group, and a command call that does
           not pass one.
    When: waf_front_door_policy_list_command is called.
    Then: The client is called with an empty resource group, so the instance default does not
          prevent listing the policies of the whole subscription.
    """
    from Azure import waf_front_door_policy_list_command

    mock_client = mocker.Mock()
    mock_client.waf_front_door_policy_list.return_value = {"value": [FRONT_DOOR_POLICY]}

    waf_front_door_policy_list_command(mock_client, {"resource_group_name": "default-rg"}, {"subscription_id": "sub1"})

    mock_client.waf_front_door_policy_list.assert_called_once_with(subscription_id="sub1", resource_group_name="", next_token="")


def test_waf_policy_list_command_no_results(mocker):
    """
    Given: An AzureClient that returns no policies.
    When: waf_policy_list_command is called.
    Then: A readable "not found" message is returned, and the next token is cleared so that a
          token left in the context by a previous page cannot be read again.
    """
    from Azure import waf_policy_list_command

    mock_client = mocker.Mock()
    mock_client.waf_policy_list.return_value = {"value": []}

    result = waf_policy_list_command(mock_client, {}, {"subscription_id": "sub1", "resource_group_name": "rg1"})

    assert result.readable_output == "No WAF policies were found in resource group 'rg1'."
    assert result.outputs == {"Azure.ApplicationGateway(true)": {"WAFPoliciesNextToken": None}}


def test_waf_policy_create_or_update_command_success(mocker):
    """
    Given: Every argument of the command, with the JSON arguments supplied as JSON strings.
    When: waf_policy_create_or_update_command is called.
    Then: Each argument reaches the request body at its documented location, the JSON
          arguments are parsed into objects, and the created or updated policy is returned.
    """
    from Azure import waf_policy_create_or_update_command

    mock_client = mocker.Mock()
    mock_client.waf_policy_upsert.return_value = WAF_POLICY

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "policy_name": "policy1",
        "resource_id": WAF_POLICY["id"],
        "location": "westus2",
        "managed_rules": '{"managedRuleSets": [{"ruleSetType": "OWASP", "ruleSetVersion": "3.2"}]}',
        "policy_settings": '{"mode": "Prevention", "state": "Enabled"}',
        "custom_rules": '[{"name": "blockIP", "priority": 1, "ruleType": "MatchRule", "action": "Block"}]',
        "tags": '{"env": "prod"}',
    }
    result = waf_policy_create_or_update_command(mock_client, {}, args)

    assert result.outputs_prefix == "Azure.ApplicationGateway.WAFPolicies"
    assert result.outputs == WAF_POLICY
    assert "created or updated successfully" in result.readable_output

    mock_client.waf_policy_upsert.assert_called_once_with(
        policy_name="policy1",
        subscription_id="sub1",
        resource_group_name="rg1",
        data={
            "id": WAF_POLICY["id"],
            "location": "westus2",
            "tags": {"env": "prod"},
            "properties": {
                "policySettings": {"mode": "Prevention", "state": "Enabled"},
                "customRules": [{"name": "blockIP", "priority": 1, "ruleType": "MatchRule", "action": "Block"}],
                "managedRules": {"managedRuleSets": [{"ruleSetType": "OWASP", "ruleSetVersion": "3.2"}]},
            },
        },
    )


@pytest.mark.parametrize(
    "status_code, expected_message",
    [
        (200, "WAF Policy policy1 was deleted successfully."),
        (202, "The delete request for WAF Policy policy1 was accepted and the operation will complete asynchronously."),
        (204, "WAF Policy policy1 was not found."),
    ],
)
def test_waf_policy_delete_command_status_codes(mocker, status_code, expected_message):
    """
    Given: A delete call that returns 200, 202 or 204.
    When: waf_policy_delete_command is called.
    Then: The readable output reflects the distinct meaning of each status code.
    """
    from Azure import waf_policy_delete_command

    mock_client = mocker.Mock()
    mock_client.waf_policy_delete.return_value = mocker.Mock(status_code=status_code)

    args = {"subscription_id": "sub1", "resource_group_name": "rg1", "policy_name": "policy1"}
    result = waf_policy_delete_command(mock_client, {}, args)

    assert result.readable_output == expected_message


def test_waf_front_door_policy_get_command_success(mocker):
    """
    Given: An AzureClient whose waf_front_door_policy_get returns a Front Door WAF policy.
    When: waf_front_door_policy_get_command is called with a policy name.
    Then: The policy is returned under the Azure.FrontDoor.Policies prefix.
    """
    from Azure import waf_front_door_policy_get_command

    mock_client = mocker.Mock()
    mock_client.waf_front_door_policy_get.return_value = FRONT_DOOR_POLICY

    args = {"subscription_id": "sub1", "resource_group_name": "rg1", "policy_name": "fdpolicy1"}
    result = waf_front_door_policy_get_command(mock_client, {}, args)

    assert result.outputs_prefix == "Azure.FrontDoor.Policies"
    assert result.outputs == FRONT_DOOR_POLICY
    assert "fdpolicy1" in result.readable_output
    mock_client.waf_front_door_policy_get.assert_called_once_with(
        policy_name="fdpolicy1", subscription_id="sub1", resource_group_name="rg1"
    )


def test_waf_front_door_policy_list_command_success(mocker):
    """
    Given: An AzureClient whose waf_front_door_policy_list returns one policy and a next link.
    When: waf_front_door_policy_list_command is called for a resource group.
    Then: The policies and the continuation token are placed in the context outputs.
    """
    from Azure import waf_front_door_policy_list_command

    mock_client = mocker.Mock()
    mock_client.waf_front_door_policy_list.return_value = {"value": [FRONT_DOOR_POLICY], "nextLink": "next-page-token"}

    args = {"subscription_id": "sub1", "resource_group_name": "rg1"}
    result = waf_front_door_policy_list_command(mock_client, {}, args)

    assert result.outputs["Azure.FrontDoor.Policies(val.id && val.id == obj.id)"] == [FRONT_DOOR_POLICY]
    assert result.outputs["Azure.FrontDoor(true)"] == {"PoliciesNextToken": "next-page-token"}
    mock_client.waf_front_door_policy_list.assert_called_once_with(
        subscription_id="sub1", resource_group_name="rg1", next_token=""
    )


def test_waf_front_door_policy_list_command_no_results(mocker):
    """
    Given: An AzureClient that returns no Front Door policies.
    When: waf_front_door_policy_list_command is called.
    Then: A readable "not found" message is returned, and the next token is cleared so that a
          token left in the context by a previous page cannot be read again.
    """
    from Azure import waf_front_door_policy_list_command

    mock_client = mocker.Mock()
    mock_client.waf_front_door_policy_list.return_value = {"value": []}

    result = waf_front_door_policy_list_command(mock_client, {}, {"subscription_id": "sub1"})

    assert result.readable_output == "No Front Door WAF policies were found in subscription 'sub1'."
    assert result.outputs == {"Azure.FrontDoor(true)": {"PoliciesNextToken": None}}


def test_waf_front_door_policy_create_or_update_command_success(mocker):
    """
    Given: Every argument of the command, with the JSON arguments supplied as JSON strings.
    When: waf_front_door_policy_create_or_update_command is called.
    Then: Each argument reaches the request body at its documented location, the JSON
          arguments are parsed into objects, and the created or updated policy is returned.
    """
    from Azure import waf_front_door_policy_create_or_update_command

    mock_client = mocker.Mock()
    mock_client.waf_front_door_policy_upsert.return_value = FRONT_DOOR_POLICY

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "policy_name": "fdpolicy1",
        "managed_rules": '{"managedRuleSets": [{"ruleSetType": "DefaultRuleSet", "ruleSetVersion": "1.0"}]}',
        "policy_settings": '{"mode": "Prevention", "enabledState": "Enabled"}',
        "custom_rules": '{"rules": [{"name": "blockIP", "priority": 1, "ruleType": "MatchRule", "action": "Block"}]}',
        "location": "Global",
        "sku": "Premium_AzureFrontDoor",
        "tags": '{"env": "prod"}',
        "etag": '"abc"',
    }
    result = waf_front_door_policy_create_or_update_command(mock_client, {}, args)

    assert result.outputs_prefix == "Azure.FrontDoor.Policies"
    assert result.outputs == FRONT_DOOR_POLICY
    assert "created or updated successfully" in result.readable_output

    mock_client.waf_front_door_policy_upsert.assert_called_once_with(
        policy_name="fdpolicy1",
        subscription_id="sub1",
        resource_group_name="rg1",
        data={
            "location": "Global",
            "tags": {"env": "prod"},
            "etag": '"abc"',
            "sku": {"name": "Premium_AzureFrontDoor"},
            "properties": {
                "policySettings": {"mode": "Prevention", "enabledState": "Enabled"},
                "customRules": {"rules": [{"name": "blockIP", "priority": 1, "ruleType": "MatchRule", "action": "Block"}]},
                "managedRules": {"managedRuleSets": [{"ruleSetType": "DefaultRuleSet", "ruleSetVersion": "1.0"}]},
            },
        },
    )


def test_waf_front_door_policy_create_or_update_command_applies_global_defaults(mocker):
    """
    Given: Only a policy name and managed rules, with no location or SKU.
    When: waf_front_door_policy_create_or_update_command is called.
    Then: The body defaults to the Global location and the classic Front Door SKU, which
          the API requires when creating the policy.
    """
    from Azure import waf_front_door_policy_create_or_update_command

    mock_client = mocker.Mock()
    mock_client.waf_front_door_policy_upsert.return_value = FRONT_DOOR_POLICY

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "policy_name": "fdpolicy1",
        "managed_rules": '{"managedRuleSets": [{"ruleSetType": "DefaultRuleSet", "ruleSetVersion": "1.0"}]}',
    }
    result = waf_front_door_policy_create_or_update_command(mock_client, {}, args)

    assert result.outputs_prefix == "Azure.FrontDoor.Policies"
    sent_body = mock_client.waf_front_door_policy_upsert.call_args.kwargs["data"]
    assert sent_body["location"] == "Global"
    assert sent_body["sku"] == {"name": "Classic_AzureFrontDoor"}
    assert sent_body["properties"]["managedRules"]["managedRuleSets"][0]["ruleSetType"] == "DefaultRuleSet"


def test_waf_front_door_policy_create_or_update_command_honours_explicit_sku(mocker):
    """
    Given: An explicit SKU argument.
    When: waf_front_door_policy_create_or_update_command is called.
    Then: The supplied SKU is nested under sku.name rather than being overridden by the
          default.
    """
    from Azure import waf_front_door_policy_create_or_update_command

    mock_client = mocker.Mock()
    mock_client.waf_front_door_policy_upsert.return_value = FRONT_DOOR_POLICY

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "policy_name": "fdpolicy1",
        "managed_rules": '{"managedRuleSets": []}',
        "sku": "Premium_AzureFrontDoor",
    }
    waf_front_door_policy_create_or_update_command(mock_client, {}, args)

    sent_body = mock_client.waf_front_door_policy_upsert.call_args.kwargs["data"]
    assert sent_body["sku"] == {"name": "Premium_AzureFrontDoor"}


@pytest.mark.parametrize(
    "etag",
    [
        '"abc"',
        "123",
        "true",
    ],
)
def test_waf_front_door_policy_create_or_update_command_sends_plain_strings_unchanged(mocker, etag):
    """
    Given: An ETag that looks like JSON, such as a quoted string, a number or a boolean.
    When: waf_front_door_policy_create_or_update_command is called.
    Then: The ETag is sent to the API exactly as supplied, keeping its quotes and its string
          type, because only the JSON arguments of the policy are parsed.
    """
    from Azure import waf_front_door_policy_create_or_update_command

    mock_client = mocker.Mock()
    mock_client.waf_front_door_policy_upsert.return_value = FRONT_DOOR_POLICY

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "policy_name": "fdpolicy1",
        "managed_rules": '{"managedRuleSets": []}',
        "etag": etag,
    }
    waf_front_door_policy_create_or_update_command(mock_client, {}, args)

    sent_body = mock_client.waf_front_door_policy_upsert.call_args.kwargs["data"]
    assert sent_body["etag"] == etag


def test_build_waf_policy_body_parses_only_the_json_arguments():
    """
    Given: A mapping holding both JSON arguments and plain string arguments, where the plain
           strings contain values that are valid JSON.
    When: build_waf_policy_body is called.
    Then: The JSON arguments are parsed into objects while the plain strings keep their
          original string value.
    """
    from Azure import build_waf_policy_body

    body = build_waf_policy_body(
        {
            "resource_id": "12345",
            "location": "true",
            "tags": '{"env": "prod"}',
            "policy_settings": '{"mode": "Prevention"}',
        },
        {
            "resource_id": "id",
            "location": "location",
            "tags": "tags",
            "policy_settings": "properties.policySettings",
        },
    )

    assert body["id"] == "12345"
    assert body["location"] == "true"
    assert body["tags"] == {"env": "prod"}
    assert body["properties"]["policySettings"] == {"mode": "Prevention"}


@pytest.mark.parametrize(
    "status_code, expected_message",
    [
        (200, "Front Door WAF Policy fdpolicy1 was deleted successfully."),
        (
            202,
            "The delete request for Front Door WAF Policy fdpolicy1 was accepted "
            "and the operation will complete asynchronously.",
        ),
        (204, "Front Door WAF Policy fdpolicy1 was not found."),
    ],
)
def test_waf_front_door_policy_delete_command_status_codes(mocker, status_code, expected_message):
    """
    Given: A delete call that returns 200, 202 or 204.
    When: waf_front_door_policy_delete_command is called.
    Then: The readable output reflects the distinct meaning of each status code.
    """
    from Azure import waf_front_door_policy_delete_command

    mock_client = mocker.Mock()
    mock_client.waf_front_door_policy_delete.return_value = mocker.Mock(status_code=status_code)

    args = {"subscription_id": "sub1", "resource_group_name": "rg1", "policy_name": "fdpolicy1"}
    result = waf_front_door_policy_delete_command(mock_client, {}, args)

    assert result.readable_output == expected_message


def test_build_waf_policy_body_nests_and_skips_missing_arguments():
    """
    Given: A mix of JSON, plain string and absent arguments.
    When: build_waf_policy_body is called.
    Then: JSON values are parsed into objects, plain strings are kept as-is, dotted paths
          are expanded into nested dictionaries, and absent arguments are omitted entirely.
    """
    from Azure import build_waf_policy_body

    args = {"location": "westus2", "policy_settings": '{"mode": "Prevention"}', "tags": None}
    body = build_waf_policy_body(
        args,
        {"location": "location", "policy_settings": "properties.policySettings", "tags": "tags"},
    )

    assert body == {"location": "westus2", "properties": {"policySettings": {"mode": "Prevention"}}}


def test_build_waf_policy_body_keeps_invalid_json_as_plain_string():
    """
    Given: An argument whose value is not valid JSON.
    When: build_waf_policy_body is called.
    Then: The raw string is used as the value rather than raising, so a caller may pass a
          plain string where the API accepts one.
    """
    from Azure import build_waf_policy_body

    body = build_waf_policy_body({"location": "west us"}, {"location": "location"})

    assert body == {"location": "west us"}


def test_waf_client_methods_use_the_expected_urls_and_api_versions(mocker):
    """
    Given: An AzureClient with a mocked http_request.
    When: The WAF policy and Front Door WAF policy client methods are called.
    Then: Each targets its documented resource path and pins the api-version its API
          expects, so a change to either is caught here.
    """
    from Azure import (
        AzureClient,
        WAF_POLICY_API_VERSION,
        WAF_FRONT_DOOR_POLICY_API_VERSION,
        WAF_POLICY_PATH,
        WAF_FRONT_DOOR_POLICY_PATH,
    )

    client = mocker.Mock(spec=AzureClient)
    client.http_request.return_value = WAF_POLICY

    AzureClient.waf_policy_get(client, policy_name="policy1", subscription_id="sub1", resource_group_name="rg1")
    call = client.http_request.call_args
    assert call.kwargs["params"] == {"api-version": WAF_POLICY_API_VERSION}
    assert call.kwargs["full_url"].endswith(f"{WAF_POLICY_PATH}/policy1")

    AzureClient.waf_front_door_policy_get(client, policy_name="fdpolicy1", subscription_id="sub1", resource_group_name="rg1")
    call = client.http_request.call_args
    assert call.kwargs["params"] == {"api-version": WAF_FRONT_DOOR_POLICY_API_VERSION}
    assert call.kwargs["full_url"].endswith(f"{WAF_FRONT_DOOR_POLICY_PATH}/fdpolicy1")


def test_waf_policy_get_client_method_raises_value_error_on_404(mocker):
    """
    Given: An AzureClient whose http_request raises a 404 error.
    When: waf_policy_get is called.
    Then: handle_azure_error converts it into a ValueError naming the policy, so the user
          learns the requested policy does not exist.
    """
    from Azure import AzureClient

    client = AzureClient(
        app_id="app",
        subscription_id="sub1",
        resource_group_name="rg1",
        verify=False,
        proxy=False,
        connection_type="Client Credentials",
    )
    mocker.patch.object(AzureClient, "http_request", side_effect=Exception("Error in API call [404] - Not Found"))

    with pytest.raises(ValueError, match="policy1"):
        client.waf_policy_get(policy_name="policy1", subscription_id="sub1", resource_group_name="rg1")


def test_waf_policy_delete_client_method_names_the_permission_quoted_in_a_403(mocker):
    """
    Given: An AzureClient whose http_request raises a 403 that names the missing action,
           which is how Azure reports an RBAC denial.
    When: waf_policy_delete is called.
    Then: The named delete permission is resolved from the api_function_name mapping and
          reported through return_multiple_permissions_error, so the user is told exactly
          which permission to grant instead of seeing a bare 403.
    """
    from Azure import AzureClient

    client = AzureClient(
        app_id="app",
        subscription_id="sub1",
        resource_group_name="rg1",
        verify=False,
        proxy=False,
        connection_type="Client Credentials",
    )
    error = Exception(
        "Error in API call [403] - Forbidden. The client does not have authorization to perform action "
        "'Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/delete' over scope."
    )
    mocker.patch.object(AzureClient, "http_request", side_effect=error)
    permissions_error = mocker.patch("AzureCOOCApiModule.return_multiple_permissions_error")

    client.waf_policy_delete(policy_name="policy1", subscription_id="sub1", resource_group_name="rg1")

    error_entries = permissions_error.call_args[0][0]
    assert error_entries[0]["account_id"] == "sub1"
    assert error_entries[0]["name"] == "Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/delete"


def test_waf_policy_delete_client_method_falls_back_when_403_names_no_permission(mocker):
    """
    Given: An AzureClient whose http_request raises a 403 that does not name any action.
    When: waf_policy_delete is called.
    Then: A permission error is still reported, with the name falling back to "N/A" rather
          than the command guessing a permission the error never mentioned.
    """
    from Azure import AzureClient

    client = AzureClient(
        app_id="app",
        subscription_id="sub1",
        resource_group_name="rg1",
        verify=False,
        proxy=False,
        connection_type="Client Credentials",
    )
    mocker.patch.object(AzureClient, "http_request", side_effect=Exception("Error in API call [403] - Forbidden"))
    permissions_error = mocker.patch("AzureCOOCApiModule.return_multiple_permissions_error")

    client.waf_policy_delete(policy_name="policy1", subscription_id="sub1", resource_group_name="rg1")

    error_entries = permissions_error.call_args[0][0]
    assert error_entries[0]["name"] == "N/A"


def test_waf_policy_list_client_method_scopes_by_resource_group_and_next_token(mocker):
    """
    Given: An AzureClient with a mocked http_request.
    When: waf_policy_list is called with a resource group, without one, and with a next token.
    Then: The resource-group URL, the subscription-wide URL and the verbatim next-token URL
          are used respectively, with the api-version omitted when following a next link,
          since the token already carries the full query string.
    """
    from Azure import AzureClient, WAF_POLICY_API_VERSION

    client = mocker.Mock(spec=AzureClient)
    client.http_request.return_value = {"value": []}
    next_token = "https://management.azure.com/subscriptions/sub1/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies?$skipToken=abc"  # noqa: E501

    AzureClient.waf_policy_list(client, subscription_id="sub1", resource_group_name="rg1")
    assert "resourceGroups/rg1" in client.http_request.call_args.kwargs["full_url"]
    assert client.http_request.call_args.kwargs["params"] == {"api-version": WAF_POLICY_API_VERSION}

    AzureClient.waf_policy_list(client, subscription_id="sub1", resource_group_name="")
    assert "resourceGroups" not in client.http_request.call_args.kwargs["full_url"]

    AzureClient.waf_policy_list(client, subscription_id="sub1", resource_group_name="rg1", next_token=next_token)
    assert client.http_request.call_args.kwargs["full_url"] == next_token
    assert client.http_request.call_args.kwargs["params"] == {}


@pytest.mark.parametrize(
    "next_token",
    [
        pytest.param("https://evil.com/subscriptions/sub1", id="foreign_host"),
        pytest.param("http://management.azure.com/subscriptions/sub1", id="non_https_scheme"),
        pytest.param("next-page-token", id="not_a_url"),
    ],
)
def test_waf_policy_list_client_method_rejects_invalid_next_token(mocker, next_token):
    """
    Given: A next token that does not point at the configured Azure management endpoint over HTTPS.
    When: waf_policy_list is called with that token.
    Then: A DemistoException is raised and no request is sent, so the bearer token is not leaked.
    """
    from Azure import AzureClient

    client = mocker.Mock(spec=AzureClient)

    with pytest.raises(DemistoException, match="Invalid next_token"):
        AzureClient.waf_policy_list(client, subscription_id="sub1", resource_group_name="rg1", next_token=next_token)

    client.http_request.assert_not_called()


# ---------------------------------------------------------------------------
# Firewall policy commands
# ---------------------------------------------------------------------------


def test_firewall_policy_create_command_success(mocker):
    """
    Given:
        - An AzureClient whose firewall_policy_create_or_update returns a created firewall policy.
    When:
        - firewall_policy_create_command is called with the policy name, location, tier and
          the optional threat intelligence, DNS and base policy arguments.
    Then:
        - The command returns CommandResults under the Azure.VirtualNetworks.FirewallPolicies prefix, and the
          request body carries the location together with the translated properties.
    """
    from Azure import firewall_policy_create_command

    client = mocker.MagicMock()
    client.firewall_policy_create_or_update.return_value = {
        "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/firewallPolicies/policy1",
        "name": "policy1",
        "location": "eastus",
        "properties": {"provisioningState": "Succeeded", "threatIntelMode": "Alert", "sku": {"tier": "Standard"}},
    }

    args = {
        "policy_name": "policy1",
        "location": "eastus",
        "tier": "Standard",
        "threat_intelligence_mode": "Alert",
        "ips": "1.1.1.1,2.2.2.2",
        "domains": "*.microsoft.com",
        "base_policy_id": "base-policy-id",
        "enable_proxy": "true",
        "dns_servers": "8.8.8.8",
    }
    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    result = firewall_policy_create_command(client, params, args)

    assert result.outputs_prefix == "Azure.VirtualNetworks.FirewallPolicies"
    assert result.outputs_key_field == "id"
    assert "Successfully created firewall policy policy1" in result.readable_output
    call_kwargs = client.firewall_policy_create_or_update.call_args[1]
    assert call_kwargs["policy_name"] == "policy1"
    assert call_kwargs["policy_data"] == {
        "location": "eastus",
        "properties": {
            "threatIntelMode": "Alert",
            "threatIntelWhitelist": {"ipAddresses": ["1.1.1.1", "2.2.2.2"], "fqdns": ["*.microsoft.com"]},
            "dnsSettings": {"servers": ["8.8.8.8"], "enableProxy": True},
            "basePolicy": {"id": "base-policy-id"},
            "sku": {"tier": "Standard"},
        },
    }


def test_firewall_policy_create_command_only_required_arguments(mocker):
    """
    Given:
        - An AzureClient and only the required create arguments, with no optional
          threat intelligence, DNS or base policy arguments.
    When:
        - firewall_policy_create_command is called.
    Then:
        - The unset optional keys are dropped from the request body, so the API receives
          only the location and the SKU tier.
    """
    from Azure import firewall_policy_create_command

    client = mocker.MagicMock()
    client.firewall_policy_create_or_update.return_value = {"id": "policy-id", "name": "policy1"}

    args = {"policy_name": "policy1", "location": "eastus", "tier": "Premium"}
    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    firewall_policy_create_command(client, params, args)

    call_kwargs = client.firewall_policy_create_or_update.call_args[1]
    assert call_kwargs["policy_data"] == {"location": "eastus", "properties": {"sku": {"tier": "Premium"}}}


def test_firewall_policy_create_command_permission_error(mocker):
    """
    Given:
        - An AzureClient whose firewall_policy_create_or_update raises a permission error,
          mirroring the error the client layer raises after handle_azure_error.
    When:
        - firewall_policy_create_command is called.
    Then:
        - The error propagates to main() rather than being swallowed by the command.
    """
    from Azure import firewall_policy_create_command

    client = mocker.MagicMock()
    client.firewall_policy_create_or_update.side_effect = DemistoException(
        'Failed to access Firewall Policy "policy1": 403 Forbidden'
    )

    args = {"policy_name": "policy1", "location": "eastus", "tier": "Standard"}
    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    with pytest.raises(DemistoException, match="403 Forbidden"):
        firewall_policy_create_command(client, params, args)


def test_firewall_policy_update_command_success(mocker):
    """
    Given:
        - An AzureClient returning an existing firewall policy, and update arguments for the
          threat intelligence mode, allow lists, base policy and DNS settings.
    When:
        - firewall_policy_update_command is called.
    Then:
        - The existing policy is fetched, the provided fields are merged into its properties,
          and the merged object is sent back to the API.
    """
    from Azure import firewall_policy_update_command

    client = mocker.MagicMock()
    client.firewall_policy_get.return_value = {
        "id": "policy-id",
        "name": "policy1",
        "location": "eastus",
        "properties": {"threatIntelMode": "Off", "sku": {"tier": "Standard"}},
    }
    client.firewall_policy_create_or_update.return_value = {
        "id": "policy-id",
        "name": "policy1",
        "properties": {"threatIntelMode": "Deny", "provisioningState": "Succeeded"},
    }

    args = {
        "policy_name": "policy1",
        "threat_intelligence_mode": "Deny",
        "ips": "1.1.1.1",
        "domains": "*.microsoft.com",
        "base_policy_id": "base-policy-id",
        "enable_proxy": "false",
        "dns_servers": "8.8.8.8",
    }
    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    result = firewall_policy_update_command(client, params, args)

    assert result.outputs_prefix == "Azure.VirtualNetworks.FirewallPolicies"
    assert "Successfully updated firewall policy policy1" in result.readable_output
    client.firewall_policy_get.assert_called_once_with(subscription_id="sub1", resource_group_name="rg1", policy_name="policy1")
    sent_properties = client.firewall_policy_create_or_update.call_args[1]["policy_data"]["properties"]
    assert sent_properties == {
        "threatIntelMode": "Deny",
        "sku": {"tier": "Standard"},
        "threatIntelWhitelist": {"ipAddresses": ["1.1.1.1"], "fqdns": ["*.microsoft.com"]},
        "basePolicy": {"id": "base-policy-id"},
        "dnsSettings": {"enableProxy": False, "servers": ["8.8.8.8"]},
    }


def test_firewall_policy_update_command_leaves_unprovided_fields_unchanged(mocker):
    """
    Given:
        - An AzureClient returning an existing firewall policy, and no optional update arguments.
    When:
        - firewall_policy_update_command is called.
    Then:
        - The existing properties are sent back untouched, so a partial update never clears a
          field the user did not provide.
    """
    from Azure import firewall_policy_update_command

    client = mocker.MagicMock()
    existing_properties = {
        "threatIntelMode": "Alert",
        "threatIntelWhitelist": {"ipAddresses": ["1.1.1.1"]},
        "sku": {"tier": "Standard"},
    }
    client.firewall_policy_get.return_value = {"id": "policy-id", "name": "policy1", "properties": existing_properties}
    client.firewall_policy_create_or_update.return_value = {"id": "policy-id", "name": "policy1"}

    args = {"policy_name": "policy1"}
    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    firewall_policy_update_command(client, params, args)

    assert client.firewall_policy_create_or_update.call_args[1]["policy_data"]["properties"] == existing_properties


def test_firewall_policy_update_command_preserves_sibling_nested_fields(mocker):
    """
    Given:
        - An AzureClient returning a policy whose dnsSettings already holds custom servers, and an
          update that sets only enable_proxy.
    When:
        - firewall_policy_update_command is called.
    Then:
        - enableProxy is updated while the existing servers are preserved, proving the nested
          properties are merged rather than replaced wholesale.
    """
    from Azure import firewall_policy_update_command

    client = mocker.MagicMock()
    client.firewall_policy_get.return_value = {
        "id": "policy-id",
        "name": "policy1",
        "properties": {"dnsSettings": {"servers": ["8.8.8.8"], "enableProxy": True}},
    }
    client.firewall_policy_create_or_update.return_value = {"id": "policy-id", "name": "policy1"}

    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    firewall_policy_update_command(client, params, {"policy_name": "policy1", "enable_proxy": "false"})

    sent_properties = client.firewall_policy_create_or_update.call_args[1]["policy_data"]["properties"]
    assert sent_properties["dnsSettings"] == {"servers": ["8.8.8.8"], "enableProxy": False}


def test_firewall_policy_update_command_not_found_error(mocker):
    """
    Given:
        - An AzureClient whose firewall_policy_get raises a not-found error for the policy.
    When:
        - firewall_policy_update_command is called.
    Then:
        - The error propagates and no update request is sent.
    """
    from Azure import firewall_policy_update_command

    client = mocker.MagicMock()
    client.firewall_policy_get.side_effect = ValueError('Firewall Policy "policy1" was not found.')

    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    with pytest.raises(ValueError, match="was not found"):
        firewall_policy_update_command(client, params, {"policy_name": "policy1"})

    client.firewall_policy_create_or_update.assert_not_called()


def test_firewall_policy_get_command_success(mocker):
    """
    Given:
        - An AzureClient whose firewall_policy_get returns a firewall policy.
    When:
        - firewall_policy_get_command is called with the policy name.
    Then:
        - The policy is returned under the Azure.VirtualNetworks.FirewallPolicies prefix, matching the prefix
          used by the list command for the same resource.
    """
    from Azure import firewall_policy_get_command

    client = mocker.MagicMock()
    client.firewall_policy_get.return_value = {
        "id": "policy-id",
        "name": "policy1",
        "location": "eastus",
        "properties": {
            "provisioningState": "Succeeded",
            "threatIntelMode": "Alert",
            "sku": {"tier": "Standard"},
            "firewalls": [{"id": "firewall-id"}],
        },
    }

    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    result = firewall_policy_get_command(client, params, {"policy_name": "policy1"})

    assert result.outputs_prefix == "Azure.VirtualNetworks.FirewallPolicies"
    assert result.outputs["name"] == "policy1"
    assert "Firewall policy policy1" in result.readable_output
    client.firewall_policy_get.assert_called_once_with(subscription_id="sub1", resource_group_name="rg1", policy_name="policy1")


def test_firewall_policy_get_command_not_found_error(mocker):
    """
    Given:
        - An AzureClient whose firewall_policy_get raises a not-found error.
    When:
        - firewall_policy_get_command is called.
    Then:
        - The error propagates to main() instead of returning an empty result.
    """
    from Azure import firewall_policy_get_command

    client = mocker.MagicMock()
    client.firewall_policy_get.side_effect = ValueError('Firewall Policy "policy1" was not found.')

    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    with pytest.raises(ValueError, match="was not found"):
        firewall_policy_get_command(client, params, {"policy_name": "policy1"})


def test_firewall_policy_delete_command_status_codes(mocker):
    """
    Given:
        - An AzureClient whose firewall_policy_delete returns each of the status codes the
          Azure delete endpoint may answer with.
    When:
        - firewall_policy_delete_command is called for each status code.
    Then:
        - 202 reports an asynchronous delete, 204 reports the policy does not exist, and 200
          reports a successful delete.
    """
    from Azure import firewall_policy_delete_command

    client = mocker.MagicMock()
    response = mocker.Mock()
    client.firewall_policy_delete.return_value = response

    args = {"policy_name": "policy1"}
    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    response.status_code = 202
    assert "will complete asynchronously" in firewall_policy_delete_command(client, params, args).readable_output

    response.status_code = 204
    assert "does not exist" in firewall_policy_delete_command(client, params, args).readable_output

    response.status_code = 200
    assert "was successfully deleted" in firewall_policy_delete_command(client, params, args).readable_output

    client.firewall_policy_delete.assert_called_with(subscription_id="sub1", resource_group_name="rg1", policy_name="policy1")


def test_firewall_policy_delete_command_permission_error(mocker):
    """
    Given:
        - An AzureClient whose firewall_policy_delete raises a permission error.
    When:
        - firewall_policy_delete_command is called.
    Then:
        - The error propagates to main() rather than being reported as a successful delete.
    """
    from Azure import firewall_policy_delete_command

    client = mocker.MagicMock()
    client.firewall_policy_delete.side_effect = DemistoException('Failed to access Firewall Policy "policy1": 403 Forbidden')

    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    with pytest.raises(DemistoException, match="403 Forbidden"):
        firewall_policy_delete_command(client, params, {"policy_name": "policy1"})


def test_firewall_policy_list_command_success(mocker):
    """
    Given:
        - An AzureClient whose firewall_policy_list returns a page of firewall policies
          together with a nextLink.
    When:
        - firewall_policy_list_command is called.
    Then:
        - The policies are returned under the Azure.VirtualNetworks.FirewallPolicies DT path, and the
          continuation token is emitted as FirewallPoliciesNextToken.
    """
    from Azure import firewall_policy_list_command

    client = mocker.MagicMock()
    client.firewall_policy_list.return_value = {
        "value": [{"id": "policy-id", "name": "policy1", "properties": {"provisioningState": "Succeeded"}}],
        "nextLink": "next_token_value",
    }

    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    result = firewall_policy_list_command(client, params, {})

    assert result.outputs == {
        "Azure.VirtualNetworks.FirewallPolicies(val.id && val.id == obj.id)": [
            {"id": "policy-id", "name": "policy1", "properties": {"provisioningState": "Succeeded"}}
        ],
        "Azure.VirtualNetworks(true)": {"FirewallPoliciesNextToken": "next_token_value"},
    }
    client.firewall_policy_list.assert_called_once_with(subscription_id="sub1", resource_group_name="rg1", next_token="")


def test_firewall_policy_list_command_no_policies(mocker):
    """
    Given:
        - An AzureClient whose firewall_policy_list returns no firewall policies.
    When:
        - firewall_policy_list_command is called.
    Then:
        - A no-results message naming the resource group is returned, and neither context nor a
          raw response is written.
    """
    from Azure import firewall_policy_list_command

    client = mocker.MagicMock()
    client.firewall_policy_list.return_value = {"value": [], "nextLink": None}

    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    result = firewall_policy_list_command(client, params, {})

    assert result.readable_output == "No firewall policies were found in resource group 'rg1'."
    assert result.outputs is None
    assert result.raw_response is None


def test_firewall_policy_list_command_clears_stale_next_token(mocker):
    """
    Given:
        - An AzureClient whose firewall_policy_list returns the last page, so the response
          carries no nextLink.
    When:
        - firewall_policy_list_command is called.
    Then:
        - FirewallPoliciesNextToken is still written, as None, so a token left in the context by a
          previous run is cleared rather than being silently reused.
    """
    from Azure import firewall_policy_list_command

    client = mocker.MagicMock()
    client.firewall_policy_list.return_value = {"value": [{"id": "policy-id", "name": "policy1"}]}

    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    result = firewall_policy_list_command(client, params, {})

    assert result.outputs["Azure.VirtualNetworks(true)"] == {"FirewallPoliciesNextToken": None}


def test_firewall_policy_list_command_forwards_next_token(mocker):
    """
    Given:
        - An AzureClient returning a page of firewall policies, and a next_token argument
          pointing at that page.
    When:
        - firewall_policy_list_command is called with next_token.
    Then:
        - The next_token is forwarded to the client and every policy on the page is returned.
    """
    from Azure import firewall_policy_list_command

    client = mocker.MagicMock()
    client.firewall_policy_list.return_value = {
        "value": [{"id": "policy-1", "name": "policy1"}, {"id": "policy-2", "name": "policy2"}]
    }

    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    result = firewall_policy_list_command(client, params, {"next_token": "next_token_value"})

    client.firewall_policy_list.assert_called_once_with(
        subscription_id="sub1", resource_group_name="rg1", next_token="next_token_value"
    )
    assert result.outputs["Azure.VirtualNetworks.FirewallPolicies(val.id && val.id == obj.id)"] == [
        {"id": "policy-1", "name": "policy1"},
        {"id": "policy-2", "name": "policy2"},
    ]


def test_firewall_policy_list_command_fetches_a_single_page(mocker):
    """
    Given:
        - An AzureClient whose firewall_policy_list returns a page that carries a nextLink.
    When:
        - firewall_policy_list_command is called.
    Then:
        - Only that page is requested, and the nextLink is surfaced for the caller to pass back
          as next_token rather than being followed internally.
    """
    from Azure import firewall_policy_list_command

    client = mocker.MagicMock()
    client.firewall_policy_list.side_effect = [
        {"value": [{"id": "policy-1", "name": "policy1"}], "nextLink": "page_2_token"},
        {"value": [{"id": "policy-2", "name": "policy2"}], "nextLink": "page_3_token"},
    ]

    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    result = firewall_policy_list_command(client, params, {})

    client.firewall_policy_list.assert_called_once_with(subscription_id="sub1", resource_group_name="rg1", next_token="")
    assert result.outputs["Azure.VirtualNetworks.FirewallPolicies(val.id && val.id == obj.id)"] == [
        {"id": "policy-1", "name": "policy1"}
    ]
    assert result.outputs["Azure.VirtualNetworks(true)"] == {"FirewallPoliciesNextToken": "page_2_token"}


def test_firewall_policy_attach_command_success(mocker):
    """
    Given:
        - An AzureClient returning an existing firewall, and the ID of the policy to attach.
    When:
        - firewall_policy_attach_command is called.
    Then:
        - The firewall is fetched, its firewallPolicy property is set to the given policy ID,
          and the updated firewall is returned under the Azure.Firewall.Firewalls prefix.
    """
    from Azure import firewall_policy_attach_command

    client = mocker.MagicMock()
    client.firewall_get.return_value = {
        "id": "firewall-id",
        "name": "firewall1",
        "location": "eastus",
        "properties": {"provisioningState": "Succeeded"},
    }
    client.firewall_update.return_value = {
        "id": "firewall-id",
        "name": "firewall1",
        "properties": {"firewallPolicy": {"id": "policy-id"}, "provisioningState": "Updating"},
    }

    args = {"firewall_name": "firewall1", "policy_id": "policy-id"}
    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    result = firewall_policy_attach_command(client, params, args)

    assert result.outputs_prefix == "Azure.Firewall.Firewalls"
    assert "Successfully attached the firewall policy to firewall firewall1" in result.readable_output
    sent_firewall = client.firewall_update.call_args[1]["firewall_data"]
    assert sent_firewall["properties"]["firewallPolicy"] == {"id": "policy-id"}


def test_firewall_policy_attach_command_firewall_not_found_error(mocker):
    """
    Given:
        - An AzureClient whose firewall_get raises a not-found error for the firewall.
    When:
        - firewall_policy_attach_command is called.
    Then:
        - The error propagates and no update request is sent.
    """
    from Azure import firewall_policy_attach_command

    client = mocker.MagicMock()
    client.firewall_get.side_effect = ValueError('Firewall "firewall1" was not found.')

    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    with pytest.raises(ValueError, match="was not found"):
        firewall_policy_attach_command(client, params, {"firewall_name": "firewall1", "policy_id": "policy-id"})

    client.firewall_update.assert_not_called()


def test_firewall_policy_detach_command_success(mocker):
    """
    Given:
        - An AzureClient returning a firewall that has a firewall policy attached.
    When:
        - firewall_policy_detach_command is called.
    Then:
        - The firewallPolicy property is removed from the firewall before the update is sent,
          and the updated firewall is returned under the Azure.Firewall.Firewalls prefix.
    """
    from Azure import firewall_policy_detach_command

    client = mocker.MagicMock()
    client.firewall_get.return_value = {
        "id": "firewall-id",
        "name": "firewall1",
        "location": "eastus",
        "properties": {"firewallPolicy": {"id": "policy-id"}, "provisioningState": "Succeeded"},
    }
    client.firewall_update.return_value = {
        "id": "firewall-id",
        "name": "firewall1",
        "properties": {"provisioningState": "Updating"},
    }

    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    result = firewall_policy_detach_command(client, params, {"firewall_name": "firewall1"})

    assert result.outputs_prefix == "Azure.Firewall.Firewalls"
    assert "Successfully detached the firewall policy from firewall firewall1" in result.readable_output
    assert "firewallPolicy" not in client.firewall_update.call_args[1]["firewall_data"]["properties"]


def test_firewall_policy_detach_command_no_policy_attached(mocker):
    """
    Given:
        - An AzureClient returning a firewall that has no firewall policy attached.
    When:
        - firewall_policy_detach_command is called.
    Then:
        - The update is still sent without raising, so detaching an already detached firewall
          is a no-op rather than an error.
    """
    from Azure import firewall_policy_detach_command

    client = mocker.MagicMock()
    client.firewall_get.return_value = {"id": "firewall-id", "name": "firewall1", "properties": {}}
    client.firewall_update.return_value = {"id": "firewall-id", "name": "firewall1", "properties": {}}

    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    result = firewall_policy_detach_command(client, params, {"firewall_name": "firewall1"})

    assert result.outputs_prefix == "Azure.Firewall.Firewalls"
    client.firewall_update.assert_called_once()


def test_firewall_policy_detach_command_permission_error(mocker):
    """
    Given:
        - An AzureClient whose firewall_update raises a permission error.
    When:
        - firewall_policy_detach_command is called.
    Then:
        - The error propagates to main() rather than being reported as a successful detach.
    """
    from Azure import firewall_policy_detach_command

    client = mocker.MagicMock()
    client.firewall_get.return_value = {"id": "firewall-id", "name": "firewall1", "properties": {}}
    client.firewall_update.side_effect = DemistoException('Failed to access Firewall "firewall1": 403 Forbidden')

    params = {"subscription_id": "sub1", "resource_group_name": "rg1"}

    with pytest.raises(DemistoException, match="403 Forbidden"):
        firewall_policy_detach_command(client, params, {"firewall_name": "firewall1"})


def test_firewall_policy_create_or_update_client_error_is_handled(mocker):
    """
    Given:
        - An AzureClient whose http_request raises a 403 error.
    When:
        - firewall_policy_create_or_update is called.
    Then:
        - handle_azure_error is invoked with the firewall_policy_create_or_update API function
          name, so the missing permission can be resolved from API_FUNCTION_TO_PERMISSIONS.
    """
    client = AzureClient(app_id="app", subscription_id="sub1", resource_group_name="rg1")
    mocker.patch.object(client, "http_request", side_effect=Exception("403 Forbidden"))
    handle_error = mocker.patch.object(client, "handle_azure_error")

    client.firewall_policy_create_or_update(
        subscription_id="sub1", resource_group_name="rg1", policy_name="policy1", policy_data={}
    )

    assert handle_error.call_args[1]["api_function_name"] == "firewall_policy_create_or_update"
    assert handle_error.call_args[1]["resource_type"] == "Firewall Policy"


def test_firewall_get_client_error_is_handled(mocker):
    """
    Given:
        - An AzureClient whose http_request raises a 404 error.
    When:
        - firewall_get is called.
    Then:
        - handle_azure_error is invoked with the firewall_get API function name and the
          firewall resource details.
    """
    client = AzureClient(app_id="app", subscription_id="sub1", resource_group_name="rg1")
    mocker.patch.object(client, "http_request", side_effect=Exception("404 Not Found"))
    handle_error = mocker.patch.object(client, "handle_azure_error")

    client.firewall_get(subscription_id="sub1", resource_group_name="rg1", firewall_name="firewall1")

    assert handle_error.call_args[1]["api_function_name"] == "firewall_get"
    assert handle_error.call_args[1]["resource_name"] == "firewall1"


def test_firewall_policy_list_client_uses_next_token(mocker):
    """
    Given:
        - An AzureClient and a next_token pointing at the next page of firewall policies.
    When:
        - firewall_policy_list is called with and without the next_token.
    Then:
        - Without a token the resource group URL and the api-version are used, and with a token
          the token itself is requested with no extra parameters.
    """
    next_token = (
        "https://management.azure.com/subscriptions/sub1/resourceGroups/rg1"
        "/providers/Microsoft.Network/firewallPolicies?$skipToken=abc"
    )
    client = AzureClient(app_id="app", subscription_id="sub1", resource_group_name="rg1")
    http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    client.firewall_policy_list(subscription_id="sub1", resource_group_name="rg1")
    first_call = http_request.call_args[1]
    assert first_call["full_url"].endswith("/resourceGroups/rg1/providers/Microsoft.Network/firewallPolicies")
    assert first_call["params"] == {"api-version": Azure.FIREWALL_API_VERSION}

    client.firewall_policy_list(subscription_id="sub1", resource_group_name="rg1", next_token=next_token)
    second_call = http_request.call_args[1]
    assert second_call["full_url"] == next_token
    assert second_call["params"] == {}


@pytest.mark.parametrize(
    "next_token",
    [
        pytest.param("https://evil.io/subscriptions/sub1", id="other_host"),
        pytest.param("https://management.azure.com.evil.io/subscriptions/sub1", id="suffixed_host"),
        pytest.param("https://management.azure.com@evil.io/subscriptions/sub1", id="userinfo_host"),
        pytest.param("http://management.azure.com/subscriptions/sub1", id="http_scheme"),
    ],
)
def test_firewall_policy_list_client_rejects_foreign_next_token(mocker, next_token):
    """
    Given:
        - A next_token pointing at a host other than the configured Azure management endpoint,
          or using a non-HTTPS scheme.
    When:
        - firewall_policy_list is called with that token.
    Then:
        - A DemistoException is raised and no HTTP request is sent, so the bearer token is not leaked.
    """
    client = AzureClient(app_id="app", subscription_id="sub1", resource_group_name="rg1")
    http_request = mocker.patch.object(client, "http_request")

    with pytest.raises(DemistoException, match="Invalid next_token"):
        client.firewall_policy_list(subscription_id="sub1", resource_group_name="rg1", next_token=next_token)

    http_request.assert_not_called()


def test_validate_next_link_accepts_the_configured_host():
    """
    Given:
        - A pagination link pointing at the configured Azure management endpoint over HTTPS.
    When:
        - validate_next_link is called with the endpoint's hostname.
    Then:
        - The link is returned unchanged.
    """
    from Azure import validate_next_link

    next_link = "https://management.azure.com/subscriptions/sub1/providers/Microsoft.Network/firewallPolicies?$skipToken=abc"

    assert validate_next_link(next_link, "management.azure.com") == next_link


def test_validate_next_link_on_a_gov_tenant():
    """
    Given:
        - A Gov tenant, whose management endpoint host is management.usgovcloudapi.net.
    When:
        - validate_next_link is called with a Gov nextLink and with a commercial nextLink.
    Then:
        - The Gov link is returned unchanged and the commercial link is rejected.
    """
    from Azure import validate_next_link

    gov_host = "management.usgovcloudapi.net"
    gov_next_link = (
        "https://management.usgovcloudapi.net/subscriptions/sub1" "/providers/Microsoft.Network/firewallPolicies?$skipToken=abc"
    )
    commercial_next_link = (
        "https://management.azure.com/subscriptions/sub1/providers/Microsoft.Network/firewallPolicies?$skipToken=abc"
    )

    assert validate_next_link(gov_next_link, gov_host) == gov_next_link

    with pytest.raises(DemistoException, match="Invalid next_token"):
        validate_next_link(commercial_next_link, gov_host)


def test_http_request_does_not_duplicate_api_version_from_full_url(mocker):
    """
    Given:
        - A full_url (an Azure nextLink) that already carries an api-version in its query string.
    When:
        - http_request is called without an explicit api-version in params.
    Then:
        - The default API_VERSION is not injected, so ARM does not receive two api-version values
          and reject the request with InvalidResourceType.
    """
    client = AzureClient(app_id="app", subscription_id="sub1", resource_group_name="rg1")
    ms_http_request = mocker.patch.object(client.ms_client, "http_request")
    full_url = (
        "https://management.azure.com/subscriptions/sub1/resourceGroups/rg1"
        "/providers/Microsoft.Network/firewallPolicies?api-version=2025-09-01&$skipToken=abc"
    )

    client.http_request(method="GET", full_url=full_url, params={})

    assert "api-version" not in ms_http_request.call_args.kwargs["params"]


def test_http_request_injects_default_api_version_without_full_url(mocker):
    """
    Given:
        - A request with no full_url and no api-version supplied in params.
    When:
        - http_request is called.
    Then:
        - The default API_VERSION is injected, preserving the existing behavior.
    """
    from Azure import API_VERSION

    client = AzureClient(app_id="app", subscription_id="sub1", resource_group_name="rg1")
    ms_http_request = mocker.patch.object(client.ms_client, "http_request")

    client.http_request(method="GET", url_suffix="sub1/resourceGroups", params={})

    assert ms_http_request.call_args.kwargs["params"]["api-version"] == API_VERSION


def test_storage_account_list_command(mocker):
    """
    Given: An Azure client mock returning a list of storage accounts.
    When: storage_account_list_command is called without an account_name argument.
    Then: It returns CommandResults with the Azure.Storage.StorageAccounts prefix and the full account list.
    """
    from Azure import storage_account_list_command

    mock_response = util_load_json("test_data/storage_account_list_response.json")

    mock_client = mocker.Mock()
    mock_client.storage_account_list_request.return_value = mock_response

    params = {"subscription_id": "mock_subscription_id", "resource_group_name": "mock_resource_group"}
    args = {}

    result: CommandResults = storage_account_list_command(mock_client, params, args)

    mock_client.storage_account_list_request.assert_called_once_with(
        account_name="", resource_group_name="mock_resource_group", subscription_id="mock_subscription_id", next_token=""
    )

    assert isinstance(result, CommandResults)
    accounts_key = "Azure.Storage.StorageAccounts(val.id && val.id == obj.id)"
    assert result.outputs[accounts_key] == mock_response.get("value")
    assert "Azure Storage Account List" in result.readable_output
    assert "mock_account_name_1" in result.readable_output
    assert "mock_account_name_2" in result.readable_output


def test_storage_account_list_command_single(mocker):
    """
    Given: An Azure client mock returning a single storage account.
    When: storage_account_list_command is called with an account_name argument.
    Then: It returns CommandResults wrapping the single account in a list under the expected prefix.
    """
    from Azure import storage_account_list_command

    mock_response = util_load_json("test_data/storage_account_single_response.json")

    mock_client = mocker.Mock()
    mock_client.storage_account_list_request.return_value = mock_response

    params = {"subscription_id": "mock_subscription_id", "resource_group_name": "mock_resource_group"}
    args = {"account_name": "mock_account_name"}

    result: CommandResults = storage_account_list_command(mock_client, params, args)

    mock_client.storage_account_list_request.assert_called_once_with(
        account_name="mock_account_name",
        resource_group_name="mock_resource_group",
        subscription_id="mock_subscription_id",
        next_token="",
    )

    assert isinstance(result, CommandResults)
    accounts_key = "Azure.Storage.StorageAccounts(val.id && val.id == obj.id)"
    assert result.outputs[accounts_key][0] == mock_response
    assert "mock_account_name" in result.readable_output


def test_storage_account_list_command_no_results(mocker):
    """
    Given: An Azure client mock returning an empty storage account list.
    When: storage_account_list_command is called.
    Then: It returns CommandResults with a "No storage accounts were found." readable output.
    """
    from Azure import storage_account_list_command

    mock_client = mocker.Mock()
    mock_client.storage_account_list_request.return_value = {"value": []}

    params = {"subscription_id": "mock_subscription_id", "resource_group_name": "mock_resource_group"}
    args = {}

    result: CommandResults = storage_account_list_command(mock_client, params, args)

    assert isinstance(result, CommandResults)
    assert result.readable_output == "No storage accounts were found."


def test_storage_account_list_command_error_response(mocker):
    """
    Given: An Azure client whose storage_account_list_request raises a permission error.
    When: storage_account_list_command is called.
    Then: The error propagates through the client layer and surfaces to main().
    """
    from Azure import storage_account_list_command

    mock_client = mocker.Mock()
    mock_client.storage_account_list_request.side_effect = DemistoException("403 Forbidden")

    params = {"subscription_id": "mock_subscription_id", "resource_group_name": "mock_resource_group"}
    args = {}

    with pytest.raises(DemistoException):
        storage_account_list_command(mock_client, params, args)


def test_storage_blob_container_list_command(mocker):
    """
    Given: An Azure client mock returning a list of blob containers.
    When: storage_blob_container_list_command is called without a container_name argument.
    Then: It returns CommandResults with the Azure.Storage.BlobContainers prefix and the full container list.
    """
    from Azure import storage_blob_container_list_command

    mock_response = util_load_json("test_data/blob_containers_list_response.json")

    mock_client = mocker.Mock()
    mock_client.storage_blob_container_list_request.return_value = mock_response

    params = {"subscription_id": "mock_subscription_id", "resource_group_name": "mock_resource_group"}
    args = {"account_name": "mock_account_name"}

    result: CommandResults = storage_blob_container_list_command(mock_client, params, args)

    mock_client.storage_blob_container_list_request.assert_called_once_with(
        subscription_id="mock_subscription_id", resource_group_name="mock_resource_group", args=args
    )

    assert isinstance(result, CommandResults)
    containers_key = "Azure.Storage.BlobContainers(val.id && val.id == obj.id)"
    assert result.outputs[containers_key] == mock_response.get("value")
    assert "Azure Storage Blob Containers List" in result.readable_output
    assert "test" in result.readable_output
    assert "test2" in result.readable_output


def test_storage_blob_container_list_command_single(mocker):
    """
    Given: An Azure client mock returning a single blob container.
    When: storage_blob_container_list_command is called with account_name and container_name arguments.
    Then: It returns CommandResults wrapping the single container in a list under the expected prefix.
    """
    from Azure import storage_blob_container_list_command

    mock_response = util_load_json("test_data/blob_containers_single_response.json")

    mock_client = mocker.Mock()
    mock_client.storage_blob_container_list_request.return_value = mock_response

    params = {"subscription_id": "mock_subscription_id", "resource_group_name": "mock_resource_group"}
    args = {"account_name": "mock_account_name", "container_name": "test"}

    result: CommandResults = storage_blob_container_list_command(mock_client, params, args)

    mock_client.storage_blob_container_list_request.assert_called_once_with(
        subscription_id="mock_subscription_id", resource_group_name="mock_resource_group", args=args
    )

    assert isinstance(result, CommandResults)
    containers_key = "Azure.Storage.BlobContainers(val.id && val.id == obj.id)"
    assert result.outputs[containers_key][0] == mock_response
    assert "test" in result.readable_output


def test_storage_blob_container_list_command_no_results(mocker):
    """
    Given: An Azure client mock returning an empty blob container list.
    When: storage_blob_container_list_command is called.
    Then: It returns CommandResults with a "No blob containers were found." readable output.
    """
    from Azure import storage_blob_container_list_command

    mock_client = mocker.Mock()
    mock_client.storage_blob_container_list_request.return_value = {"value": []}

    params = {"subscription_id": "mock_subscription_id", "resource_group_name": "mock_resource_group"}
    args = {"account_name": "mock_account_name"}

    result: CommandResults = storage_blob_container_list_command(mock_client, params, args)

    assert isinstance(result, CommandResults)
    assert result.readable_output == "No blob containers were found."


def test_storage_blob_container_list_command_error_response(mocker):
    """
    Given: An Azure client whose storage_blob_container_list_request raises a permission error.
    When: storage_blob_container_list_command is called.
    Then: The error propagates through the client layer and surfaces to main().
    """
    from Azure import storage_blob_container_list_command

    mock_client = mocker.Mock()
    mock_client.storage_blob_container_list_request.side_effect = DemistoException("403 Forbidden")

    params = {"subscription_id": "mock_subscription_id", "resource_group_name": "mock_resource_group"}
    args = {"account_name": "mock_account_name"}

    with pytest.raises(DemistoException):
        storage_blob_container_list_command(mock_client, params, args)


@pytest.mark.parametrize("limit", [1, 100, 5000, None])
def test_validate_limit_valid_input(limit):
    """
    Given: A limit value within the allowed range (or None).
    When: validate_limit is called.
    Then: No exception is raised.
    """
    from Azure import validate_limit

    validate_limit(limit)


@pytest.mark.parametrize("limit", [0, -1, 5001])
def test_validate_limit_invalid_input(limit):
    """
    Given: A limit value outside the allowed range (1-5000 inclusive).
    When: validate_limit is called.
    Then: A DemistoException is raised.
    """
    from Azure import validate_limit

    with pytest.raises(DemistoException, match="The acceptable values of the argument limit are 1 to 5000"):
        validate_limit(limit)


def test_storage_blob_container_list_request_limit_sets_maxpagesize(mocker, client):
    """
    Given: A limit argument within the allowed range.
    When: storage_blob_container_list_request is called.
    Then: The request is sent with the $maxpagesize query parameter set to the limit value.
    """
    http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    client.storage_blob_container_list_request(
        subscription_id="mock_subscription_id",
        resource_group_name="mock_resource_group",
        args={"account_name": "mock_account_name", "limit": "100"},
    )

    sent_params = http_request.call_args.kwargs["params"]
    assert sent_params["$maxpagesize"] == "100"


def test_storage_blob_container_list_request_url_without_container(mocker, client):
    """
    Given: No container_name argument.
    When: storage_blob_container_list_request is called.
    Then: The URL ends at the containers collection (no trailing container segment).
    """
    http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    client.storage_blob_container_list_request(
        subscription_id="mock_subscription_id",
        resource_group_name="mock_resource_group",
        args={"account_name": "mock_account_name"},
    )

    assert http_request.call_args.kwargs["full_url"].endswith(
        "/providers/Microsoft.Storage/storageAccounts/mock_account_name/blobServices/default/containers"
    )


def test_storage_blob_container_list_request_url_with_container(mocker, client):
    """
    Given: A container_name argument.
    When: storage_blob_container_list_request is called.
    Then: The URL includes the specific container segment.
    """
    http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    client.storage_blob_container_list_request(
        subscription_id="mock_subscription_id",
        resource_group_name="mock_resource_group",
        args={"account_name": "mock_account_name", "container_name": "mock_container"},
    )

    assert http_request.call_args.kwargs["full_url"].endswith("/blobServices/default/containers/mock_container")


def test_storage_account_list_request_url_without_account(mocker, client):
    """
    Given: No account_name argument.
    When: storage_account_list_request is called.
    Then: The URL ends at the storageAccounts collection (no trailing account segment).
    """
    http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    client.storage_account_list_request(
        account_name="",
        resource_group_name="mock_resource_group",
        subscription_id="mock_subscription_id",
    )

    assert http_request.call_args.kwargs["full_url"].endswith("/providers/Microsoft.Storage/storageAccounts")


def test_storage_account_list_request_url_with_account(mocker, client):
    """
    Given: An account_name argument.
    When: storage_account_list_request is called.
    Then: The URL includes the specific storage account segment.
    """
    http_request = mocker.patch.object(client, "http_request", return_value={})

    client.storage_account_list_request(
        account_name="mock_account_name",
        resource_group_name="mock_resource_group",
        subscription_id="mock_subscription_id",
    )

    assert http_request.call_args.kwargs["full_url"].endswith("/storageAccounts/mock_account_name")


def test_storage_blob_container_list_request_invalid_limit_raises(mocker, client):
    """
    Given: A limit argument outside the allowed range.
    When: storage_blob_container_list_request is called.
    Then: A DemistoException is raised before any request is sent.
    """
    http_request = mocker.patch.object(client, "http_request")

    with pytest.raises(DemistoException, match="The acceptable values of the argument limit are 1 to 5000"):
        client.storage_blob_container_list_request(
            subscription_id="mock_subscription_id",
            resource_group_name="mock_resource_group",
            args={"account_name": "mock_account_name", "limit": "6000"},
        )

    http_request.assert_not_called()


@pytest.mark.parametrize("limit", ["0", "-1", "5001"])
def test_storage_containers_list_request_invalid_limit_raises(mocker, client, limit):
    """
    Given: A limit argument outside the allowed range of 1 to 5000, including 0.
    When: storage_containers_list_request is called.
    Then: A DemistoException is raised before any request is sent.
    """
    http_request = mocker.patch.object(client, "http_request")

    with pytest.raises(DemistoException, match="The acceptable values of the argument limit are 1 to 5000"):
        client.storage_containers_list_request("mock_account_name", {"limit": limit})

    http_request.assert_not_called()


@pytest.mark.parametrize("limit", ["0", "-1", "5001"])
def test_storage_container_blobs_list_request_invalid_limit_raises(mocker, client, limit):
    """
    Given: A limit argument outside the allowed range of 1 to 5000, including 0.
    When: storage_container_blobs_list_request is called.
    Then: A DemistoException is raised before any request is sent.
    """
    http_request = mocker.patch.object(client, "http_request")

    with pytest.raises(DemistoException, match="The acceptable values of the argument limit are 1 to 5000"):
        client.storage_container_blobs_list_request("mock_account_name", "mock-container-1", {"limit": limit})

    http_request.assert_not_called()


def test_storage_containers_list_request_sends_maxresults_for_valid_limit(mocker, client):
    """
    Given: A valid limit argument.
    When: storage_containers_list_request is called.
    Then: The limit is sent to Azure as the maxresults query parameter.
    """
    http_request = mocker.patch.object(client, "http_request", return_value="<EnumerationResults />")

    client.storage_containers_list_request("mock_account_name", {"limit": "2"})

    assert http_request.call_args.kwargs["params"]["maxresults"] == "2"


def test_storage_account_list_command_surfaces_next_token(mocker):
    """
    Given: An Azure client mock returning a list of storage accounts with a nextLink.
    When: storage_account_list_command is called.
    Then: The nextLink is surfaced under the StorageAccountsNextToken context key.
    """
    from Azure import storage_account_list_command

    mock_response = util_load_json("test_data/storage_account_list_response.json")
    mock_response["nextLink"] = "https://management.azure.com/next-accounts-page"

    mock_client = mocker.Mock()
    mock_client.storage_account_list_request.return_value = mock_response

    params = {"subscription_id": "mock_subscription_id", "resource_group_name": "mock_resource_group"}
    args = {}

    result: CommandResults = storage_account_list_command(mock_client, params, args)

    assert result.outputs["Azure.Storage(true)"]["StorageAccountsNextToken"] == "https://management.azure.com/next-accounts-page"


def test_storage_account_list_command_passes_next_token(mocker):
    """
    Given: A next_token argument.
    When: storage_account_list_command is called.
    Then: The next_token is forwarded to the client request method.
    """
    from Azure import storage_account_list_command

    mock_client = mocker.Mock()
    mock_client.storage_account_list_request.return_value = {"value": [{"id": "a1", "name": "acc1"}]}

    params = {"subscription_id": "mock_subscription_id", "resource_group_name": "mock_resource_group"}
    args = {"next_token": "https://management.azure.com/next-accounts-page"}

    storage_account_list_command(mock_client, params, args)

    mock_client.storage_account_list_request.assert_called_once_with(
        account_name="",
        resource_group_name="mock_resource_group",
        subscription_id="mock_subscription_id",
        next_token="https://management.azure.com/next-accounts-page",
    )


def test_storage_blob_container_list_command_surfaces_next_token(mocker):
    """
    Given: An Azure client mock returning a list of blob containers with a nextLink.
    When: storage_blob_container_list_command is called.
    Then: The nextLink is surfaced under the BlobContainersNextToken context key.
    """
    from Azure import storage_blob_container_list_command

    mock_response = util_load_json("test_data/blob_containers_list_response.json")
    mock_response["nextLink"] = "https://management.azure.com/next-containers-page"

    mock_client = mocker.Mock()
    mock_client.storage_blob_container_list_request.return_value = mock_response

    params = {"subscription_id": "mock_subscription_id", "resource_group_name": "mock_resource_group"}
    args = {"account_name": "mock_account_name"}

    result: CommandResults = storage_blob_container_list_command(mock_client, params, args)

    assert result.outputs["Azure.Storage(true)"]["BlobContainersNextToken"] == "https://management.azure.com/next-containers-page"


# ---------------------------------------------------------------------------
# Azure Firewall commands.
# ---------------------------------------------------------------------------


FIREWALL_RESPONSE = {
    "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/azureFirewalls/fw1",
    "name": "fw1",
    "location": "eastus",
    "properties": {
        "provisioningState": "Succeeded",
        "threatIntelMode": "Alert",
        "ipConfigurations": [{"properties": {"privateIPAddress": "10.0.0.4", "subnet": {"id": "subnet1"}}}],
        "networkRuleCollections": [
            {
                "name": "collection1",
                "properties": {
                    "priority": 100,
                    "action": {"type": "Allow"},
                    "rules": [{"name": "rule1"}, {"name": "rule2"}],
                },
            }
        ],
    },
}

POLICY_RULE_COLLECTION_GROUP = {
    "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/firewallPolicies/policy1"
    "/ruleCollectionGroups/collection1",
    "name": "collection1",
    "properties": {
        "ruleCollections": [
            {
                "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
                "name": "collection1",
                "priority": 200,
                "action": {"type": "Deny"},
                "rules": [{"name": "rule1", "ruleType": "NetworkRule"}],
            }
        ]
    },
}

# A rule collection group holding more than one rule collection, where the requested rule type is not the first one.
MULTI_POLICY_RULE_COLLECTION_GROUP = {
    "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/firewallPolicies/policy1"
    "/ruleCollectionGroups/collection1",
    "name": "collection1",
    "properties": {
        "ruleCollections": [
            {
                "ruleCollectionType": "FirewallPolicyFilterRuleCollection",
                "name": "app-collection",
                "priority": 100,
                "action": {"type": "Allow"},
                "rules": [{"name": "app-rule", "ruleType": "ApplicationRule"}],
            },
            {
                "ruleCollectionType": "FirewallPolicyNatRuleCollection",
                "name": "nat-collection",
                "priority": 200,
                "action": {"type": "Dnat"},
                "rules": [{"name": "nat-rule", "ruleType": "NatRule"}],
            },
        ]
    },
}


def test_firewall_list_command_success(mocker):
    """
    Given:
        - Valid arguments for listing the Azure firewalls of a resource group.
    When:
        - Calling firewall_list_command.
    Then:
        - Ensure the command returns the firewalls and the next token under the expected context paths.
    """
    from Azure import firewall_list_command

    client = mocker.MagicMock()
    client.firewall_list_request.return_value = {"value": [FIREWALL_RESPONSE], "nextLink": "next_token_value"}

    result = firewall_list_command(client, {}, {"subscription_id": "sub1", "resource_group_name": "rg1"})

    assert result.outputs == {
        "Azure.Firewall.Firewalls(val.id && val.id == obj.id)": [FIREWALL_RESPONSE],
        "Azure.Firewall(true)": {"FirewallsNextToken": "next_token_value"},
    }
    assert "fw1" in result.readable_output
    client.firewall_list_request.assert_called_once_with("sub1", "rg1", "resource_group", "")


def test_firewall_list_command_subscription_scope(mocker):
    """
    Given:
        - The resource argument set to subscription and a next token, without a resource group.
    When:
        - Calling firewall_list_command.
    Then:
        - Ensure the scope and the next token are forwarded, and that the resource group is not
          required, since it does not scope a subscription-wide request.
    """
    from Azure import firewall_list_command

    client = mocker.MagicMock()
    client.firewall_list_request.return_value = {"value": [FIREWALL_RESPONSE]}

    firewall_list_command(
        client,
        {},
        {"subscription_id": "sub1", "resource": "subscription", "next_token": "token"},
    )

    client.firewall_list_request.assert_called_once_with("sub1", "", "subscription", "token")


@pytest.mark.parametrize("resource_group_name", [None, ""])
def test_firewall_list_command_resource_group_scope_requires_resource_group(mocker, resource_group_name):
    """
    Given:
        - The default resource_group scope with a missing or an empty resource group in the args and the params.
    When:
        - Calling firewall_list_command.
    Then:
        - Ensure an error is raised, since the resource group scopes the request.
    """
    from Azure import firewall_list_command

    with pytest.raises(Exception, match="No resource_group_name was provided"):
        firewall_list_command(mocker.MagicMock(), {}, {"subscription_id": "sub1", "resource_group_name": resource_group_name})


@pytest.mark.parametrize("resource", ["resource_group", "subscription"])
@pytest.mark.parametrize("subscription_id", [None, ""])
def test_firewall_list_command_requires_subscription_id(mocker, resource, subscription_id):
    """
    Given:
        - A missing or an empty subscription ID in the args and the params, in both scopes.
    When:
        - Calling firewall_list_command.
    Then:
        - Ensure an error is raised, since the subscription scopes the request in both scopes.
    """
    from Azure import firewall_list_command

    with pytest.raises(Exception, match="No subscription_id was provided"):
        firewall_list_command(
            mocker.MagicMock(), {}, {"subscription_id": subscription_id, "resource": resource, "resource_group_name": "rg1"}
        )


def test_firewall_list_command_no_firewalls(mocker):
    """
    Given:
        - Valid arguments but no firewalls are returned.
    When:
        - Calling firewall_list_command.
    Then:
        - Ensure the command returns a "No Azure firewalls found." message.
    """
    from Azure import firewall_list_command

    client = mocker.MagicMock()
    client.firewall_list_request.return_value = {"value": []}

    result = firewall_list_command(client, {}, {"subscription_id": "sub1", "resource_group_name": "rg1"})

    assert result.readable_output == "No Azure firewalls were found in the resource group 'rg1'."


def test_firewall_list_command_clears_stale_next_token(mocker):
    """
    Given:
        - A last page of results, which carries no nextLink.
    When:
        - Calling firewall_list_command.
    Then:
        - Ensure the token is written as None rather than omitted, so a stale token from a previous
          run is cleared from the context.
    """
    from Azure import firewall_list_command

    client = mocker.MagicMock()
    client.firewall_list_request.return_value = {"value": [FIREWALL_RESPONSE]}

    result = firewall_list_command(client, {}, {"subscription_id": "sub1", "resource_group_name": "rg1"})

    assert result.outputs["Azure.Firewall(true)"] == {"FirewallsNextToken": None}


def test_firewall_get_command_success(mocker):
    """
    Given:
        - Valid arguments for retrieving a specific Azure firewall.
    When:
        - Calling firewall_get_command.
    Then:
        - Ensure the command returns the firewall under the Azure.Firewall.Firewalls prefix.
    """
    from Azure import firewall_get_command

    client = mocker.MagicMock()
    client.firewall_get_request.return_value = FIREWALL_RESPONSE

    result = firewall_get_command(client, {}, {"subscription_id": "sub1", "resource_group_name": "rg1", "firewall_name": "fw1"})

    assert result.outputs_prefix == "Azure.Firewall.Firewalls"
    assert result.outputs_key_field == "id"
    assert result.outputs == FIREWALL_RESPONSE
    assert "Azure Firewall fw1 Information" in result.readable_output
    client.firewall_get_request.assert_called_once_with("sub1", "rg1", "fw1")


def test_firewall_get_command_with_rule_type(mocker):
    """
    Given:
        - A firewall name and a rule type.
    When:
        - Calling firewall_get_command.
    Then:
        - Ensure the rule collections of the given type are displayed in an additional table, and that the
          context output still holds the full firewall response.
    """
    from Azure import firewall_get_command

    client = mocker.MagicMock()
    client.firewall_get_request.return_value = FIREWALL_RESPONSE

    result = firewall_get_command(
        client,
        {},
        {"subscription_id": "sub1", "resource_group_name": "rg1", "firewall_name": "fw1", "rule_type": "network_rule"},
    )

    assert result.outputs == FIREWALL_RESPONSE
    assert "Azure Firewall fw1 Information" in result.readable_output
    assert "Azure Firewall fw1 network_rule Rule Collections" in result.readable_output
    assert "collection1" in result.readable_output
    client.firewall_get_request.assert_called_once_with("sub1", "rg1", "fw1")


def test_firewall_get_command_not_found(mocker):
    """
    Given:
        - A client whose firewall_get_request raises a ValueError for a missing firewall.
    When:
        - Calling firewall_get_command.
    Then:
        - Ensure the error propagates to main() instead of being swallowed.
    """
    from Azure import firewall_get_command

    client = mocker.MagicMock()
    client.firewall_get_request.side_effect = ValueError('Firewall "fw1" was not found.')

    with pytest.raises(ValueError, match="was not found"):
        firewall_get_command(client, {}, {"subscription_id": "sub1", "resource_group_name": "rg1", "firewall_name": "fw1"})


def test_firewall_policy_rule_collection_groups_list_command(mocker):
    """
    Given:
        - A policy name and a rule type.
    When:
        - Calling firewall_policy_rule_collection_groups_list_command.
    Then:
        - Ensure the policy rule collection groups matching the rule type are returned with the next token.
    """
    from Azure import firewall_policy_rule_collection_groups_list_command

    client = mocker.MagicMock()
    client.firewall_policy_rule_collection_list_request.return_value = {
        "value": [POLICY_RULE_COLLECTION_GROUP],
        "nextLink": "next_token_value",
    }

    result = firewall_policy_rule_collection_groups_list_command(
        client,
        {},
        {
            "subscription_id": "sub1",
            "resource_group_name": "rg1",
            "policy_name": "policy1",
            "rule_type": "network_rule",
        },
    )

    assert result.outputs == {
        "Azure.VirtualNetworks.FirewallPolicyRuleCollectionGroups(val.id && val.id == obj.id)": [POLICY_RULE_COLLECTION_GROUP],
        "Azure.VirtualNetworks(true)": {"FirewallPolicyRuleCollectionGroupsNextToken": "next_token_value"},
    }
    assert "collection1" in result.readable_output
    client.firewall_policy_rule_collection_list_request.assert_called_once_with("sub1", "rg1", "policy1", "")


def test_firewall_policy_rule_collection_groups_list_command_no_collections_in_page_keeps_next_token(mocker):
    """
    Given:
        - A policy page that holds no rule collection groups of the requested type, but carries a nextLink.
    When:
        - Calling firewall_policy_rule_collection_groups_list_command.
    Then:
        - Ensure the token is returned so the later pages can be reached and filtered as well, and that the
          message states that more pages are available.
    """
    from Azure import firewall_policy_rule_collection_groups_list_command

    client = mocker.MagicMock()
    # The group holds a network rule only, so filtering the page by nat_rule leaves no rule collection groups.
    client.firewall_policy_rule_collection_list_request.return_value = {
        "value": [POLICY_RULE_COLLECTION_GROUP],
        "nextLink": "next_token_value",
    }

    result = firewall_policy_rule_collection_groups_list_command(
        client,
        {},
        {"subscription_id": "sub1", "resource_group_name": "rg1", "policy_name": "policy1", "rule_type": "nat_rule"},
    )

    assert result.outputs == {"Azure.VirtualNetworks(true)": {"FirewallPolicyRuleCollectionGroupsNextToken": "next_token_value"}}
    assert result.readable_output == (
        "No nat_rule rule collection groups were found in 'policy1'. More pages of results are available. "
        "Run the command with the next_token argument to view them."
    )


def test_firewall_policy_rule_collection_groups_list_command_no_collections(mocker):
    """
    Given:
        - A last page of a policy that holds no rule collection groups of the requested type.
    When:
        - Calling firewall_policy_rule_collection_groups_list_command.
    Then:
        - Ensure a "no results" message is returned without a "more pages" note, and that the token is written
          as None to clear a stale token from a previous run.
    """
    from Azure import firewall_policy_rule_collection_groups_list_command

    client = mocker.MagicMock()
    client.firewall_policy_rule_collection_list_request.return_value = {"value": []}

    result = firewall_policy_rule_collection_groups_list_command(
        client,
        {},
        {"subscription_id": "sub1", "resource_group_name": "rg1", "policy_name": "policy1", "rule_type": "nat_rule"},
    )

    assert result.readable_output == "No nat_rule rule collection groups were found in 'policy1'."
    assert result.outputs == {"Azure.VirtualNetworks(true)": {"FirewallPolicyRuleCollectionGroupsNextToken": None}}


def test_firewall_rule_list_command_firewall(mocker):
    """
    Given:
        - A firewall name, a rule type and a collection name.
    When:
        - Calling firewall_rule_list_command.
    Then:
        - Ensure the rules of the given collection are returned under the Azure.Firewall.Rules prefix.
    """
    from Azure import firewall_rule_list_command

    client = mocker.MagicMock()
    client.firewall_get_request.return_value = FIREWALL_RESPONSE

    result = firewall_rule_list_command(
        client,
        {},
        {
            "subscription_id": "sub1",
            "resource_group_name": "rg1",
            "firewall_name": "fw1",
            "rule_type": "network_rule",
            "collection_name": "collection1",
        },
    )

    assert result.outputs_prefix == "Azure.Firewall.Rules"
    assert result.outputs == [{"name": "rule1"}, {"name": "rule2"}]


def test_firewall_rule_list_command_policy(mocker):
    """
    Given:
        - A policy name and a collection name.
    When:
        - Calling firewall_rule_list_command.
    Then:
        - Ensure the rules of the policy rule collection group are returned.
    """
    from Azure import firewall_rule_list_command

    client = mocker.MagicMock()
    client.firewall_policy_rule_collection_get_request.return_value = POLICY_RULE_COLLECTION_GROUP

    result = firewall_rule_list_command(
        client,
        {},
        {
            "subscription_id": "sub1",
            "resource_group_name": "rg1",
            "policy_name": "policy1",
            "collection_name": "collection1",
        },
    )

    assert result.outputs == [{"name": "rule1", "ruleType": "NetworkRule"}]
    client.firewall_policy_rule_collection_get_request.assert_called_once_with("sub1", "rg1", "policy1", "collection1")


def test_firewall_rule_list_command_firewall_without_rule_type(mocker):
    """
    Given:
        - A firewall name without the required rule_type argument.
    When:
        - Calling firewall_rule_list_command.
    Then:
        - Ensure a DemistoException is raised.
    """
    from Azure import firewall_rule_list_command

    with pytest.raises(DemistoException, match="'rule_type' argument must be provided"):
        firewall_rule_list_command(
            mocker.MagicMock(),
            {},
            {
                "subscription_id": "sub1",
                "resource_group_name": "rg1",
                "firewall_name": "fw1",
                "collection_name": "collection1",
            },
        )


def test_firewall_rule_list_command_no_rules(mocker):
    """
    Given:
        - A collection name that does not exist in the firewall.
    When:
        - Calling firewall_rule_list_command.
    Then:
        - Ensure the command returns a message stating that no rules were found.
    """
    from Azure import firewall_rule_list_command

    client = mocker.MagicMock()
    client.firewall_get_request.return_value = FIREWALL_RESPONSE

    result = firewall_rule_list_command(
        client,
        {},
        {
            "subscription_id": "sub1",
            "resource_group_name": "rg1",
            "firewall_name": "fw1",
            "rule_type": "network_rule",
            "collection_name": "missing-collection",
        },
    )

    assert result.readable_output == "No rules were found in the 'missing-collection' rule collection of 'fw1'."


def test_filter_policy_rule_collections_matches_non_first_collection():
    """
    Given:
        - A rule collection group whose matching rule collection is not the first one in the group.
    When:
        - Calling filter_policy_rule_collections.
    Then:
        - Ensure the group is returned and not silently dropped.
    """
    from Azure import filter_policy_rule_collections

    assert filter_policy_rule_collections([MULTI_POLICY_RULE_COLLECTION_GROUP], "nat_rule") == [
        MULTI_POLICY_RULE_COLLECTION_GROUP
    ]


def test_filter_policy_rule_collections_no_match():
    """
    Given:
        - A rule collection group that has no rule collection of the requested type.
    When:
        - Calling filter_policy_rule_collections.
    Then:
        - Ensure the group is filtered out.
    """
    from Azure import filter_policy_rule_collections

    assert filter_policy_rule_collections([POLICY_RULE_COLLECTION_GROUP], "nat_rule") == []


def test_firewall_rule_list_command_policy_aggregates_all_collections(mocker):
    """
    Given:
        - A rule collection group that contains several rule collections.
    When:
        - Calling firewall_rule_list_command.
    Then:
        - Ensure the rules of all the rule collections in the group are returned and not only the first ones.
    """
    from Azure import firewall_rule_list_command

    client = mocker.MagicMock()
    client.firewall_policy_rule_collection_get_request.return_value = MULTI_POLICY_RULE_COLLECTION_GROUP

    result = firewall_rule_list_command(
        client,
        {},
        {
            "subscription_id": "sub1",
            "resource_group_name": "rg1",
            "policy_name": "policy1",
            "collection_name": "collection1",
        },
    )

    assert result.outputs == [
        {"name": "app-rule", "ruleType": "ApplicationRule"},
        {"name": "nat-rule", "ruleType": "NatRule"},
    ]


def test_firewall_policy_rule_collection_groups_list_command_displays_all_collections(mocker):
    """
    Given:
        - A rule collection group that contains several rule collections.
    When:
        - Calling firewall_policy_rule_collection_groups_list_command.
    Then:
        - Ensure the readable output contains a row for each rule collection in the group.
    """
    from Azure import firewall_policy_rule_collection_groups_list_command

    client = mocker.MagicMock()
    client.firewall_policy_rule_collection_list_request.return_value = {"value": [MULTI_POLICY_RULE_COLLECTION_GROUP]}

    result = firewall_policy_rule_collection_groups_list_command(
        client,
        {},
        {
            "subscription_id": "sub1",
            "resource_group_name": "rg1",
            "policy_name": "policy1",
            "rule_type": "nat_rule",
        },
    )

    assert "app-collection" in result.readable_output
    assert "nat-collection" in result.readable_output


def test_firewall_rule_get_command_firewall(mocker):
    """
    Given:
        - A firewall name, a rule type, a collection name and a rule name.
    When:
        - Calling firewall_rule_get_command.
    Then:
        - Ensure the requested rule is returned under the Azure.Firewall.Rules prefix.
    """
    from Azure import firewall_rule_get_command

    client = mocker.MagicMock()
    client.firewall_get_request.return_value = FIREWALL_RESPONSE

    result = firewall_rule_get_command(
        client,
        {},
        {
            "subscription_id": "sub1",
            "resource_group_name": "rg1",
            "firewall_name": "fw1",
            "rule_type": "network_rule",
            "collection_name": "collection1",
            "rule_name": "rule2",
        },
    )

    assert result.outputs_prefix == "Azure.Firewall.Rules"
    assert result.outputs == {"name": "rule2"}
    assert "Rule rule2 Information" in result.readable_output


def test_firewall_rule_get_command_policy(mocker):
    """
    Given:
        - A policy name, a collection name and a rule name.
    When:
        - Calling firewall_rule_get_command.
    Then:
        - Ensure the requested policy rule is returned.
    """
    from Azure import firewall_rule_get_command

    client = mocker.MagicMock()
    client.firewall_policy_rule_collection_get_request.return_value = POLICY_RULE_COLLECTION_GROUP

    result = firewall_rule_get_command(
        client,
        {},
        {
            "subscription_id": "sub1",
            "resource_group_name": "rg1",
            "policy_name": "policy1",
            "collection_name": "collection1",
            "rule_name": "rule1",
        },
    )

    assert result.outputs == {"name": "rule1", "ruleType": "NetworkRule"}


def test_firewall_rule_get_command_rule_not_found(mocker):
    """
    Given:
        - A rule name that does not exist in the rule collection.
    When:
        - Calling firewall_rule_get_command.
    Then:
        - Ensure a DemistoException is raised.
    """
    from Azure import firewall_rule_get_command

    client = mocker.MagicMock()
    client.firewall_get_request.return_value = FIREWALL_RESPONSE

    with pytest.raises(DemistoException, match="was not found"):
        firewall_rule_get_command(
            client,
            {},
            {
                "subscription_id": "sub1",
                "resource_group_name": "rg1",
                "firewall_name": "fw1",
                "rule_type": "network_rule",
                "collection_name": "collection1",
                "rule_name": "missing-rule",
            },
        )


def test_firewall_service_tag_list_command_success(mocker):
    """
    Given:
        - A valid location for listing the service tags.
    When:
        - Calling firewall_service_tag_list_command.
    Then:
        - Ensure the service tags and the next token are returned under the expected context paths.
    """
    from Azure import firewall_service_tag_list_command

    client = mocker.MagicMock()
    service_tag = {"id": "ApiManagement", "name": "ApiManagement", "properties": {"region": "eastus"}}
    client.firewall_service_tag_list_request.return_value = {"value": [service_tag], "nextLink": "next_token_value"}

    result = firewall_service_tag_list_command(client, {}, {"subscription_id": "sub1", "location": "eastus"})

    assert result.outputs == {
        "Azure.VirtualNetworks.ServiceTagsInformation(val.id && val.id == obj.id)": [service_tag],
        "Azure.VirtualNetworks(true)": {"ServiceTagsInformationNextToken": "next_token_value"},
    }
    client.firewall_service_tag_list_request.assert_called_once_with("sub1", "eastus", "")


def test_firewall_service_tag_list_command_no_service_tags(mocker):
    """
    Given:
        - A location that returns no service tags.
    When:
        - Calling firewall_service_tag_list_command.
    Then:
        - Ensure the command returns a "No service tags found." message.
    """
    from Azure import firewall_service_tag_list_command

    client = mocker.MagicMock()
    client.firewall_service_tag_list_request.return_value = {"value": []}

    result = firewall_service_tag_list_command(client, {}, {"subscription_id": "sub1", "location": "eastus"})

    assert result.readable_output == "No service tags were found in the 'eastus' location."


def test_firewall_get_request_handles_error(mocker, client):
    """
    Given:
        - An AzureClient whose http_request raises a 403 permission error.
    When:
        - Calling firewall_get_request.
    Then:
        - Ensure handle_azure_error is called with the firewall_get_request api function name.
    """
    mocker.patch.object(client, "http_request", side_effect=Exception("403 forbidden"))
    handle_error = mocker.patch.object(client, "handle_azure_error")

    client.firewall_get_request("sub1", "rg1", "fw1")

    handle_error.assert_called_once()
    assert handle_error.call_args.kwargs["api_function_name"] == "firewall_get_request"
    assert handle_error.call_args.kwargs["resource_name"] == "fw1"


def test_firewall_service_tag_list_request_uses_next_token(mocker, client):
    """
    Given:
        - A next token pointing to the next page of service tags.
    When:
        - Calling firewall_service_tag_list_request.
    Then:
        - Ensure the request is sent to the next token URL without additional parameters.
    """
    http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    client.firewall_service_tag_list_request("sub1", "eastus", "https://management.azure.com/next-page-url")

    http_request.assert_called_once_with(method="GET", full_url="https://management.azure.com/next-page-url", params={})


def test_validate_firewall_or_policy_provided_accepts_exactly_one():
    """
    Given:
        - Exactly one of the firewall name or the policy name.
    When:
        - Calling validate_firewall_or_policy_provided.
    Then:
        - Ensure no error is raised for either of the two valid combinations.
    """
    from Azure import validate_firewall_or_policy_provided

    assert validate_firewall_or_policy_provided("fw1", None) is None
    assert validate_firewall_or_policy_provided(None, "policy1") is None


def test_validate_firewall_or_policy_provided_rejects_none():
    """
    Given:
        - Neither a firewall name nor a policy name.
    When:
        - Calling validate_firewall_or_policy_provided.
    Then:
        - Ensure a DemistoException is raised.
    """
    from Azure import validate_firewall_or_policy_provided

    with pytest.raises(DemistoException, match="One of the arguments"):
        validate_firewall_or_policy_provided(None, None)


def test_get_rules_of_collection_returns_empty_for_missing_collection():
    """
    Given:
        - Rule collections that do not contain the requested collection name.
    When:
        - Calling get_rules_of_collection.
    Then:
        - Ensure an empty list is returned rather than raising.
    """
    from Azure import get_rules_of_collection

    collections = [{"name": "other", "properties": {"rules": [{"name": "rule1"}]}}]

    assert get_rules_of_collection(collections, "collection1") == []
    assert get_rules_of_collection(collections, "other") == [{"name": "rule1"}]


def test_filter_policy_rule_collections_filters_by_rule_type():
    """
    Given:
        - Policy rule collection groups of mixed rule types.
    When:
        - Calling filter_policy_rule_collections with the network_rule type.
    Then:
        - Ensure only the groups holding network rules are returned.
    """
    from Azure import filter_policy_rule_collections

    nat_group = {
        "name": "nat",
        "properties": {
            "ruleCollections": [
                {
                    "ruleCollectionType": "FirewallPolicyNatRuleCollection",
                    "rules": [{"ruleType": "NatRule"}],
                }
            ]
        },
    }
    empty_group = {"name": "empty", "properties": {"ruleCollections": []}}

    result = filter_policy_rule_collections([POLICY_RULE_COLLECTION_GROUP, nat_group, empty_group], "network_rule")

    assert result == [POLICY_RULE_COLLECTION_GROUP]


def test_firewall_list_request_rejects_foreign_next_token(mocker, client):
    """
    Given:
        - A next token pointing to a host that is not the configured Azure management endpoint.
    When:
        - Calling firewall_list_request.
    Then:
        - Ensure a DemistoException is raised and no request is sent.
    """
    http_request = mocker.patch.object(client, "http_request")

    with pytest.raises(DemistoException, match="Invalid next_token"):
        client.firewall_list_request("sub1", "test-rg", "resource_group", "https://attacker.example.com/next-page-url")

    http_request.assert_not_called()


def test_firewall_policy_rule_collection_list_request_rejects_foreign_next_token(mocker, client):
    """
    Given:
        - A next token pointing to a host that is not the configured Azure management endpoint.
    When:
        - Calling firewall_policy_rule_collection_list_request.
    Then:
        - Ensure a DemistoException is raised and no request is sent.
    """
    http_request = mocker.patch.object(client, "http_request")

    with pytest.raises(DemistoException, match="Invalid next_token"):
        client.firewall_policy_rule_collection_list_request(
            "sub1", "test-rg", "policy1", "https://attacker.example.com/next-page-url"
        )

    http_request.assert_not_called()


def test_firewall_service_tag_list_request_rejects_foreign_next_token(mocker, client):
    """
    Given:
        - A next token pointing to a host that is not the configured Azure management endpoint.
    When:
        - Calling firewall_service_tag_list_request.
    Then:
        - Ensure a DemistoException is raised and no request is sent.
    """
    http_request = mocker.patch.object(client, "http_request")

    with pytest.raises(DemistoException, match="Invalid next_token"):
        client.firewall_service_tag_list_request("sub1", "eastus", "https://attacker.example.com/next-page-url")

    http_request.assert_not_called()


def util_load_text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def test_storage_container_list_command_success(mocker):
    """
    Given: An Azure client whose storage_containers_list_request returns a containers XML response.
    When: storage_container_list_command is called with valid snake_case args.
    Then: It returns CommandResults with the parsed containers and the ContainersNextToken.
    """
    from Azure import storage_container_list_command

    mock_response = util_load_text("test_data/storage_containers_list_response.xml")
    mock_client = mocker.Mock()
    mock_client.storage_containers_list_request.return_value = mock_response

    args = {"account_name": "mock_account_name", "subscription_id": "mock_subscription_id"}
    result = storage_container_list_command(mock_client, {}, args)

    containers = result.outputs["Azure.Storage.Container(val.name && val.name == obj.name)"]
    assert isinstance(result, CommandResults)
    assert len(containers) == 2
    assert containers[0]["name"] == "mock-container-1"
    assert result.outputs["Azure.Storage(true)"]["ContainersNextToken"] == "mock-next-marker"


def test_storage_container_list_command_no_results(mocker):
    """
    Given: An Azure client whose storage_containers_list_request returns an empty containers XML response.
    When: storage_container_list_command is called.
    Then: It returns a CommandResults with a "No containers were found." readable output.
    """
    from Azure import storage_container_list_command

    empty_response = '<?xml version="1.0" encoding="utf-8"?><EnumerationResults></EnumerationResults>'
    mock_client = mocker.Mock()
    mock_client.storage_containers_list_request.return_value = empty_response

    args = {"account_name": "mock_account_name"}
    result = storage_container_list_command(mock_client, {}, args)

    assert result.readable_output == "No containers were found."


def test_storage_container_list_command_error(mocker):
    """
    Given: An Azure client whose storage_containers_list_request raises a DemistoException.
    When: storage_container_list_command is called.
    Then: The exception is propagated.
    """
    from Azure import storage_container_list_command

    mock_client = mocker.Mock()
    mock_client.storage_containers_list_request.side_effect = DemistoException("Access denied")

    with pytest.raises(DemistoException, match="Access denied"):
        storage_container_list_command(mock_client, {}, {"account_name": "mock_account_name"})


def test_storage_container_blob_list_command_success(mocker):
    """
    Given: An Azure client whose storage_container_blobs_list_request returns a blobs XML response.
    When: storage_container_blob_list_command is called with valid snake_case args.
    Then: It returns CommandResults with the parsed blobs and the BlobsNextToken.
    """
    from Azure import storage_container_blob_list_command

    mock_response = util_load_text("test_data/storage_container_blobs_list_response.xml")
    mock_client = mocker.Mock()
    mock_client.storage_container_blobs_list_request.return_value = mock_response

    args = {
        "account_name": "mock_account_name",
        "container_name": "mock-container-1",
        "subscription_id": "mock_subscription_id",
    }
    result = storage_container_blob_list_command(mock_client, {}, args)

    blobs = result.outputs["Azure.Storage.Blob(val.name && val.name == obj.name && val.ContainerName == obj.ContainerName)"]
    assert isinstance(result, CommandResults)
    assert len(blobs) == 2
    assert blobs[0]["name"] == "mock-blob-1.txt"
    assert all(blob["ContainerName"] == "mock-container-1" for blob in blobs)
    assert result.outputs["Azure.Storage(true)"]["BlobsNextToken"] == "mock-next-marker"


def test_storage_container_blob_list_command_no_results(mocker):
    """
    Given: An Azure client whose storage_container_blobs_list_request returns an empty blobs XML response.
    When: storage_container_blob_list_command is called.
    Then: It returns a CommandResults with a "No blobs were found" readable output.
    """
    from Azure import storage_container_blob_list_command

    empty_response = '<?xml version="1.0" encoding="utf-8"?><EnumerationResults></EnumerationResults>'
    mock_client = mocker.Mock()
    mock_client.storage_container_blobs_list_request.return_value = empty_response

    args = {"account_name": "mock_account_name", "container_name": "mock-container-1"}
    result = storage_container_blob_list_command(mock_client, {}, args)

    assert result.readable_output == "No blobs were found in container mock-container-1."


@pytest.mark.parametrize(
    "next_marker_xml, expected_token, expect_more_pages_message",
    [
        ("<NextMarker>mock-next-marker</NextMarker>", "mock-next-marker", True),
        ("<NextMarker />", None, False),
    ],
)
def test_storage_container_list_command_empty_page_token_handling(
    mocker, next_marker_xml, expected_token, expect_more_pages_message
):
    """
    Given: An Azure client whose storage_containers_list_request returns a page with no containers,
        either with a continuation marker (more pages exist) or without one (last page).
    When: storage_container_list_command is called.
    Then: ContainersNextToken is always written (the marker, or None to overwrite a stale token),
        and the readable output mentions more pages only when a marker is present.
    """
    from Azure import storage_container_list_command

    empty_page = f'<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Containers />{next_marker_xml}</EnumerationResults>'
    mock_client = mocker.Mock()
    mock_client.storage_containers_list_request.return_value = empty_page

    result = storage_container_list_command(mock_client, {}, {"account_name": "mock_account_name"})

    assert result.outputs["Azure.Storage(true)"]["ContainersNextToken"] == expected_token
    assert result.readable_output.startswith("No containers were found.")
    assert ("More pages are available" in result.readable_output) is expect_more_pages_message


@pytest.mark.parametrize(
    "next_marker_xml, expected_token, expect_more_pages_message",
    [
        ("<NextMarker>mock-next-marker</NextMarker>", "mock-next-marker", True),
        ("<NextMarker />", None, False),
    ],
)
def test_storage_container_blob_list_command_empty_page_token_handling(
    mocker, next_marker_xml, expected_token, expect_more_pages_message
):
    """
    Given: An Azure client whose storage_container_blobs_list_request returns a page with no blobs,
        either with a continuation marker (more pages exist) or without one (last page).
    When: storage_container_blob_list_command is called.
    Then: BlobsNextToken is always written (the marker, or None to overwrite a stale token),
        and the readable output mentions more pages only when a marker is present.
    """
    from Azure import storage_container_blob_list_command

    empty_page = f'<?xml version="1.0" encoding="utf-8"?><EnumerationResults><Blobs />{next_marker_xml}</EnumerationResults>'
    mock_client = mocker.Mock()
    mock_client.storage_container_blobs_list_request.return_value = empty_page

    args = {"account_name": "mock_account_name", "container_name": "mock-container-1"}
    result = storage_container_blob_list_command(mock_client, {}, args)

    assert result.outputs["Azure.Storage(true)"]["BlobsNextToken"] == expected_token
    assert result.readable_output.startswith("No blobs were found in container mock-container-1.")
    assert ("More pages are available" in result.readable_output) is expect_more_pages_message


def test_storage_container_blob_update_command_success(mocker):
    """
    Given: An Azure client and a request to update an existing blob's content.
    When: storage_container_blob_update_command is called with valid snake_case args.
    Then: It checks that the blob exists, calls storage_container_create_blob_request and returns a success message.
    """
    from Azure import storage_container_blob_update_command

    mock_client = mocker.Mock()
    mock_client.storage_container_blob_exists.return_value = True
    mocker.patch.object(demisto, "getFilePath", return_value={"path": "/tmp/mock_file.txt", "name": "mock_file.txt"})

    args = {
        "account_name": "mock_account_name",
        "container_name": "mock-container-1",
        "file_entry_id": "mock_file_entry_id",
        "blob_name": "mock-blob-1.txt",
    }
    result = storage_container_blob_update_command(mock_client, {}, args)

    mock_client.storage_container_blob_exists.assert_called_once_with("mock-container-1", "mock-blob-1.txt", "mock_account_name")
    mock_client.storage_container_create_blob_request.assert_called_once_with(
        "mock-container-1", "mock_account_name", "mock_file_entry_id", "mock-blob-1.txt", "/tmp/mock_file.txt"
    )
    assert result.readable_output == "Blob mock-blob-1.txt successfully updated."


def test_storage_container_blob_update_command_blob_does_not_exist(mocker):
    """
    Given: An Azure client reporting that the target blob does not exist.
    When: storage_container_blob_update_command is called.
    Then: It raises a DemistoException and never uploads, so no new blob is created.
    """
    from Azure import storage_container_blob_update_command

    mock_client = mocker.Mock()
    mock_client.storage_container_blob_exists.return_value = False
    get_file_path = mocker.patch.object(demisto, "getFilePath")

    args = {
        "account_name": "mock_account_name",
        "container_name": "mock-container-1",
        "file_entry_id": "mock_file_entry_id",
        "blob_name": "missing-blob.txt",
    }
    with pytest.raises(DemistoException, match="Blob missing-blob.txt does not exist in container mock-container-1"):
        storage_container_blob_update_command(mock_client, {}, args)

    mock_client.storage_container_create_blob_request.assert_not_called()
    get_file_path.assert_not_called()


def test_storage_container_blob_update_command_error(mocker):
    """
    Given: An Azure client whose storage_container_create_blob_request raises a DemistoException.
    When: storage_container_blob_update_command is called.
    Then: The exception is propagated.
    """
    from Azure import storage_container_blob_update_command

    mock_client = mocker.Mock()
    mock_client.storage_container_blob_exists.return_value = True
    mocker.patch.object(demisto, "getFilePath", return_value={"path": "/tmp/mock_file.txt", "name": "mock_file.txt"})
    mock_client.storage_container_create_blob_request.side_effect = DemistoException("Unable to read file")

    args = {
        "account_name": "mock_account_name",
        "container_name": "mock-container-1",
        "file_entry_id": "mock_file_entry_id",
        "blob_name": "mock-blob-1.txt",
    }
    with pytest.raises(DemistoException, match="Unable to read file"):
        storage_container_blob_update_command(mock_client, {}, args)


@pytest.mark.parametrize("status_code, expected", [(200, True), (404, False)])
def test_storage_container_blob_exists(mocker, client, status_code, expected):
    """
    Given: A blob properties (HEAD) request that succeeds or returns 404.
    When: storage_container_blob_exists is called.
    Then: It returns True on success and False on 404.
    """
    if status_code == 404:
        mocker.patch.object(
            client,
            "storage_container_blob_property_get_request",
            side_effect=DemistoException("Not Found", res=mocker.Mock(status_code=404)),
        )
    else:
        mocker.patch.object(client, "storage_container_blob_property_get_request", return_value=mocker.Mock(status_code=200))

    assert client.storage_container_blob_exists("mock-container-1", "mock-blob-1.txt", "mock_account_name") is expected


def test_storage_container_blob_exists_raises_on_other_errors(mocker, client):
    """
    Given: A blob properties (HEAD) request that fails with a non-404 error, such as 403.
    When: storage_container_blob_exists is called.
    Then: The error is raised instead of being treated as a missing blob.
    """
    mocker.patch.object(
        client,
        "storage_container_blob_property_get_request",
        side_effect=DemistoException("Forbidden", res=mocker.Mock(status_code=403)),
    )

    with pytest.raises(DemistoException, match="Forbidden"):
        client.storage_container_blob_exists("mock-container-1", "mock-blob-1.txt", "mock_account_name")


def test_storage_container_blob_delete_command_success(mocker):
    """
    Given: An Azure client and a request to delete a blob.
    When: storage_container_blob_delete_command is called with valid snake_case args.
    Then: It calls storage_container_blob_delete_request and returns a success message.
    """
    from Azure import storage_container_blob_delete_command

    mock_client = mocker.Mock()

    args = {
        "account_name": "mock_account_name",
        "container_name": "mock-container-1",
        "blob_name": "mock-blob-1.txt",
    }
    result = storage_container_blob_delete_command(mock_client, {}, args)

    mock_client.storage_container_blob_delete_request.assert_called_once_with(
        "mock-container-1", "mock-blob-1.txt", "mock_account_name"
    )
    assert result.readable_output == "Blob mock-blob-1.txt successfully deleted."


def test_storage_container_blob_delete_command_error(mocker):
    """
    Given: An Azure client whose storage_container_blob_delete_request raises a DemistoException.
    When: storage_container_blob_delete_command is called.
    Then: The exception is propagated.
    """
    from Azure import storage_container_blob_delete_command

    mock_client = mocker.Mock()
    mock_client.storage_container_blob_delete_request.side_effect = DemistoException("Blob not found")

    args = {"account_name": "mock_account_name", "container_name": "mock-container-1", "blob_name": "mock-blob-1.txt"}
    with pytest.raises(DemistoException, match="Blob not found"):
        storage_container_blob_delete_command(mock_client, {}, args)


def test_generate_sas_token_command_success(mocker):
    """
    Given: An Azure client and valid SAS args that include the storage account key.
    When: generate_sas_token_command is called.
    Then: It returns CommandResults with a signed SAS URL for the container.
    """
    from Azure import generate_sas_token_command

    mock_client = mocker.Mock()
    args = {
        "account_name": "mock_account_name",
        "container_name": "mock-container-1",
        "expiry_time": "1",
        "signed_resources": "c",
        "signed_permissions": "r",
        "account_key": "bW9ja19hY2NvdW50X2tleQ==",  # base64 of "mock_account_key"
    }

    result = generate_sas_token_command(mock_client, {}, args)

    assert result.outputs_prefix == "Azure.Storage.Container.SAS"
    assert result.outputs["name"] == "mock-container-1"
    assert result.outputs["SASURL"].startswith("https://mock_account_name.blob.core.windows.net/mock-container-1?")
    assert "sig=" in result.outputs["SASURL"]


def test_generate_sas_token_command_ignores_client_secret_param(mocker):
    """
    Given: The integration Client Secret is configured and a different storage account key is passed as an argument.
    When: generate_sas_token_command is called.
    Then: The SAS token is signed with the account_key argument, not with the Client Secret.
    """
    from Azure import generate_sas_token_command

    sign = mocker.patch("Azure.generate_sas_signature", return_value="sig=mock")
    params = {"credentials": {"password": "client-secret-not-a-storage-key"}}
    args = {
        "account_name": "mock_account_name",
        "container_name": "mock-container-1",
        "expiry_time": "1",
        "signed_resources": "c",
        "signed_permissions": "r",
        "account_key": "bW9ja19hY2NvdW50X2tleQ==",
    }

    generate_sas_token_command(mocker.Mock(), params, args)

    assert sign.call_args.args[0] == "bW9ja19hY2NvdW50X2tleQ=="


def test_generate_sas_token_command_invalid_permissions(mocker):
    """
    Given: SAS args with permissions in an invalid order.
    When: generate_sas_token_command is called.
    Then: It raises a DemistoException about invalid permissions.
    """
    from Azure import generate_sas_token_command

    mock_client = mocker.Mock()
    args = {
        "account_name": "mock_account_name",
        "container_name": "mock-container-1",
        "expiry_time": "1",
        "signed_resources": "c",
        "signed_permissions": "wr",  # invalid order
        "account_key": "bW9ja19hY2NvdW50X2tleQ==",
    }

    with pytest.raises(DemistoException, match="Permissions are invalid or in the wrong order"):
        generate_sas_token_command(mock_client, {}, args)


def test_create_vm_command_success(mocker):
    """
    Given:
        - Valid arguments for creating a virtual machine using an os_image.
    When:
        - Calling create_vm_command.
    Then:
        - Ensure the command returns the expected CommandResults object with the created VM details.
    """
    from Azure import create_vm_command

    mocker.patch.object(demisto, "command", return_value="azure-compute-vm-create")
    client = mocker.MagicMock()
    client.create_vm_request.return_value = {
        "name": "Test-VM",
        "location": "westus",
        "properties": {
            "vmId": "vm-id-1",
            "provisioningState": "Creating",
            "storageProfile": {"osDisk": {"diskSizeGB": 30, "osType": "Windows"}},
        },
    }

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "virtual_machine_name": "Test-VM",
        "virtual_machine_location": "westus",
        "nic_name": "nic1",
        "vm_size": "Standard_D1_v2",
        "os_image": "Ubuntu Server 18.04 LTS",
    }

    result = create_vm_command(client, {}, args)

    assert result.outputs_prefix == "Azure.Compute.VirtualMachines"
    assert result.outputs_key_field == "id"
    # The full API response is returned so the context shape matches azure-compute-vm-get/-list.
    assert result.outputs == client.create_vm_request.return_value
    assert result.outputs["properties"]["vmId"] == "vm-id-1"
    assert 'Created Virtual Machine "Test-VM"' in result.readable_output
    assert "Creating" in result.readable_output
    client.create_vm_request.assert_called_once()


def test_create_vm_command_builds_expected_payload(mocker):
    """
    Given:
        - Valid arguments for creating a virtual machine using an os_image.
    When:
        - Calling create_vm_command.
    Then:
        - Ensure the payload sent to the API contains the image attributes resolved from the os_image
          and the fully qualified network interface ID.
    """
    from Azure import create_vm_command

    mocker.patch.object(demisto, "command", return_value="azure-compute-vm-create")
    client = mocker.MagicMock()
    client.create_vm_request.return_value = {"name": "Test-VM", "properties": {}}

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "virtual_machine_name": "Test-VM",
        "virtual_machine_location": "westus",
        "nic_name": "nic1",
        "vm_size": "Standard_D1_v2",
        "os_image": "Ubuntu Server 18.04 LTS",
        "admin_username": "user",
        "admin_password": "pass",
    }

    create_vm_command(client, {}, args)

    payload = client.create_vm_request.call_args[0][3]
    image_reference = payload["properties"]["storageProfile"]["imageReference"]
    assert image_reference == {"sku": "18.04-LTS", "publisher": "Canonical", "version": "latest", "offer": "UbuntuServer"}
    assert payload["properties"]["networkProfile"]["networkInterfaces"][0]["id"] == (
        "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkInterfaces/nic1"
    )
    assert payload["properties"]["osProfile"]["adminUsername"] == "user"


def test_create_vm_command_missing_image_arguments(mocker):
    """
    Given:
        - Arguments that contain neither os_image nor the full group of sku, publisher, version and offer.
    When:
        - Calling create_vm_command.
    Then:
        - Ensure a DemistoException is raised and no API call is made.
    """
    from Azure import create_vm_command

    mocker.patch.object(demisto, "command", return_value="azure-compute-vm-create")
    client = mocker.MagicMock()

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "virtual_machine_name": "Test-VM",
        "virtual_machine_location": "westus",
        "nic_name": "nic1",
        "vm_size": "Standard_D1_v2",
        "sku": "2016-Datacenter",
    }

    with pytest.raises(DemistoException, match="You must enter a value for the 'os_image' argument"):
        create_vm_command(client, {}, args)

    client.create_vm_request.assert_not_called()


def test_create_vm_command_invalid_os_image(mocker):
    """
    Given:
        - An os_image value that is not one of the supported images.
    When:
        - Calling create_vm_command.
    Then:
        - Ensure a DemistoException is raised and no API call is made.
    """
    from Azure import create_vm_command

    mocker.patch.object(demisto, "command", return_value="azure-compute-vm-create")
    client = mocker.MagicMock()

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "virtual_machine_name": "Test-VM",
        "virtual_machine_location": "westus",
        "nic_name": "nic1",
        "vm_size": "Standard_D1_v2",
        "os_image": "Not A Real Image",
    }

    with pytest.raises(DemistoException) as exc_info:
        create_vm_command(client, {}, args)

    assert "Invalid value 'Not A Real Image' entered for the 'os_image' argument" in str(exc_info.value)
    assert "ubuntu server 18.04 lts" in str(exc_info.value)

    client.create_vm_request.assert_not_called()


def test_create_vm_command_with_explicit_image_attributes(mocker):
    """
    Given:
        - Arguments that specify sku, publisher, version and offer instead of os_image.
    When:
        - Calling create_vm_command.
    Then:
        - Ensure the explicit image attributes are used in the payload sent to the API.
    """
    from Azure import create_vm_command

    mocker.patch.object(demisto, "command", return_value="azure-compute-vm-create")
    client = mocker.MagicMock()
    client.create_vm_request.return_value = {"name": "Test-VM", "properties": {}}

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "virtual_machine_name": "Test-VM",
        "virtual_machine_location": "westus",
        "nic_name": "nic1",
        "vm_size": "Standard_D1_v2",
        "sku": "2016-Datacenter",
        "publisher": "MicrosoftWindowsServer",
        "version": "latest",
        "offer": "WindowsServer",
    }

    create_vm_command(client, {}, args)

    image_reference = client.create_vm_request.call_args[0][3]["properties"]["storageProfile"]["imageReference"]
    assert image_reference == {
        "sku": "2016-Datacenter",
        "publisher": "MicrosoftWindowsServer",
        "version": "latest",
        "offer": "WindowsServer",
    }


def test_delete_vm_command_success(mocker):
    """
    Given:
        - Valid arguments for deleting a virtual machine.
    When:
        - Calling delete_vm_command.
    Then:
        - Ensure the command returns a CommandResults object confirming the deletion was initiated.
    """
    from Azure import delete_vm_command

    client = mocker.MagicMock()
    client.delete_vm_request.return_value = mocker.MagicMock(status_code=202)

    args = {"subscription_id": "sub1", "resource_group_name": "rg1", "virtual_machine_name": "test-vm"}

    result = delete_vm_command(client, {}, args)

    assert result.readable_output == '"test-vm" VM Deletion Successfully Initiated'
    client.delete_vm_request.assert_called_once_with("sub1", "rg1", "test-vm")


def test_delete_vm_command_resolves_params(mocker):
    """
    Given:
        - Arguments without subscription_id and resource_group_name, which are configured as instance parameters.
    When:
        - Calling delete_vm_command.
    Then:
        - Ensure the values are resolved from the params and passed to the client.
    """
    from Azure import delete_vm_command

    client = mocker.MagicMock()

    args = {"virtual_machine_name": "test-vm"}
    params = {"subscription_id": "param-sub", "resource_group_name": "param-rg"}

    delete_vm_command(client, params, args)

    client.delete_vm_request.assert_called_once_with("param-sub", "param-rg", "test-vm")


def test_delete_vm_command_error_propagates(mocker):
    """
    Given:
        - A client whose delete_vm_request raises an exception, as happens when the VM does not exist.
    When:
        - Calling delete_vm_command.
    Then:
        - Ensure the exception propagates to the caller and is not swallowed by the command function.
    """
    from Azure import delete_vm_command

    client = mocker.MagicMock()
    client.delete_vm_request.side_effect = DemistoException("Resource not found")

    args = {"subscription_id": "sub1", "resource_group_name": "rg1", "virtual_machine_name": "missing-vm"}

    with pytest.raises(DemistoException, match="Resource not found"):
        delete_vm_command(client, {}, args)


def test_create_network_interface_command_success(mocker):
    """
    Given:
        - Valid arguments for creating a network interface.
    When:
        - Calling create_network_interface_command.
    Then:
        - Ensure the command returns the expected CommandResults object with the created NIC details.
    """
    from Azure import create_network_interface_command

    mocker.patch.object(demisto, "command", return_value="azure-vn-network-interface-create")
    client = mocker.MagicMock()
    client.create_network_interface_request.return_value = {
        "name": "Test-NIC",
        "id": "nic-id-1",
        "location": "westus",
        "properties": {
            "provisioningState": "Succeeded",
            "dnsSettings": {"internalDomainNameSuffix": "example.net"},
            "ipConfigurations": [
                {
                    "name": "ipconfig1",
                    "id": "ipconfig-id-1",
                    "properties": {"privateIPAddress": "10.0.0.4", "subnet": {"id": "subnet-id-1"}},
                }
            ],
        },
    }

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "nic_name": "Test-NIC",
        "nic_location": "westus",
        "vnet_name": "vnet1",
        "subnet_name": "subnet1",
        "ip_config_name": "ipconfig1",
    }

    result = create_network_interface_command(client, {}, args)

    assert result.outputs_prefix == "Azure.VirtualNetworks.NetworkInterfaces"
    assert result.outputs_key_field == "id"
    # The full API response is returned so the context shape matches azure-vn-network-interface-get/-update.
    assert result.outputs == client.create_network_interface_request.return_value
    assert result.outputs["id"] == "nic-id-1"
    assert 'Created Network Interface "Test-NIC"' in result.readable_output
    assert "10.0.0.4" in result.readable_output
    client.create_network_interface_request.assert_called_once()


def test_create_network_interface_command_static_without_ip(mocker):
    """
    Given:
        - A Static address_assignment_method without a private_ip_address value.
    When:
        - Calling create_network_interface_command.
    Then:
        - Ensure a DemistoException is raised and no API call is made.
    """
    from Azure import create_network_interface_command

    mocker.patch.object(demisto, "command", return_value="azure-vn-network-interface-create")
    client = mocker.MagicMock()

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "nic_name": "Test-NIC",
        "nic_location": "westus",
        "vnet_name": "vnet1",
        "subnet_name": "subnet1",
        "ip_config_name": "ipconfig1",
        "address_assignment_method": "Static",
    }

    with pytest.raises(DemistoException, match="private_ip_address"):
        create_network_interface_command(client, {}, args)

    client.create_network_interface_request.assert_not_called()


def test_create_network_interface_command_with_network_security_group(mocker):
    """
    Given:
        - Arguments that include a network_security_group and a Static private IP address.
    When:
        - Calling create_network_interface_command.
    Then:
        - Ensure the payload contains the fully qualified network security group ID, the subnet ID and
          the static private IP address.
    """
    from Azure import create_network_interface_command

    mocker.patch.object(demisto, "command", return_value="azure-vn-network-interface-create")
    client = mocker.MagicMock()
    client.create_network_interface_request.return_value = {"name": "Test-NIC", "properties": {}}

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "nic_name": "Test-NIC",
        "nic_location": "westus",
        "vnet_name": "vnet1",
        "subnet_name": "subnet1",
        "ip_config_name": "ipconfig1",
        "address_assignment_method": "Static",
        "private_ip_address": "10.0.0.5",
        "network_security_group": "nsg1",
    }

    create_network_interface_command(client, {}, args)

    payload = client.create_network_interface_request.call_args[0][3]
    assert payload["properties"]["networkSecurityGroup"]["id"] == (
        "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkSecurityGroups/nsg1"
    )
    ip_config_properties = payload["properties"]["ipConfigurations"][0]["properties"]
    assert ip_config_properties["privateIPAddress"] == "10.0.0.5"
    assert ip_config_properties["privateIPAllocationMethod"] == "Static"
    assert ip_config_properties["subnet"]["id"] == (
        "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/virtualNetworks/vnet1/subnets/subnet1"
    )


def test_create_network_interface_command_omits_empty_security_group(mocker):
    """
    Given:
        - Arguments that do not include a network_security_group.
    When:
        - Calling create_network_interface_command.
    Then:
        - Ensure the empty networkSecurityGroup key is stripped from the payload rather than sent as null.
    """
    from Azure import create_network_interface_command

    mocker.patch.object(demisto, "command", return_value="azure-vn-network-interface-create")
    client = mocker.MagicMock()
    client.create_network_interface_request.return_value = {"name": "Test-NIC", "properties": {}}

    args = {
        "subscription_id": "sub1",
        "resource_group_name": "rg1",
        "nic_name": "Test-NIC",
        "nic_location": "westus",
        "vnet_name": "vnet1",
        "subnet_name": "subnet1",
        "ip_config_name": "ipconfig1",
    }

    create_network_interface_command(client, {}, args)

    payload = client.create_network_interface_request.call_args[0][3]
    assert "networkSecurityGroup" not in payload["properties"]


# --- Azure Resource Graph (migrated from the AzureResourceGraph pack) ---


def test_resource_graph_operations_list_command_success(mocker):
    """
    Given: An Azure client mock returning a list of Resource Graph operations.
    When: resource_graph_operations_list_command is called.
    Then: It returns CommandResults with every operation returned by the API, since the API does not support paging.
    """
    from Azure import resource_graph_operations_list_command

    operations_data = util_load_json("test_data/resource_graph_list_operations_response.json")
    mock_client = mocker.Mock()
    mock_client.resource_graph_list_operations.return_value = operations_data

    result = resource_graph_operations_list_command(mock_client, {}, {})

    assert result.outputs_prefix == "Azure.ResourceGraph.Operations"
    assert len(result.outputs) == len(operations_data["value"])
    assert result.outputs[0]["Name"] == "Microsoft.ResourceGraph/operations/read"


def test_resource_graph_operations_list_command_no_results(mocker):
    """
    Given: An Azure client mock returning an empty operations list.
    When: resource_graph_operations_list_command is called.
    Then: It returns CommandResults with a "no operations found" readable output and no context.
    """
    from Azure import resource_graph_operations_list_command

    mock_client = mocker.Mock()
    mock_client.resource_graph_list_operations.return_value = {"value": []}

    result = resource_graph_operations_list_command(mock_client, {}, {})

    assert result.outputs is None
    assert result.readable_output == "No Azure Resource Graph operations were found."


@pytest.mark.parametrize(
    "page_size, page_number, expected_error_message",
    [
        (None, 2, 'Please enter a value for "page_size" when using "page".'),
        (2, None, 'Please enter a value for "page" when using "page_size".'),
        (2, 0, 'The "page" argument must be a positive integer.'),
        (1001, 1, "The acceptable values of the argument limit are 1 to 1000"),
    ],
)
def test_resource_graph_query_resources_command_validation_error(mocker, page_size, page_number, expected_error_message):
    """
    Given: Invalid paging arguments (page without page_size, page_size without page, a non-positive page,
        or a page_size above 1000).
    When: resource_graph_query_resources_command is called.
    Then: A DemistoException is raised with the expected validation message and the API is not called.
    """
    from Azure import resource_graph_query_resources_command

    mock_client = mocker.Mock()
    args = {"query": "Resources | limit 1", "page": page_number, "page_size": page_size}

    with pytest.raises(DemistoException, match=re.escape(expected_error_message)):
        resource_graph_query_resources_command(mock_client, {}, args)
    mock_client.resource_graph_query_resources.assert_not_called()


QUERY_RESULTS_PATH = "Azure.ResourceGraph.Query(val.id && val.id == obj.id)"
QUERY_NEXT_TOKEN_PATH = "Azure.ResourceGraph(true)"


def test_resource_graph_query_resources_command_success(mocker):
    """
    Given: An Azure client mock returning resources from a Resource Graph query.
    When: resource_graph_query_resources_command is called with a query and a limit.
    Then: The limit is sent to the API as $top and the returned resources are output keyed by id.
    """
    from Azure import resource_graph_query_resources_command

    query_data = util_load_json("test_data/resource_graph_query_response.json")
    mock_client = mocker.Mock()
    mock_client.resource_graph_query_resources.return_value = query_data

    args = {"query": "Resources | project id, name, type, location, tags", "limit": 10}
    result = resource_graph_query_resources_command(mock_client, {}, args)

    assert mock_client.resource_graph_query_resources.call_args[1]["paging_options"] == {"$top": 10}
    query_results = result.outputs[QUERY_RESULTS_PATH]
    assert len(query_results) == len(query_data["data"])
    assert query_results[0]["name"] == "test-ssh-nsg"


def test_resource_graph_query_resources_command_paging(mocker):
    """
    Given: An Azure client mock returning a page of resources from a Resource Graph query.
    When: resource_graph_query_resources_command is called with page and page_size arguments.
    Then: It returns CommandResults with the resources for the requested page.
    """
    from Azure import resource_graph_query_resources_command

    query_data = util_load_json("test_data/resource_graph_query_paging_response.json")
    mock_client = mocker.Mock()
    mock_client.resource_graph_query_resources.return_value = query_data

    args = {"query": "Resources | project id, name, type, location, tags", "page": 2, "page_size": 3}
    result = resource_graph_query_resources_command(mock_client, {}, args)

    assert mock_client.resource_graph_query_resources.call_args[1]["paging_options"] == {"$skip": 3, "$top": 3}

    query_results = result.outputs[QUERY_RESULTS_PATH]
    assert len(query_results) == 3
    assert query_results[0]["name"] == "test-ssh-nsg-2"


def test_resource_graph_query_resources_command_no_results(mocker):
    """
    Given: An Azure client mock returning no data for a Resource Graph query.
    When: resource_graph_query_resources_command is called.
    Then: It returns CommandResults with a "no resources found" readable output and clears the stale QueryNextToken.
    """
    from Azure import resource_graph_query_resources_command

    mock_client = mocker.Mock()
    mock_client.resource_graph_query_resources.return_value = {"data": [], "totalRecords": 0}

    result = resource_graph_query_resources_command(mock_client, {}, {"query": "Resources | limit 1"})

    assert result.outputs == {QUERY_NEXT_TOKEN_PATH: {"QueryNextToken": None}}
    assert result.readable_output == "No resources were found for the given query."


def test_resource_graph_query_resources_command_empty_page_with_next_token(mocker):
    """
    Given: An Azure client mock returning an empty page that still carries a $skipToken.
    When: resource_graph_query_resources_command is called with page and page_size arguments.
    Then: The live token is surfaced as QueryNextToken and the readable output says more pages are available.
    """
    from Azure import resource_graph_query_resources_command

    mock_client = mocker.Mock()
    mock_client.resource_graph_query_resources.return_value = {"data": [], "totalRecords": 6, "$skipToken": "next-page-token"}

    args = {"query": "Resources | limit 1", "page": 2, "page_size": 3}
    result = resource_graph_query_resources_command(mock_client, {}, args)

    assert result.outputs == {QUERY_NEXT_TOKEN_PATH: {"QueryNextToken": "next-page-token"}}
    assert "More pages are available" in result.readable_output


def test_resource_graph_query_resources_command_surfaces_next_token(mocker):
    """
    Given: An Azure client mock returning a page of resources along with a $skipToken.
    When: resource_graph_query_resources_command is called with page and page_size arguments.
    Then: The $skipToken is surfaced as QueryNextToken in the context and in the readable output.
    """
    from Azure import resource_graph_query_resources_command

    mock_client = mocker.Mock()
    mock_client.resource_graph_query_resources.return_value = {
        "data": [{"id": "/sub/1", "name": "res-1", "type": "t", "location": "eastus"}],
        "totalRecords": 100,
        "$skipToken": "next-page-token",
    }

    args = {"query": "Resources | project id, name", "page": 1, "page_size": 1}
    result = resource_graph_query_resources_command(mock_client, {}, args)

    assert result.outputs[QUERY_NEXT_TOKEN_PATH]["QueryNextToken"] == "next-page-token"
    assert "next_token=next-page-token" in result.readable_output


def test_resource_graph_query_resources_command_accepts_next_token(mocker):
    """
    Given: A next_token argument to continue a previous Resource Graph query.
    When: resource_graph_query_resources_command is called with next_token.
    Then: The token is passed to the client as the $skipToken paging option along with the default $top.
    """
    from Azure import resource_graph_query_resources_command

    mock_client = mocker.Mock()
    mock_client.resource_graph_query_resources.return_value = {"data": [], "totalRecords": 0}

    resource_graph_query_resources_command(mock_client, {}, {"query": "Resources | limit 1", "next_token": "prev-token"})

    call_kwargs = mock_client.resource_graph_query_resources.call_args[1]
    assert call_kwargs["paging_options"] == {"$top": 50, "$skipToken": "prev-token"}


@pytest.mark.parametrize(
    "subscriptions, management_groups, expected_body",
    [
        ([], [], {"query": "Resources", "options": {"$top": 5}}),
        (
            ["mock-subscription-id"],
            ["mock-management-group"],
            {
                "query": "Resources",
                "options": {"$top": 5},
                "subscriptions": ["mock-subscription-id"],
                "managementGroups": ["mock-management-group"],
            },
        ),
    ],
)
def test_resource_graph_query_resources_client_request_body(mocker, client, subscriptions, management_groups, expected_body):
    """
    Given: An Azure client and a query with or without subscriptions and management groups.
    When: resource_graph_query_resources is called.
    Then: Empty scopes are omitted from the request body and the latest API version is sent.
    """
    mock_http = mocker.patch.object(client, "http_request", return_value={"data": []})

    client.resource_graph_query_resources(
        query="Resources", paging_options={"$top": 5}, subscriptions=subscriptions, management_groups=management_groups
    )

    call_kwargs = mock_http.call_args[1]
    assert call_kwargs["json_data"] == expected_body
    assert call_kwargs["params"] == {"api-version": "2024-04-01"}


def test_virtual_networks_list_command(mocker):
    """
    Given: An Azure client mock and the list_virtual_networks_response.json file.
    When: virtual_networks_list_command is called.
    Then:
          1. It should return all the virtual networks from the response.
          2. The results should contain expected fields such as name, id and location.
          3. The etag field should be cleaned up (first 3 chars and last char removed).
    """
    from Azure import virtual_networks_list_command

    mock_response = util_load_json("test_data/list_virtual_networks_response.json")

    mock_client = mocker.Mock()
    mock_client.list_virtual_networks_request.return_value = mock_response

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}

    result: CommandResults = virtual_networks_list_command(mock_client, params, {})

    vnets = result.outputs["Azure.VirtualNetworks.VirtualNetworks(val.id && val.id == obj.id)"]
    assert len(vnets) == 2
    assert [item["name"] for item in vnets] == ["vnet1", "vnet2"]

    first = vnets[0]
    assert first["id"] == "/subscriptions/subid/resourceGroups/rg1/providers/Microsoft.Network/virtualNetworks/vnet1"
    assert first["location"] == "westus"
    assert first["properties"]["addressSpace"]["addressPrefixes"] == ["10.0.0.0/8"]
    assert all(item["etag"] == "etag" for item in vnets)
    assert result.outputs["Azure.VirtualNetworks(true)"] == {"VirtualNetworksNextToken": None}
    assert "Virtual Networks List" in result.readable_output

    mock_client.list_virtual_networks_request.assert_called_once_with(
        subscription_id="subid", resource_group_name="rg1", next_token=""
    )


def test_virtual_networks_list_command_with_next_token(mocker):
    """
    Given: An Azure client mock returning a page with a nextLink, and a next_token argument.
    When: virtual_networks_list_command is called.
    Then:
          1. The next_token argument should be passed to the client.
          2. The nextLink of the response should be returned as VirtualNetworksNextToken.
    """
    from Azure import virtual_networks_list_command

    next_link = "https://management.azure.com/subscriptions/subid/providers/Microsoft.Network/virtualNetworks?page=3"
    mock_client = mocker.Mock()
    mock_client.list_virtual_networks_request.return_value = {
        "value": [{"name": "vnet3", "id": "vnet3-id", "etag": 'W/"etag"'}],
        "nextLink": next_link,
    }

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}
    result: CommandResults = virtual_networks_list_command(mock_client, params, {"next_token": "page2"})

    assert result.outputs["Azure.VirtualNetworks(true)"] == {"VirtualNetworksNextToken": next_link}
    mock_client.list_virtual_networks_request.assert_called_once_with(
        subscription_id="subid", resource_group_name="rg1", next_token="page2"
    )


def test_virtual_networks_list_command_empty_response(mocker):
    """
    Given: An Azure client mock returning a response with no virtual networks.
    When: virtual_networks_list_command is called.
    Then: It should return a human readable message without outputs.
    """
    from Azure import virtual_networks_list_command

    mock_client = mocker.Mock()
    mock_client.list_virtual_networks_request.return_value = {"value": []}

    params = {"subscription_id": "subid", "resource_group_name": "rg1"}
    result: CommandResults = virtual_networks_list_command(mock_client, params, {})

    assert result.outputs is None
    assert result.readable_output == "No virtual networks were found in resource group 'rg1'."


def test_list_virtual_networks_request_url_and_api_version(mocker, client):
    """
    Given: An AzureClient.
    When: list_virtual_networks_request is called.
    Then: It should call the virtual networks endpoint with the virtual networks API version.
    """
    from Azure import VIRTUAL_NETWORKS_API_VERSION

    mock_http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    client.list_virtual_networks_request(subscription_id="subid", resource_group_name="rg1")

    call_kwargs = mock_http_request.call_args[1]
    assert call_kwargs["method"] == "GET"
    assert call_kwargs["full_url"].endswith("subid/resourceGroups/rg1/providers/Microsoft.Network/virtualNetworks")
    assert call_kwargs["params"] == {"api-version": VIRTUAL_NETWORKS_API_VERSION}


def test_list_virtual_networks_request_with_next_token(mocker, client):
    """
    Given: An AzureClient and a valid next_token.
    When: list_virtual_networks_request is called.
    Then: It should call the next_token URL as is, without injecting the api-version parameter.
    """
    mock_http_request = mocker.patch.object(client, "http_request", return_value={"value": []})
    next_link = "https://management.azure.com/subscriptions/subid/providers/Microsoft.Network/virtualNetworks?page=2"

    client.list_virtual_networks_request(subscription_id="subid", resource_group_name="rg1", next_token=next_link)

    call_kwargs = mock_http_request.call_args[1]
    assert call_kwargs["full_url"] == next_link
    assert call_kwargs["params"] == {}


def test_list_virtual_networks_request_invalid_next_token(mocker, client):
    """
    Given: An AzureClient and a next_token pointing to an unexpected host.
    When: list_virtual_networks_request is called.
    Then: It should raise a DemistoException without sending the request.
    """
    mock_http_request = mocker.patch.object(client, "http_request")

    with pytest.raises(DemistoException, match="Invalid next_token"):
        client.list_virtual_networks_request(
            subscription_id="subid", resource_group_name="rg1", next_token="https://evil.example.com/page2"
        )

    mock_http_request.assert_not_called()


def test_list_virtual_networks_request_error(mocker, client):
    """
    Given: An AzureClient whose http_request raises a permission error.
    When: list_virtual_networks_request is called.
    Then: It should delegate the error to handle_azure_error with the matching api_function_name.
    """
    mocker.patch.object(client, "http_request", side_effect=Exception("403 Forbidden"))
    mock_handle_error = mocker.patch.object(client, "handle_azure_error")

    client.list_virtual_networks_request(subscription_id="subid", resource_group_name="rg1")

    mock_handle_error.assert_called_once()
    call_kwargs = mock_handle_error.call_args[1]
    assert call_kwargs["api_function_name"] == "list_virtual_networks_request"
    assert call_kwargs["resource_type"] == "Virtual Network"
    assert call_kwargs["subscription_id"] == "subid"


def test_subscriptions_list_command_is_registered():
    """
    Given: The azure-rm-subscriptions-list command.
    When: Looking it up in the AzureIntegration registry, in COMMANDS_MAPPING and in REQUIRED_ROLE_PERMISSIONS.
    Then: It is registered on AzureIntegration as a non-polling handler, is no longer in COMMANDS_MAPPING,
          and its permission was added to REQUIRED_ROLE_PERMISSIONS by register.
    """
    from Azure import COMMANDS_MAPPING, REQUIRED_ROLE_PERMISSIONS, AzureIntegration, subscriptions_list_command

    assert AzureIntegration._registry["azure-rm-subscriptions-list"] == (subscriptions_list_command, False)
    assert "azure-rm-subscriptions-list" not in COMMANDS_MAPPING
    assert "Microsoft.Resources/subscriptions/read" in REQUIRED_ROLE_PERMISSIONS


def test_list_tables_command_is_registered_as_storage_command():
    """
    Given: The azure-storage-tables-list command (a storage data-plane command).
    When: Looking it up in the AzureIntegration registry, in COMMANDS_MAPPING and in the permission and storage lists.
    Then: It is registered as a non-polling handler, is no longer in COMMANDS_MAPPING, its permission was added to
          REQUIRED_ROLE_PERMISSIONS, and it gets the storage scope (added to STORAGE_SPECIAL_COMMANDS by storage=True).
    """
    from Azure import (
        COMMANDS_MAPPING,
        REQUIRED_ROLE_PERMISSIONS,
        STORAGE_SPECIAL_COMMANDS,
        AzureIntegration,
        list_tables_command,
    )

    assert AzureIntegration._registry["azure-storage-tables-list"] == (list_tables_command, False)
    assert "azure-storage-tables-list" not in COMMANDS_MAPPING
    assert "Microsoft.Storage/storageAccounts/tableServices/tables/read" in REQUIRED_ROLE_PERMISSIONS
    assert "azure-storage-tables-list" in STORAGE_SPECIAL_COMMANDS
    assert AzureIntegration.is_storage_command("azure-storage-tables-list") is True


def test_subscriptions_list_command(mocker):
    """
    Given: An Azure client mock and the list_subscriptions_response.json file.
    When: subscriptions_list_command is called.
    Then:
          1. It should return all the subscriptions from the response.
          2. The results should contain expected fields such as subscriptionId and displayName.
    """
    from Azure import subscriptions_list_command

    mock_response = util_load_json("test_data/list_subscriptions_response.json")

    mock_client = mocker.Mock()
    mock_client.list_subscriptions_request.return_value = mock_response

    result: CommandResults = subscriptions_list_command(mock_client, {})

    subscriptions = result.outputs["Azure.ResourceManagement.Subscriptions(val.id && val.id == obj.id)"]
    assert len(subscriptions) == 2

    first = subscriptions[0]
    assert first["subscriptionId"] == "11111111-1111-1111-1111-111111111111"
    assert first["displayName"] == "Test Subscription 1"
    assert first["state"] == "Enabled"
    assert result.outputs["Azure.ResourceManagement(true)"] == {"SubscriptionsNextToken": None}
    assert "Subscriptions List" in result.readable_output

    mock_client.list_subscriptions_request.assert_called_once_with(next_token="")


def test_subscriptions_list_command_with_next_token(mocker):
    """
    Given: An Azure client mock returning a page with a nextLink, and a next_token argument.
    When: subscriptions_list_command is called.
    Then:
          1. The next_token argument should be passed to the client.
          2. The nextLink of the response should be returned as SubscriptionsNextToken.
    """
    from Azure import subscriptions_list_command

    next_link = "https://management.azure.com/subscriptions?api-version=2022-12-01&$skiptoken=abc"
    mock_client = mocker.Mock()
    mock_client.list_subscriptions_request.return_value = {
        "value": [{"id": "/subscriptions/sub3", "subscriptionId": "sub3"}],
        "nextLink": next_link,
    }

    result: CommandResults = subscriptions_list_command(mock_client, {"next_token": "page2"})

    assert result.outputs["Azure.ResourceManagement(true)"] == {"SubscriptionsNextToken": next_link}
    mock_client.list_subscriptions_request.assert_called_once_with(next_token="page2")


def test_subscriptions_list_command_empty_response(mocker):
    """
    Given: An Azure client mock returning a response with no subscriptions.
    When: subscriptions_list_command is called.
    Then: It should return a human readable message without outputs.
    """
    from Azure import subscriptions_list_command

    mock_client = mocker.Mock()
    mock_client.list_subscriptions_request.return_value = {"value": []}

    result: CommandResults = subscriptions_list_command(mock_client, {})

    assert result.outputs is None
    assert result.readable_output == "No subscriptions were found."


def test_list_subscriptions_request_url_is_tenant_level(mocker, client):
    """
    Given: An AzureClient.
    When: list_subscriptions_request is called.
    Then: It should call the tenant-level subscriptions endpoint with no subscription ID path segment,
          using the subscriptions API version.
    """
    from Azure import SUBSCRIPTIONS_API_VERSION

    mock_http_request = mocker.patch.object(client, "http_request", return_value={"value": []})

    client.list_subscriptions_request()

    call_kwargs = mock_http_request.call_args[1]
    assert call_kwargs["method"] == "GET"
    assert call_kwargs["full_url"] == "https://management.azure.com/subscriptions"
    assert call_kwargs["params"] == {"api-version": SUBSCRIPTIONS_API_VERSION}


def test_list_subscriptions_request_with_next_token(mocker, client):
    """
    Given: An AzureClient and a valid next_token.
    When: list_subscriptions_request is called.
    Then: It should call the next_token URL as is, without injecting the api-version parameter.
    """
    mock_http_request = mocker.patch.object(client, "http_request", return_value={"value": []})
    next_link = "https://management.azure.com/subscriptions?api-version=2022-12-01&$skiptoken=abc"

    client.list_subscriptions_request(next_token=next_link)

    call_kwargs = mock_http_request.call_args[1]
    assert call_kwargs["full_url"] == next_link
    assert call_kwargs["params"] == {}


def test_list_subscriptions_request_invalid_next_token(mocker, client):
    """
    Given: An AzureClient and a next_token pointing to an unexpected host.
    When: list_subscriptions_request is called.
    Then: It should raise a DemistoException without sending the request.
    """
    mock_http_request = mocker.patch.object(client, "http_request")

    with pytest.raises(DemistoException, match="Invalid next_token"):
        client.list_subscriptions_request(next_token="https://evil.example.com/subscriptions")

    mock_http_request.assert_not_called()


def test_list_subscriptions_request_error(mocker, client):
    """
    Given: An AzureClient whose http_request raises a permission error.
    When: list_subscriptions_request is called.
    Then: It should delegate the error to handle_azure_error with the matching api_function_name.
    """
    mocker.patch.object(client, "http_request", side_effect=Exception("403 Forbidden"))
    mock_handle_error = mocker.patch.object(client, "handle_azure_error")

    client.list_subscriptions_request()

    mock_handle_error.assert_called_once()
    call_kwargs = mock_handle_error.call_args[1]
    assert call_kwargs["api_function_name"] == "list_subscriptions_request"
    assert call_kwargs["resource_type"] == "Subscription"
    assert call_kwargs["subscription_id"] is None
