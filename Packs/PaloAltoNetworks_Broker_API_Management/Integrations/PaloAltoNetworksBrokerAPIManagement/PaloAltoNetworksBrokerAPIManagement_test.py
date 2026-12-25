import base64
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest

import demistomock as demisto
from CommonServerPython import CommandResults, DemistoException, EntryType
from ContentClientApiModule import ContentClientAuthenticationError, ContentClientError
from PaloAltoNetworksBrokerAPIManagement import (
    APPLIANCE_COMMANDS,
    TENANT_COMMANDS,
    ApplianceClient,
    BrokerParams,
    TenantClient,
    action_status_get_command,
    applet_activate_command,
    applet_deactivate_command,
    applet_get_command,
    applet_replicate_command,
    applet_update_command,
    appliance_log_bundle_download_command,
    build_appliance_proxy_body,
    build_broker_update_fields,
    build_bulk_results,
    broker_settings_from_record,
    build_interface_body,
    extract_error_message,
    fields_to_reenter,
    file_name_from_response,
    initial_password_reset_command,
    install_image_get_command,
    internal_subnet_update_command,
    log_bundle_download_command,
    log_bundle_generate_command,
    log_bundle_status_get_command,
    main,
    load_backup,
    mark_errors_if_all_failed,
    network_interface_update_command,
    network_mapper_scan_run_command,
    normalize_broker_address,
    ntp_update_command,
    parse_applet_config,
    proxy_update_command,
    read_war_room_file,
    register_command,
    registration_token_create_command,
    resolve_admin_password,
    resolve_sign_in,
    resolve_text_input,
    run_for_each,
    ssl_certificate_update_command,
    test_module as run_test_module,
    token_create_command,
    trusted_ca_update_command,
    validate_port,
    vm_backup_command,
    vm_delete_command,
    vm_list_command,
    vm_reboot_command,
    vm_restore_command,
    vm_shutdown_command,
    vm_update_command,
    vm_upgrade_command,
    wef_certificate_download_command,
)

MODULE = "PaloAltoNetworksBrokerAPIManagement"
TEST_DATA = Path(__file__).parent / "test_data"
RAW_PARAMS = {
    "url": "https://api-example.example.com/",
    "credentials": {"identifier": "example-key-id", "password": "example-key"},
    "broker_admin_password": {"password": "example-admin-password"},
    "insecure": True,
    "proxy": False,
}


def load_fixture(name: str) -> dict[str, Any]:
    """Load a mocked API response from test_data."""
    return json.loads((TEST_DATA / f"{name}.json").read_text(encoding="utf-8"))


def error_with_body(body: dict[str, Any]) -> ContentClientError:
    """A client error whose response returns the given JSON body."""
    response = MagicMock()
    response.json.return_value = body
    return ContentClientError("Request failed", response=response)


def binary_response(content: bytes, file_name: str | None) -> MagicMock:
    """A raw response with binary content and an optional Content-Disposition file name."""
    response = MagicMock()
    response.content = content
    response.headers = {"Content-Disposition": f'attachment; filename="{file_name}"'} if file_name else {}
    return response


@pytest.fixture
def tenant_client() -> TenantClient:
    return TenantClient(
        base_url="https://api-example.example.com", api_key="example-key", api_key_id="example-key-id", verify=False, proxy=False
    )


@pytest.fixture
def params() -> BrokerParams:
    return BrokerParams(**RAW_PARAMS)


@pytest.fixture
def mock_file_result(mocker):
    return mocker.patch(f"{MODULE}.fileResult", side_effect=lambda name, data: {"File": name, "Contents": data})


# region Clients


@pytest.mark.parametrize(
    "method_name, call_args, expected",
    [
        (
            "list_brokers",
            ({"id": ["A1B2C3D4"]},),
            {"method": "GET", "url_suffix": "/public_api/v1/brokers/", "json_data": {"request_data": {"id": ["A1B2C3D4"]}}},
        ),
        ("list_brokers", ({},), {"method": "GET", "url_suffix": "/public_api/v1/brokers/", "json_data": {}}),
        (
            "edit_broker",
            ("A1B2C3D4", {"name": "new"}),
            {"method": "POST", "url_suffix": "/public_api/v1/brokers/A1B2C3D4/", "json_data": {"request_data": {"name": "new"}}},
        ),
        ("remove_broker", ("A1B2C3D4",), {"method": "POST", "url_suffix": "/public_api/v1/brokers/A1B2C3D4/delete/"}),
        ("reboot_broker", ("A1B2C3D4",), {"method": "POST", "url_suffix": "/public_api/v1/brokers/A1B2C3D4/reboot/"}),
        ("shutdown_broker", ("A1B2C3D4",), {"method": "POST", "url_suffix": "/public_api/v1/brokers/A1B2C3D4/shutdown/"}),
        ("upgrade_broker", ("A1B2C3D4",), {"method": "POST", "url_suffix": "/public_api/v1/brokers/A1B2C3D4/upgrade/"}),
        ("generate_registration_token", (), {"method": "POST", "url_suffix": "/public_api/v1/brokers/registration_token/"}),
        ("get_action_status", ("act_1",), {"method": "GET", "url_suffix": "/public_api/v1/brokers/action_status/act_1/"}),
        (
            "get_install_image",
            ("OVA",),
            {"method": "GET", "url_suffix": "/public_api/v1/brokers/images/", "json_data": {"request_data": {"type": "OVA"}}},
        ),
        (
            "generate_log_bundle",
            ("A1B2C3D4",),
            {"method": "POST", "url_suffix": "/public_api/v1/brokers/A1B2C3D4/logs/generate/"},
        ),
        ("get_log_bundle_status", ("A1B2C3D4",), {"method": "GET", "url_suffix": "/public_api/v1/brokers/A1B2C3D4/logs/status/"}),
        (
            "download_log_bundle",
            ("A1B2C3D4",),
            {"method": "GET", "url_suffix": "/public_api/v1/brokers/A1B2C3D4/logs/download/", "resp_type": "response"},
        ),
        ("get_applet", ("A1B2C3D4", "wec"), {"method": "GET", "url_suffix": "/public_api/v1/brokers/A1B2C3D4/applets/wec/"}),
        (
            "edit_applet",
            ("A1B2C3D4", "syslog", {"request_data": {}}),
            {
                "method": "POST",
                "url_suffix": "/public_api/v1/brokers/A1B2C3D4/applets/syslog/config/",
                "json_data": {"request_data": {}},
            },
        ),
        (
            "activate_applet",
            ("A1B2C3D4", "syslog", {"request_data": {}}),
            {
                "method": "POST",
                "url_suffix": "/public_api/v1/brokers/A1B2C3D4/applets/syslog/activate/",
                "json_data": {"request_data": {}},
            },
        ),
        (
            "deactivate_applet",
            ("A1B2C3D4", "syslog", False),
            {
                "method": "POST",
                "url_suffix": "/public_api/v1/brokers/A1B2C3D4/applets/syslog/deactivate/",
                "json_data": {"save_config": False},
            },
        ),
        (
            "download_wef_cert",
            ("A1B2C3D4", "pass!"),
            {
                "method": "POST",
                "url_suffix": "/public_api/v1/brokers/A1B2C3D4/applets/wec/wef_cert/",
                "json_data": {"request_data": {"password": "pass!"}},
                "resp_type": "response",
            },
        ),
        (
            "network_mapper_scan_now",
            ("A1B2C3D4",),
            {"method": "POST", "url_suffix": "/public_api/v1/brokers/A1B2C3D4/applets/network_mapper/scan_now/"},
        ),
    ],
)
def test_tenant_client_requests(mocker, tenant_client, method_name, call_args, expected):
    """
    Given: a tenant client method and its arguments.
    When: the method is called.
    Then: the documented endpoint is requested with the documented body.
    """
    http_request = mocker.patch.object(tenant_client, "_http_request", return_value={})
    getattr(tenant_client, method_name)(*call_args)
    http_request.assert_called_once_with(**expected)


def test_tenant_client_headers(tenant_client):
    """
    Given: a tenant API key and key ID.
    When: the tenant client is created.
    Then: the key goes in Authorization (no Bearer prefix) and the key ID in x-xdr-auth-id.
    """
    assert tenant_client._headers["Authorization"] == "example-key"
    assert tenant_client._headers["x-xdr-auth-id"] == "example-key-id"


@pytest.mark.parametrize(
    "method_name, call_args, expected",
    [
        (
            "register",
            ("tok", True, False),
            {
                "method": "POST",
                "url_suffix": "/public_api/v1/register",
                "json_data": {"token": "tok", "enforced": True, "keep_persistence": False},
            },
        ),
        ("issue_log_bundle", (), {"method": "POST", "url_suffix": "/public_api/v1/logs", "resp_type": "response"}),
        (
            "set_network_interface",
            ({"name": "eth1"},),
            {"method": "POST", "url_suffix": "/public_api/v1/network/interface", "json_data": {"name": "eth1"}},
        ),
        (
            "set_internal_subnet",
            ("192.0.2.0/24",),
            {
                "method": "POST",
                "url_suffix": "/public_api/v1/network/internal_subnet",
                "json_data": {"docker_subnet": "192.0.2.0/24"},
            },
        ),
        (
            "set_proxy",
            ({"proxy_type": ""},),
            {"method": "POST", "url_suffix": "/public_api/v1/network/proxy", "json_data": {"proxy_type": ""}},
        ),
        (
            "set_ntp",
            (["pool.ntp.org"],),
            {"method": "POST", "url_suffix": "/public_api/v1/network/ntp", "json_data": {"ntp": ["pool.ntp.org"]}},
        ),
        (
            "set_ssl_certificate",
            ({"ssl_cert": "a"},),
            {"method": "POST", "url_suffix": "/public_api/v1/network/ssl_certificate", "json_data": {"ssl_cert": "a"}},
        ),
        (
            "set_trusted_ca",
            ("YQ==",),
            {"method": "POST", "url_suffix": "/public_api/v1/network/trusted_ca", "json_data": {"file": "YQ=="}},
        ),
    ],
)
def test_appliance_client_bearer_requests(mocker, method_name, call_args, expected):
    """
    Given: an appliance client that obtained a token.
    When: an appliance endpoint method is called.
    Then: the documented endpoint is requested with the Bearer token.
    """
    client = ApplianceClient("broker.example.com", verify=False, proxy=False)
    http_request = mocker.patch.object(client, "_http_request", return_value=load_fixture("appliance_token"))
    client.authenticate("example-admin-password")
    http_request.reset_mock()

    getattr(client, method_name)(*call_args)

    http_request.assert_called_once_with(headers={"Authorization": "Bearer example-short-lived-token"}, **expected)


@pytest.mark.parametrize(
    "broker_address, expected",
    [
        ("broker.example.com", "https://broker.example.com"),
        ("https://broker.example.com:4443", "https://broker.example.com:4443"),
        ("HTTPS://broker.example.com/", "HTTPS://broker.example.com"),
        ("http://broker.example.com/", "http://broker.example.com"),
        (" broker.example.com:4443/ ", "https://broker.example.com:4443"),
    ],
)
def test_appliance_client_normalizes_broker_address(broker_address, expected):
    """
    Given: a broker address with or without a scheme, port, or trailing slash.
    When: an appliance client is created.
    Then: the address is used as given, with https:// added only when there is no scheme.
    """
    assert normalize_broker_address(broker_address) == expected
    assert ApplianceClient(broker_address, verify=False, proxy=False)._base_url == expected


def test_appliance_client_bootstrap_requests(mocker):
    """
    Given: an appliance client.
    When: the password reset and token endpoints are called.
    Then: they send the password in the body and no Bearer header, to the broker address.
    """
    client = ApplianceClient("broker.example.com", verify=False, proxy=False)
    http_request = mocker.patch.object(client, "_http_request", return_value={})

    client.reset_initial_password("factory", "new")
    client.generate_token("admin")

    assert client._base_url == "https://broker.example.com"
    http_request.assert_any_call(
        method="POST",
        url_suffix="/public_api/v1/auth/reset-initial-password",
        json_data={"current_password": "factory", "new_password": "new"},
    )
    http_request.assert_any_call(method="POST", url_suffix="/public_api/v1/auth/token", json_data={"password": "admin"})


def test_appliance_client_requires_token():
    """
    Given: an appliance client that did not authenticate.
    When: a Bearer endpoint is called.
    Then: a clear error is raised.
    """
    client = ApplianceClient("broker.example.com", verify=False, proxy=False)
    with pytest.raises(DemistoException, match="access token was not obtained"):
        client.set_ntp(["pool.ntp.org"])


def test_appliance_client_authenticate_without_token(mocker):
    """
    Given: a token response without api_key.
    When: authenticate is called.
    Then: a clear error is raised.
    """
    client = ApplianceClient("broker.example.com", verify=False, proxy=False)
    mocker.patch.object(client, "generate_token", return_value={"reply": None})
    with pytest.raises(DemistoException, match="did not return an access token"):
        client.authenticate("admin")


# endregion

# region Helpers


@pytest.mark.parametrize(
    "error, expected",
    [
        (error_with_body(load_fixture("tenant_error")), "Broker not found"),
        (error_with_body(load_fixture("appliance_error")), "Authentication failed."),
        (ValueError("plain failure"), "plain failure"),
    ],
)
def test_extract_error_message(error, expected):
    """
    Given: a tenant error, an appliance error, or a plain exception.
    When: the error message is extracted.
    Then: the API's message is returned, or the exception text.
    """
    assert extract_error_message(error) == expected


def test_run_for_each_keeps_going_after_failure():
    """
    Given: two items where the first fails.
    When: run_for_each runs the operation on both.
    Then: the failure is recorded in its row and the second item still runs.
    """

    def operation(item: str) -> dict[str, Any]:
        if item == "bad":
            raise error_with_body(load_fixture("tenant_error"))
        return {"Result": "ok"}

    rows = run_for_each(["bad", "good"], operation, "Device ID")

    assert rows == [{"Device ID": "bad", "Error": "Broker not found"}, {"Device ID": "good", "Result": "ok"}]


def test_tenant_client_failures_do_not_open_circuit(mocker, tenant_client, capfd):
    """
    Given: a bulk reboot where the first six device IDs fail with a 404.
    When: the command runs with the shared tenant client.
    Then: the seventh device is still requested and rebooted (the circuit breaker does not open after 5 failures).
    """
    not_found = httpx.Response(404, json=load_fixture("tenant_error"), request=httpx.Request("POST", "https://example.com"))
    good = httpx.Response(200, json=load_fixture("broker_action"), request=httpx.Request("POST", "https://example.com"))
    send = mocker.patch.object(httpx.AsyncClient, "send", side_effect=[not_found] * 6 + [good])

    with capfd.disabled():  # ContentClient logs each 404 to stdout.
        result = vm_reboot_command(tenant_client, {"device_ids": "b1,b2,b3,b4,b5,b6,good"})

    assert send.call_count == 7
    assert result.outputs == [{"device_id": "good", "action_id": "e5f5f126-a187-4586-806a-63a08ecbbd91"}]


@pytest.mark.parametrize(
    "client, method_name, call_args",
    [
        ("tenant", "reboot_broker", ("A1B2C3D4",)),
        ("tenant", "remove_broker", ("A1B2C3D4",)),
        ("appliance", "reset_initial_password", ("factory", "new")),
        ("appliance", "register", ("tok", False, False)),
    ],
)
def test_action_requests_are_not_retried(mocker, tenant_client, client, method_name, call_args):
    """
    Given: a request that starts an action, and a server that times out.
    When: the request is sent.
    Then: it is sent once, not retried, and the client's retry policy is restored afterwards.
    """
    api_client = tenant_client if client == "tenant" else ApplianceClient("broker.example.com", verify=False, proxy=False)
    api_client._token = "token"
    retry_policy = api_client._retry_policy
    send = mocker.patch.object(httpx.AsyncClient, "send", side_effect=httpx.ReadTimeout("timed out"))

    with pytest.raises(Exception):
        getattr(api_client, method_name)(*call_args)

    assert send.call_count == 1
    assert api_client._retry_policy is retry_policy


def test_build_bulk_results_all_failed_is_error_entry():
    """
    Given: rows where every item failed, and rows where one item succeeded.
    When: the bulk result is built.
    Then: only the all-failed result is an error entry.
    """
    failed = build_bulk_results([{"Device ID": "a", "Error": "x"}, {"Device ID": "b", "Error": "y"}], "Title")
    partial = build_bulk_results([{"Device ID": "a", "Error": "x"}, {"Device ID": "b", "Result": "ok"}], "Title")
    assert failed.entry_type == EntryType.ERROR
    assert partial.entry_type == EntryType.NOTE


def test_mark_errors_if_all_failed():
    """
    Given: download results with only failures, and with one file.
    When: the results are checked.
    Then: the failures become error entries only when no file was downloaded.
    """
    all_failed: list = [CommandResults(readable_output="fail 1"), CommandResults(readable_output="fail 2")]
    with_file: list = [{"File": "a.tar.gz"}, CommandResults(readable_output="fail")]
    assert all(result.entry_type == EntryType.ERROR for result in mark_errors_if_all_failed(all_failed))
    assert mark_errors_if_all_failed(with_file)[1].entry_type == EntryType.NOTE


def test_resolve_text_input_text_and_entry(mocker, tmp_path):
    """
    Given: a pasted value, a War Room entry ID, or both.
    When: resolve_text_input is called.
    Then: the pasted value or the file content is returned, and both together raise an error.
    """
    pem_file = tmp_path / "cert.pem"
    pem_file.write_text("-----BEGIN CERTIFICATE-----example", encoding="utf-8")
    mocker.patch.object(demisto, "getFilePath", return_value={"path": str(pem_file), "name": "cert.pem"})

    assert resolve_text_input({"ssl_certificate": "pasted"}, "ssl_certificate", "ssl_certificate_entry_id") == "pasted"
    assert resolve_text_input({"ssl_certificate_entry_id": "1@2"}, "ssl_certificate", "ssl_certificate_entry_id") == (
        "-----BEGIN CERTIFICATE-----example"
    )
    assert resolve_text_input({}, "ssl_certificate", "ssl_certificate_entry_id") is None
    with pytest.raises(DemistoException, match="not both"):
        resolve_text_input(
            {"ssl_certificate": "a", "ssl_certificate_entry_id": "1@2"}, "ssl_certificate", "ssl_certificate_entry_id"
        )


def test_read_war_room_file_errors(mocker):
    """
    Given: an entry ID that does not exist, and one that is not a file.
    When: read_war_room_file is called.
    Then: an error naming the entry ID and the argument is raised.
    """
    mocker.patch.object(demisto, "getFilePath", side_effect=ValueError("missing"))
    with pytest.raises(DemistoException, match="Could not find the War Room entry '9@9' given in ca_bundle_entry_id"):
        read_war_room_file("9@9", "ca_bundle_entry_id")

    mocker.patch.object(demisto, "getFilePath", return_value={})
    with pytest.raises(DemistoException, match="is not a file"):
        read_war_room_file("9@9", "ca_bundle_entry_id")


def test_validate_port():
    """
    Given: a port inside and outside 1-65535.
    When: validate_port is called.
    Then: the valid port is returned and the invalid one raises an error.
    """
    assert validate_port("3128", "proxy_port") == 3128
    assert validate_port(None, "proxy_port") is None
    with pytest.raises(DemistoException, match="between 1 and 65535"):
        validate_port("70000", "proxy_port")


def test_file_name_from_response():
    """
    Given: responses with and without a Content-Disposition file name.
    When: the file name is read.
    Then: the server's file name is used, otherwise the fallback.
    """
    assert file_name_from_response(binary_response(b"", "A1B2C3D4_1747476420000.tar.gz"), "fallback") == (
        "A1B2C3D4_1747476420000.tar.gz"
    )
    assert file_name_from_response(binary_response(b"", None), "fallback") == "fallback"


def test_parse_applet_config():
    """
    Given: applet configuration JSON with and without request_data, invalid JSON, and a JSON list.
    When: it is parsed.
    Then: it is wrapped in request_data when needed, and invalid input raises a readable error.
    """
    assert parse_applet_config('{"syslog_data_sources": []}') == {"request_data": {"syslog_data_sources": []}}
    assert parse_applet_config('{"request_data": {"syslog_data_sources": []}}') == {"request_data": {"syslog_data_sources": []}}
    with pytest.raises(DemistoException, match="not valid JSON"):
        parse_applet_config("{bad")
    with pytest.raises(DemistoException, match="must be a JSON object, got list"):
        parse_applet_config("[]")


# endregion

# region Tenant commands


def test_test_module_ok(mocker, tenant_client):
    """
    Given: a working tenant connection.
    When: test-module runs.
    Then: the broker list is requested and "ok" is returned.
    """
    list_brokers = mocker.patch.object(tenant_client, "list_brokers", return_value=load_fixture("broker_list"))
    assert run_test_module(tenant_client) == "ok"
    list_brokers.assert_called_once_with({})


def test_test_module_auth_error(mocker, tenant_client):
    """
    Given: the tenant rejects the API key.
    When: test-module runs.
    Then: an actionable authorization message is returned.
    """
    mocker.patch.object(tenant_client, "list_brokers", side_effect=ContentClientAuthenticationError("Authentication failed"))
    assert run_test_module(tenant_client).startswith("Authorization Error: verify the API Key")


def test_vm_list_command(mocker, tenant_client):
    """
    Given: ID and name filters and limit 1.
    When: broker-tenant-vm-list runs.
    Then: the filters are sent, one broker is returned, and the table shows its fields.
    """
    list_brokers = mocker.patch.object(tenant_client, "list_brokers", return_value=load_fixture("broker_list"))

    result = vm_list_command(tenant_client, {"device_ids": "A1B2C3D4,B2C3D4E5", "device_names": "broker-*", "limit": "1"})

    list_brokers.assert_called_once_with({"id": ["A1B2C3D4", "B2C3D4E5"], "name": ["broker-*"]})
    assert result.outputs_prefix == "PaloAltoNetworksBroker.VM"
    assert result.outputs_key_field == "device_id"
    assert [broker["device_id"] for broker in result.outputs] == ["A1B2C3D4"]
    assert "broker-example-01" in result.readable_output
    assert "Syslog, Local Agent Settings" in result.readable_output


def test_vm_list_command_skips_unnamed_applets(mocker, tenant_client):
    """
    Given: a broker whose applets list contains an applet without a name.
    When: broker-tenant-vm-list runs.
    Then: the unnamed applet is left out of the Applets column instead of showing "None".
    """
    response = {"reply": [{"device_id": "A1B2C3D4", "device_name": "broker-01", "apps": [{"name": "Syslog"}, {"id": "x"}]}]}
    mocker.patch.object(tenant_client, "list_brokers", return_value=response)
    result = vm_list_command(tenant_client, {})
    assert "Syslog" in result.readable_output
    assert "None" not in result.readable_output


def test_vm_list_command_all_results(mocker, tenant_client):
    """
    Given: all_results true and limit 1.
    When: broker-tenant-vm-list runs.
    Then: every broker is returned, ignoring the limit.
    """
    mocker.patch.object(tenant_client, "list_brokers", return_value=load_fixture("broker_list"))
    result = vm_list_command(tenant_client, {"limit": "1", "all_results": "true"})
    assert len(result.outputs) == 2


def test_vm_list_command_no_match(mocker, tenant_client):
    """
    Given: a filtered request with no match (the API returns reply null).
    When: broker-tenant-vm-list runs.
    Then: a readable "No brokers found." message is returned.
    """
    mocker.patch.object(tenant_client, "list_brokers", return_value={"reply": None})
    result = vm_list_command(tenant_client, {"device_names": "missing"})
    assert result.readable_output == "No brokers found."
    assert result.outputs is None


def test_vm_list_command_invalid_limit(tenant_client):
    """
    Given: a non-positive limit.
    When: broker-tenant-vm-list runs.
    Then: an error is raised before calling the API.
    """
    with pytest.raises(DemistoException, match="limit must be a positive number"):
        vm_list_command(tenant_client, {"limit": "-1"})


def test_build_broker_update_fields():
    """
    Given: update arguments for name, proxy, ports, NTP, booleans, upgrade window, SSL, and custom CA.
    When: the edit-broker body is built.
    Then: only the given fields are present, with ports as strings and the documented nesting.
    """
    args = {
        "device_ids": "A1B2C3D4",
        "name": "broker-new",
        "proxy_type": "http",
        "proxy_host": "proxy.example.com",
        "proxy_port": "3128",
        "proxy_user": "svc",
        "proxy_password": "example-proxy-password",
        "webui_port": "443",
        "ntp_servers": "pool.ntp.org,time.example.com",
        "auto_upgrade": "true",
        "ssh_enabled": "false",
        "upgrade_days": "Saturday,Sunday",
        "upgrade_start_time": "22:00",
        "upgrade_end_time": "02:00",
        "upgrade_timezone": "UTC",
        "upgrade_schedule": "specific",
        "ssl_certificate": "cert-pem",
        "ssl_key": "key-pem",
        "ssl_certificate_file_name": "broker.crt",
        "ssl_key_file_name": "broker.key",
        "custom_ca_certificate": "ca-pem",
        "custom_ca_name": "Example CA",
    }

    fields = build_broker_update_fields(args)

    assert fields == {
        "name": "broker-new",
        "ssl_crt_file_name": "broker.crt",
        "ssl_key_file_name": "broker.key",
        "webui_port": "443",
        "ntp": ["pool.ntp.org", "time.example.com"],
        "auto_upgrade": True,
        "ssh_enabled": False,
        "ssl_crt": "cert-pem",
        "ssl_key": "key-pem",
        "proxy": {"type": "http", "host": "proxy.example.com", "port": "3128", "user": "svc", "pass": "example-proxy-password"},
        "upgrade_window": {
            "days": ["Saturday", "Sunday"],
            "start_time": "22:00",
            "end_time": "02:00",
            "timezone": "UTC",
            "schedule": "specific",
        },
        "custom_ca": {"cert": "ca-pem", "name": "Example CA"},
    }


def test_vm_update_command(mocker, tenant_client):
    """
    Given: two device IDs where the second is unknown.
    When: broker-tenant-vm-update runs.
    Then: the first gets its action ID in context and the second shows the API error.
    """

    def edit_broker(device_id: str, fields: dict[str, Any]) -> dict[str, Any]:
        if device_id == "MISSING":
            raise error_with_body(load_fixture("tenant_error"))
        return load_fixture("broker_action")

    edit = mocker.patch.object(tenant_client, "edit_broker", side_effect=edit_broker)

    result = vm_update_command(tenant_client, {"device_ids": "A1B2C3D4,MISSING", "fqdn": "broker.example.com"})

    edit.assert_any_call("A1B2C3D4", {"fqdn": "broker.example.com"})
    assert result.outputs == [{"device_id": "A1B2C3D4", "action_id": "e5f5f126-a187-4586-806a-63a08ecbbd91"}]
    assert "Broker not found" in result.readable_output


def test_vm_update_command_nothing_to_change(tenant_client):
    """
    Given: only device IDs and no setting.
    When: broker-tenant-vm-update runs.
    Then: an error asks for at least one setting.
    """
    with pytest.raises(DemistoException, match="at least one setting"):
        vm_update_command(tenant_client, {"device_ids": "A1B2C3D4"})


def test_vm_delete_command(mocker, tenant_client):
    """
    Given: a device ID.
    When: broker-tenant-vm-delete runs.
    Then: the broker is removed and the table says so, with no context.
    """
    remove = mocker.patch.object(tenant_client, "remove_broker", return_value={"reply": {}})
    result = vm_delete_command(tenant_client, {"device_ids": "A1B2C3D4"})
    remove.assert_called_once_with("A1B2C3D4")
    assert "Removed" in result.readable_output
    assert result.outputs is None


@pytest.mark.parametrize(
    "command, client_method",
    [(vm_reboot_command, "reboot_broker"), (vm_shutdown_command, "shutdown_broker"), (vm_upgrade_command, "upgrade_broker")],
)
def test_lifecycle_commands(mocker, tenant_client, command, client_method):
    """
    Given: a device ID.
    When: the reboot, shutdown, or upgrade command runs.
    Then: the matching endpoint is called and the action ID is returned right away.
    """
    action = mocker.patch.object(tenant_client, client_method, return_value=load_fixture("broker_action"))
    result = command(tenant_client, {"device_ids": "A1B2C3D4"})
    action.assert_called_once_with("A1B2C3D4")
    assert result.outputs_prefix == "PaloAltoNetworksBroker.Action"
    assert result.outputs == [{"device_id": "A1B2C3D4", "action_id": "e5f5f126-a187-4586-806a-63a08ecbbd91"}]


def test_registration_token_create_command(mocker, tenant_client):
    """
    Given: the tenant issues a token.
    When: broker-tenant-registration-token-create runs.
    Then: the token is in context and in the table.
    """
    mocker.patch.object(tenant_client, "generate_registration_token", return_value=load_fixture("registration_token"))
    result = registration_token_create_command(tenant_client)
    assert result.outputs == {"token": "example-registration-token-0000000000"}
    assert result.outputs_prefix == "PaloAltoNetworksBroker.RegistrationToken"


def test_action_status_get_command(mocker, tenant_client):
    """
    Given: an action ID.
    When: broker-tenant-action-status-get runs.
    Then: its status is returned.
    """
    mocker.patch.object(tenant_client, "get_action_status", return_value=load_fixture("action_status"))
    result = action_status_get_command(tenant_client, {"action_ids": "act_1"})
    assert result.outputs == [{"action_id": "act_1", "status": "COMPLETED"}]


def test_install_image_get_command(mocker, tenant_client):
    """
    Given: image type OVA.
    When: broker-tenant-install-image-get runs.
    Then: the image details are in context and the link is a Markdown link.
    """
    get_image = mocker.patch.object(tenant_client, "get_install_image", return_value=load_fixture("install_image"))
    result = install_image_get_command(tenant_client, {"image_type": "OVA"})
    get_image.assert_called_once_with("OVA")
    assert result.outputs == load_fixture("install_image")["reply"]
    assert "[broker-vm-33.0.60.ova](https://storage.example.com/" in result.readable_output


def test_log_bundle_generate_command(mocker, tenant_client):
    """
    Given: a device ID.
    When: broker-tenant-log-bundle-generate runs.
    Then: the request code is returned.
    """
    mocker.patch.object(tenant_client, "generate_log_bundle", return_value=load_fixture("log_bundle_generate"))
    result = log_bundle_generate_command(tenant_client, {"device_ids": "A1B2C3D4"})
    assert result.outputs == [{"device_id": "A1B2C3D4", "code": "LogRequestSubmitted"}]


def test_log_bundle_status_get_command(mocker, tenant_client):
    """
    Given: a device ID whose log bundle succeeded.
    When: broker-tenant-log-bundle-status-get runs.
    Then: the full status is in context with the device ID.
    """
    mocker.patch.object(tenant_client, "get_log_bundle_status", return_value=load_fixture("log_bundle_status"))
    result = log_bundle_status_get_command(tenant_client, {"device_ids": "A1B2C3D4"})
    assert result.outputs == [{"device_id": "A1B2C3D4", **load_fixture("log_bundle_status")["reply"]}]
    assert "LOGS-A1B2C3D4-1779013268000" in result.readable_output


def test_log_bundle_download_command(mocker, tenant_client, mock_file_result):
    """
    Given: two device IDs where the second fails.
    When: broker-tenant-log-bundle-download runs.
    Then: the first bundle is a War Room file with the server's name and the second gets an error entry.
    """

    def download(device_id: str) -> MagicMock:
        if device_id == "MISSING":
            raise error_with_body(load_fixture("tenant_error"))
        return binary_response(b"bundle", "A1B2C3D4_1747476420000.tar.gz")

    mocker.patch.object(tenant_client, "download_log_bundle", side_effect=download)

    results = log_bundle_download_command(tenant_client, {"device_ids": "A1B2C3D4,MISSING"})

    mock_file_result.assert_called_once_with("A1B2C3D4_1747476420000.tar.gz", b"bundle")
    assert "Broker not found" in results[1].readable_output


def test_applet_get_command(mocker, tenant_client):
    """
    Given: the wec applet on a broker.
    When: broker-tenant-applet-get runs.
    Then: the applet configuration is in context and the table shows it as JSON.
    """
    get_applet = mocker.patch.object(tenant_client, "get_applet", return_value=load_fixture("applet_get_wec"))
    result = applet_get_command(tenant_client, {"device_ids": "A1B2C3D4", "applet_name": "wec"})
    get_applet.assert_called_once_with("A1B2C3D4", "wec")
    assert result.outputs == [load_fixture("applet_get_wec")["reply"]]
    assert result.outputs_key_field == ["device_id", "applet"]
    assert "subscription_manager_url" in result.readable_output


@pytest.mark.parametrize(
    "command, client_method", [(applet_update_command, "edit_applet"), (applet_activate_command, "activate_applet")]
)
def test_applet_update_and_activate_commands(mocker, tenant_client, command, client_method):
    """
    Given: an applet configuration without request_data.
    When: the applet update or activate command runs.
    Then: the body is wrapped in request_data and the acknowledgement is shown.
    """
    call = mocker.patch.object(tenant_client, client_method, return_value=load_fixture("applet_ack"))
    result = command(
        tenant_client, {"device_ids": "A1B2C3D4", "applet_name": "syslog", "config_json": '{"syslog_data_sources": []}'}
    )
    call.assert_called_once_with("A1B2C3D4", "syslog", {"request_data": {"syslog_data_sources": []}})
    assert "activating" in result.readable_output


def test_applet_deactivate_command(mocker, tenant_client):
    """
    Given: save_config false.
    When: broker-tenant-applet-deactivate runs.
    Then: the API gets save_config false and the table shows the result.
    """
    deactivate = mocker.patch.object(tenant_client, "deactivate_applet", return_value={"reply": {}})
    result = applet_deactivate_command(tenant_client, {"device_ids": "A1B2C3D4", "applet_name": "syslog", "save_config": "false"})
    deactivate.assert_called_once_with("A1B2C3D4", "syslog", False)
    assert "Deactivated" in result.readable_output


def test_wef_certificate_download_command(mocker, tenant_client, mock_file_result):
    """
    Given: a device ID and an export password.
    When: broker-tenant-wef-certificate-download runs.
    Then: the PFX is returned as a War Room file with the server's name.
    """
    download = mocker.patch.object(
        tenant_client, "download_wef_cert", return_value=binary_response(b"pfx", "broker-example-01-wef-cert.pfx")
    )
    wef_certificate_download_command(tenant_client, {"device_ids": "A1B2C3D4", "password": "pass!"})
    download.assert_called_once_with("A1B2C3D4", "pass!")
    mock_file_result.assert_called_once_with("broker-example-01-wef-cert.pfx", b"pfx")


def test_network_mapper_scan_run_command(mocker, tenant_client):
    """
    Given: a device ID.
    When: broker-tenant-network-mapper-scan-run runs.
    Then: the scan is started and the table says so.
    """
    scan = mocker.patch.object(tenant_client, "network_mapper_scan_now", return_value={"reply": {}})
    result = network_mapper_scan_run_command(tenant_client, {"device_ids": "A1B2C3D4"})
    scan.assert_called_once_with("A1B2C3D4")
    assert "Scan started" in result.readable_output


# endregion

# region Appliance commands


def test_resolve_admin_password(params):
    """
    Given: an admin_password argument, only the default setting, or neither.
    When: the admin password is resolved.
    Then: the argument wins, the setting is the fallback, and neither raises an error.
    """
    assert resolve_admin_password({"admin_password": "override"}, params) == "override"
    assert resolve_admin_password({}, params) == "example-admin-password"
    no_default = BrokerParams(**{**RAW_PARAMS, "broker_admin_password": None})
    with pytest.raises(DemistoException, match="Default Broker Admin Password"):
        resolve_admin_password({}, no_default)


def test_initial_password_reset_command(mocker, params):
    """
    Given: two broker addresses.
    When: broker-appliance-initial-password-reset runs.
    Then: each broker gets the factory and new passwords, without getting a token first.
    """
    reset = mocker.patch.object(ApplianceClient, "reset_initial_password", return_value={"reply": None})
    authenticate = mocker.patch.object(ApplianceClient, "authenticate")
    result = initial_password_reset_command(
        {"broker_addresses": "broker1.example.com,broker2.example.com", "current_password": "factory", "new_password": "new"},
        params,
    )
    assert reset.call_count == 2
    reset.assert_called_with("factory", "new")
    authenticate.assert_not_called()
    assert result.readable_output.count("Success") == 2


def test_token_create_command(mocker, params):
    """
    Given: a broker address and no admin_password argument.
    When: broker-appliance-token-create runs.
    Then: the default admin password is used and the token is in context.
    """
    generate = mocker.patch.object(ApplianceClient, "generate_token", return_value=load_fixture("appliance_token"))
    result = token_create_command({"broker_addresses": "broker1.example.com"}, params)
    generate.assert_called_once_with("example-admin-password")
    assert result.outputs == [{"broker_address": "broker1.example.com", "api_key": "example-short-lived-token"}]


def test_register_command(mocker, params):
    """
    Given: a registration token and takeover options.
    When: broker-appliance-register runs.
    Then: the broker authenticates, registers, and its device ID is in context.
    """
    mocker.patch.object(ApplianceClient, "generate_token", return_value=load_fixture("appliance_token"))
    register = mocker.patch.object(ApplianceClient, "register", return_value=load_fixture("appliance_register"))
    result = register_command(
        {"broker_addresses": "broker1.example.com", "registration_token": "tok", "enforced": "true", "keep_persistence": "true"},
        params,
    )
    register.assert_called_once_with("tok", True, True)
    assert result.outputs == [{"broker_address": "broker1.example.com", "device_id": "6f3a8c7e-1a9b-4c0d-9e21-7f5d3b1c8a02"}]


def test_appliance_command_authentication_failure(mocker, params):
    """
    Given: a broker that rejects the admin password.
    When: an appliance command runs.
    Then: that broker's row shows the API error.
    """
    mocker.patch.object(ApplianceClient, "generate_token", side_effect=error_with_body(load_fixture("appliance_error")))
    result = ntp_update_command({"broker_addresses": "broker1.example.com", "ntp_servers": "pool.ntp.org"}, params)
    assert "Authentication failed." in result.readable_output


def test_appliance_log_bundle_download_command(mocker, params, mock_file_result):
    """
    Given: a broker address.
    When: broker-appliance-log-bundle-download runs.
    Then: the bundle is a War Room file with the server's name.
    """
    mocker.patch.object(ApplianceClient, "generate_token", return_value=load_fixture("appliance_token"))
    mocker.patch.object(
        ApplianceClient,
        "issue_log_bundle",
        return_value=binary_response(b"bundle", "broker_log_A1B2C3D4_May_17_2026_10_30_00.tar.gz"),
    )
    appliance_log_bundle_download_command({"broker_addresses": "broker1.example.com"}, params)
    mock_file_result.assert_called_once_with("broker_log_A1B2C3D4_May_17_2026_10_30_00.tar.gz", b"bundle")


def test_build_interface_body():
    """
    Given: a disabled interface and a static interface without a netmask.
    When: the interface body is built.
    Then: disabled is sent as "" and static without address and netmask raises an error.
    """
    body = build_interface_body({"interface_name": "eth2", "interface_type": "disabled"})
    assert body["interface_type"] == ""
    assert body["name"] == "eth2"
    assert body["is_admin"] is False
    with pytest.raises(DemistoException, match="requires address and netmask"):
        build_interface_body({"interface_name": "eth1", "interface_type": "static", "address": "192.0.2.42"})


def test_network_interface_update_command(mocker, params):
    """
    Given: a static interface configuration.
    When: broker-appliance-network-interface-update runs.
    Then: the documented body is sent.
    """
    mocker.patch.object(ApplianceClient, "generate_token", return_value=load_fixture("appliance_token"))
    set_interface = mocker.patch.object(ApplianceClient, "set_network_interface", return_value={"reply": None})
    network_interface_update_command(
        {
            "broker_addresses": "broker1.example.com",
            "interface_name": "eth1",
            "interface_type": "static",
            "address": "192.0.2.42",
            "netmask": "255.255.255.0",
            "gateway": "192.0.2.1",
            "dns_servers": "192.0.2.53",
            "is_admin": "true",
            "confirm": "true",
        },
        params,
    )
    set_interface.assert_called_once_with(
        {
            "interface_type": "static",
            "name": "eth1",
            "address": "192.0.2.42",
            "netmask": "255.255.255.0",
            "gateway": "192.0.2.1",
            "dns": ["192.0.2.53"],
            "is_admin": True,
        }
    )


def test_internal_subnet_update_command(mocker, params):
    """
    Given: a subnet range.
    When: broker-appliance-internal-subnet-update runs.
    Then: the subnet is sent.
    """
    mocker.patch.object(ApplianceClient, "generate_token", return_value=load_fixture("appliance_token"))
    set_subnet = mocker.patch.object(ApplianceClient, "set_internal_subnet", return_value={"reply": None})
    internal_subnet_update_command({"broker_addresses": "broker1.example.com", "docker_subnet": "192.0.2.0/24"}, params)
    set_subnet.assert_called_once_with("192.0.2.0/24")


@pytest.mark.parametrize(
    "args, expected",
    [
        ({"proxy_type": "none"}, {"proxy_type": ""}),
        (
            {"proxy_type": "http", "proxy_host": "proxy.example.com", "proxy_port": "3128"},
            {"proxy_type": "http", "host": "proxy.example.com", "port": 3128},
        ),
        (
            {"proxy_type": "http", "proxy_host": "proxy.example.com", "proxy_port": "3128", "clear_proxy_password": "true"},
            {"proxy_type": "http", "host": "proxy.example.com", "port": 3128, "pwd": ""},
        ),
        (
            {
                "proxy_type": "socks5",
                "proxy_host": "proxy.example.com",
                "proxy_port": "1080",
                "proxy_user": "svc",
                "proxy_password": "pw",
            },
            {"proxy_type": "socks5", "host": "proxy.example.com", "port": 1080, "user": "svc", "pwd": "pw"},
        ),
    ],
)
def test_build_appliance_proxy_body(args, expected):
    """
    Given: proxy none, a proxy that keeps the password, clears it, or sets it.
    When: the appliance proxy body is built.
    Then: none is sent as "", user only when given, and pwd is omitted, "", or the value.
    """
    assert build_appliance_proxy_body(args) == expected


def test_build_appliance_proxy_body_missing_host():
    """
    Given: an http proxy without a host.
    When: the appliance proxy body is built.
    Then: an error asks for the host and port.
    """
    with pytest.raises(DemistoException, match="proxy_host and proxy_port are required"):
        build_appliance_proxy_body({"proxy_type": "http", "proxy_port": "3128"})


def test_proxy_update_command(mocker, params):
    """
    Given: proxy none.
    When: broker-appliance-proxy-update runs.
    Then: the proxy is disabled with proxy_type "".
    """
    mocker.patch.object(ApplianceClient, "generate_token", return_value=load_fixture("appliance_token"))
    set_proxy = mocker.patch.object(ApplianceClient, "set_proxy", return_value={"reply": None})
    proxy_update_command({"broker_addresses": "broker1.example.com", "proxy_type": "none"}, params)
    set_proxy.assert_called_once_with({"proxy_type": ""})


def test_ntp_update_command(mocker, params):
    """
    Given: two NTP servers, and then eleven.
    When: broker-appliance-ntp-update runs.
    Then: two servers are sent, and eleven raise an error.
    """
    mocker.patch.object(ApplianceClient, "generate_token", return_value=load_fixture("appliance_token"))
    set_ntp = mocker.patch.object(ApplianceClient, "set_ntp", return_value={"reply": None})
    ntp_update_command({"broker_addresses": "broker1.example.com", "ntp_servers": "pool.ntp.org,time.example.com"}, params)
    set_ntp.assert_called_once_with(["pool.ntp.org", "time.example.com"])
    with pytest.raises(DemistoException, match="1 to 10 servers, got 11"):
        ntp_update_command({"broker_addresses": "broker1.example.com", "ntp_servers": ",".join(["ntp"] * 11)}, params)


def test_ssl_certificate_update_command(mocker, params):
    """
    Given: a pasted certificate and key.
    When: broker-appliance-ssl-certificate-update runs.
    Then: both are sent base64-encoded with the display name.
    """
    mocker.patch.object(ApplianceClient, "generate_token", return_value=load_fixture("appliance_token"))
    set_cert = mocker.patch.object(ApplianceClient, "set_ssl_certificate", return_value={"reply": None})
    ssl_certificate_update_command(
        {
            "broker_addresses": "broker1.example.com",
            "ssl_certificate": "cert-pem",
            "ssl_key": "key-pem",
            "ssl_key_name": "custom",
        },
        params,
    )
    set_cert.assert_called_once_with(
        {
            "ssl_cert": base64.b64encode(b"cert-pem").decode(),
            "ssl_key": base64.b64encode(b"key-pem").decode(),
            "ssl_key_name": "custom",
        }
    )


def test_ssl_certificate_update_command_missing_key(params):
    """
    Given: a certificate without a key.
    When: broker-appliance-ssl-certificate-update runs.
    Then: an error asks for both.
    """
    with pytest.raises(DemistoException, match="Give the certificate"):
        ssl_certificate_update_command({"broker_addresses": "broker1.example.com", "ssl_certificate": "cert-pem"}, params)


def test_trusted_ca_update_command(mocker, params):
    """
    Given: a pasted CA bundle, and then none.
    When: broker-appliance-trusted-ca-update runs.
    Then: the bundle is sent base64-encoded, and a missing bundle raises an error.
    """
    mocker.patch.object(ApplianceClient, "generate_token", return_value=load_fixture("appliance_token"))
    set_ca = mocker.patch.object(ApplianceClient, "set_trusted_ca", return_value={"reply": None})
    trusted_ca_update_command({"broker_addresses": "broker1.example.com", "ca_bundle": "ca-pem"}, params)
    set_ca.assert_called_once_with(base64.b64encode(b"ca-pem").decode())
    with pytest.raises(DemistoException, match="Give the CA bundle"):
        trusted_ca_update_command({"broker_addresses": "broker1.example.com"}, params)


# endregion

# region main


def test_main_tenant_command(mocker):
    """
    Given: a tenant command and its arguments.
    When: main runs.
    Then: the command gets a tenant client and the arguments, and its result is returned.
    """
    mocker.patch.object(demisto, "command", return_value="broker-tenant-vm-list")
    mocker.patch.object(demisto, "params", return_value=RAW_PARAMS)
    mocker.patch.object(demisto, "args", return_value={"limit": "5"})
    mocker.patch.object(demisto, "debug")
    command = MagicMock(return_value="result")
    mocker.patch.dict(TENANT_COMMANDS, {"broker-tenant-vm-list": command})
    return_results = mocker.patch(f"{MODULE}.return_results")

    main()

    client, args = command.call_args.args
    assert isinstance(client, TenantClient)
    assert client._base_url == "https://api-example.example.com"
    assert args == {"limit": "5"}
    return_results.assert_called_once_with("result")


def test_main_appliance_command(mocker):
    """
    Given: an appliance command.
    When: main runs.
    Then: the command gets the arguments and the validated parameters.
    """
    mocker.patch.object(demisto, "command", return_value="broker-appliance-ntp-update")
    mocker.patch.object(demisto, "params", return_value=RAW_PARAMS)
    mocker.patch.object(demisto, "args", return_value={"broker_addresses": "broker1.example.com"})
    mocker.patch.object(demisto, "debug")
    command = MagicMock(return_value="result")
    mocker.patch.dict(APPLIANCE_COMMANDS, {"broker-appliance-ntp-update": command})
    mocker.patch(f"{MODULE}.return_results")

    main()

    args, params = command.call_args.args
    assert args == {"broker_addresses": "broker1.example.com"}
    assert params.default_admin_password == "example-admin-password"


def test_main_error(mocker):
    """
    Given: a command that raises an error.
    When: main runs.
    Then: return_error is called with the command name and the error.
    """
    mocker.patch.object(demisto, "command", return_value="broker-tenant-vm-list")
    mocker.patch.object(demisto, "params", return_value=RAW_PARAMS)
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(demisto, "error")
    mocker.patch.dict(TENANT_COMMANDS, {"broker-tenant-vm-list": MagicMock(side_effect=DemistoException("boom"))})
    return_error = mocker.patch(f"{MODULE}.return_error")

    main()

    assert "Failed to execute broker-tenant-vm-list command" in return_error.call_args.args[0]
    assert "boom" in return_error.call_args.args[0]


# endregion


# region Sign-in switch and confirmation


def test_resolve_sign_in(params):
    """
    Given: the get_token and access_token arguments.
    When: the sign-in method is resolved.
    Then: get_token true uses the admin password, false uses the access token, and false without a token fails.
    """
    assert resolve_sign_in({}, params) == ("example-admin-password", None)
    assert resolve_sign_in({"get_token": "false", "access_token": "tok"}, params) == (None, "tok")
    with pytest.raises(DemistoException, match="access_token is required"):
        resolve_sign_in({"get_token": "false"}, params)


def test_appliance_command_with_access_token(mocker, params):
    """
    Given: get_token false and an access token.
    When: an appliance command runs.
    Then: no sign-in call is made and the token is sent as the Bearer token.
    """
    generate_token = mocker.patch.object(ApplianceClient, "generate_token")
    http_request = mocker.patch.object(ApplianceClient, "_http_request", return_value={"reply": None})

    ntp_update_command(
        {
            "broker_addresses": "https://broker1.example.com:4443",
            "ntp_servers": "pool.ntp.org",
            "get_token": "false",
            "access_token": "tok",
        },
        params,
    )

    generate_token.assert_not_called()
    assert http_request.call_args.kwargs["headers"] == {"Authorization": "Bearer tok"}


def test_appliance_log_bundle_download_with_access_token(mocker, params, mock_file_result):
    """
    Given: get_token false and an access token.
    When: broker-appliance-log-bundle-download runs.
    Then: no sign-in call is made and the bundle is downloaded.
    """
    generate_token = mocker.patch.object(ApplianceClient, "generate_token")
    mocker.patch.object(ApplianceClient, "issue_log_bundle", return_value=binary_response(b"logs", "bundle.tar.gz"))

    results = appliance_log_bundle_download_command(
        {"broker_addresses": "broker1.example.com", "get_token": "false", "access_token": "tok"}, params
    )

    generate_token.assert_not_called()
    assert results == [{"File": "bundle.tar.gz", "Contents": b"logs"}]


@pytest.mark.parametrize("confirm", [None, "false"])
def test_network_interface_update_requires_confirm(mocker, params, confirm):
    """
    Given: broker-appliance-network-interface-update without confirm=true.
    When: the command runs.
    Then: it fails before any call to the broker.
    """
    generate_token = mocker.patch.object(ApplianceClient, "generate_token")
    args = {"broker_addresses": "broker1.example.com", "interface_name": "eth1", "interface_type": "dhcp"}
    if confirm is not None:
        args["confirm"] = confirm

    with pytest.raises(DemistoException, match="set confirm=true"):
        network_interface_update_command(args, params)
    generate_token.assert_not_called()


# endregion

# region Backup, restore, and replicate


def backup_file(mocker, tmp_path, backup: dict[str, Any]) -> None:
    """Make demisto.getFilePath return a file that holds the backup."""
    path = tmp_path / "backup.json"
    path.write_text(json.dumps(backup), encoding="utf-8")
    mocker.patch.object(demisto, "getFilePath", return_value={"path": str(path), "name": "backup.json"})


def test_broker_settings_from_record():
    """
    Given: a broker record from the broker list.
    When: the restore settings are built from it.
    Then: the fields are in the edit-broker format, without empty values and without certificates.
    """
    record = load_fixture("broker_backup_source")["reply"][0]
    assert broker_settings_from_record(record) == {
        "name": "broker-kvm-01",
        "webui_port": "4443",
        "ntp": ["pool.ntp.org", "time.example.com"],
        "internal_network": "172.17.0.1/16",
        "auto_upgrade": True,
        "upgrade_window": {"days": ["Saturday", "Sunday"], "schedule": "specific", "timezone": "Europe/Paris"},
        "allow_monitoring": False,
        "ssh_enabled": False,
        "welcome_message": "Authorized users only.",
        "ssh_keys": [],
    }


def test_broker_settings_from_record_with_fqdn_and_proxy():
    """
    Given: a broker record with an FQDN, a proxy, and SSH enabled.
    When: the restore settings are built from it.
    Then: the FQDN, the proxy without a password, and SSH are included.
    """
    record = {
        "device_name": "broker-02",
        "fqdn": "broker-02.example.com",
        "proxy_server": {"type": "http", "host": "proxy.example.com", "port": "8080", "user": "svc", "pass": "x"},
        "ssh_access": {"type": "enabled", "ssh_public_keys": ["ssh-ed25519 AAAA ops@example.com"]},
    }
    assert broker_settings_from_record(record) == {
        "name": "broker-02",
        "fqdn": "broker-02.example.com",
        "proxy": {"type": "http", "host": "proxy.example.com", "port": "8080", "user": "svc"},
        "ssh_enabled": True,
        "ssh_keys": ["ssh-ed25519 AAAA ops@example.com"],
    }


@pytest.mark.parametrize(
    "applet_name, config, expected",
    [
        ("db", {}, ["password"]),
        ("wec", {}, []),
        ("syslog", {"syslog_data_sources": [{"protocol": "udp"}]}, []),
        ("syslog", {"syslog_data_sources": [{"protocol": "secure_TCP"}]}, ["server_cert", "private_key", "ca_cert"]),
        ("local_agent_settings", {"proxy": None}, []),
        ("local_agent_settings", {"proxy": {"host": "proxy.example.com"}}, ["proxy password"]),
    ],
)
def test_fields_to_reenter(applet_name, config, expected):
    """
    Given: an applet and its copied settings.
    When: the fields to set again are listed.
    Then: only the secret fields that the settings use are listed.
    """
    assert fields_to_reenter(applet_name, config) == expected


def test_vm_backup_command(mocker, tenant_client):
    """
    Given: a broker with the DB, WEC, and DSPM Database applets active, where WEC fails to read.
    When: broker-tenant-vm-backup runs.
    Then: the file holds the broker settings and the DB settings, DSPM Database is skipped, and WEC is listed as failed.
    """
    list_brokers = mocker.patch.object(TenantClient, "list_brokers", return_value=load_fixture("broker_backup_source"))

    def get_applet(device_id: str, applet_name: str) -> dict[str, Any]:
        if applet_name == "wec":
            raise error_with_body({"reply": {"description": "Internal error"}})
        return load_fixture("applet_get_db")

    mocker.patch.object(TenantClient, "get_applet", side_effect=get_applet)
    file_result = mocker.patch(f"{MODULE}.fileResult", return_value={"File": "backup"})

    file_entry, summary = vm_backup_command(tenant_client, {"device_id": "C3D4E5F6"})

    list_brokers.assert_called_once_with({"id": ["C3D4E5F6"]})
    file_name, content = file_result.call_args.args
    backup = json.loads(content)
    assert file_entry == {"File": "backup"}
    assert file_name.startswith("broker_backup_C3D4E5F6_")
    assert file_name.endswith("Z.json")
    assert backup["backup_format_version"] == 1
    assert backup["device_name"] == "broker-kvm-01"
    assert backup["broker_settings"]["webui_port"] == "4443"
    assert list(backup["applets"]) == ["db"]
    assert list(backup["applets"]["db"]) == ["database_connection"]
    assert backup["skipped_applets"] == ["DSPM Database"]
    assert backup["failed_applets"] == [{"applet": "wec", "error": "Internal error"}]
    assert summary.outputs_prefix == "PaloAltoNetworksBroker.Backup"
    assert summary.outputs["file_name"] == file_name
    assert summary.outputs["applets"] == ["db"]
    assert "DSPM Database" in summary.readable_output


def test_vm_backup_command_unknown_broker(mocker, tenant_client):
    """
    Given: a device ID with no broker.
    When: broker-tenant-vm-backup runs.
    Then: a readable error is raised.
    """
    mocker.patch.object(TenantClient, "list_brokers", return_value={"reply": None})
    with pytest.raises(DemistoException, match="No broker found with device ID X1"):
        vm_backup_command(tenant_client, {"device_id": "X1"})


@pytest.mark.parametrize(
    "content, error",
    [("not json", "not valid JSON"), (json.dumps({"device_id": "A1"}), "not a backup made by broker-tenant-vm-backup")],
)
def test_load_backup_errors(mocker, tmp_path, content, error):
    """
    Given: a file that is not valid JSON, or JSON that is not a backup.
    When: the backup is loaded.
    Then: a readable error is raised.
    """
    path = tmp_path / "file.json"
    path.write_text(content, encoding="utf-8")
    mocker.patch.object(demisto, "getFilePath", return_value={"path": str(path)})
    with pytest.raises(DemistoException, match=error):
        load_backup("1@1")


BACKUP = {
    "backup_format_version": 1,
    "device_id": "C3D4E5F6",
    "device_name": "broker-kvm-01",
    "broker_settings": {"name": "broker-kvm-01", "ntp": ["pool.ntp.org"]},
    "applets": {"db": {"database_connection": []}, "wec": {"collected_events": []}},
}


def test_vm_restore_command(mocker, tmp_path, tenant_client):
    """
    Given: a backup with broker settings and the db and wec applets, and a target where only db is active.
    When: broker-tenant-vm-restore runs onto another broker.
    Then: the settings are sent, db is updated, wec is activated, and the db password is listed to set again.
    """
    backup_file(mocker, tmp_path, BACKUP)
    target = {"reply": [{"device_id": "TARGET1", "device_name": "broker-02", "apps": [{"name": "DB", "status": "Connected"}]}]}
    list_brokers = mocker.patch.object(TenantClient, "list_brokers", return_value=target)
    edit_broker = mocker.patch.object(TenantClient, "edit_broker", return_value=load_fixture("broker_action"))
    edit_applet = mocker.patch.object(TenantClient, "edit_applet", return_value={"reply": {"status": "updating"}})
    activate_applet = mocker.patch.object(TenantClient, "activate_applet", return_value={"reply": {"status": "activating"}})

    result = vm_restore_command(tenant_client, {"backup_entry_id": "1@1", "device_id": "TARGET1"})

    list_brokers.assert_called_once_with({"id": ["TARGET1"]})
    edit_broker.assert_called_once_with("TARGET1", BACKUP["broker_settings"])
    edit_applet.assert_called_once_with("TARGET1", "db", {"request_data": {"database_connection": []}})
    activate_applet.assert_called_once_with("TARGET1", "wec", {"request_data": {"collected_events": []}})
    assert result.outputs["device_id"] == "TARGET1"
    assert result.outputs["action_id"] == load_fixture("broker_action")["reply"]["action_id"]
    assert result.outputs["applets"] == [
        {"applet": "db", "operation": "update", "status": "updating", "error": None, "fields_to_reenter": "password"},
        {"applet": "wec", "operation": "activate", "status": "activating", "error": None, "fields_to_reenter": None},
    ]
    assert result.entry_type == EntryType.NOTE
    assert "certificates" in result.readable_output


def test_vm_restore_command_applets_only_to_original_broker(mocker, tmp_path, tenant_client):
    """
    Given: restore_scope applet_settings and no device_id.
    When: broker-tenant-vm-restore runs.
    Then: the backup's own broker is the target, broker settings are not sent, and a failed applet does not stop the next.
    """
    backup_file(mocker, tmp_path, BACKUP)
    list_brokers = mocker.patch.object(TenantClient, "list_brokers", return_value={"reply": [{"device_id": "C3D4E5F6"}]})
    edit_broker = mocker.patch.object(TenantClient, "edit_broker")
    mocker.patch.object(
        TenantClient,
        "activate_applet",
        side_effect=[error_with_body({"reply": {"description": "Missing password"}}), {"reply": {"status": "activating"}}],
    )

    result = vm_restore_command(tenant_client, {"backup_entry_id": "1@1", "restore_scope": "applet_settings"})

    list_brokers.assert_called_once_with({"id": ["C3D4E5F6"]})
    edit_broker.assert_not_called()
    assert result.outputs["action_id"] is None
    assert result.outputs["applets"][0]["error"] == "Missing password"
    assert result.outputs["applets"][1]["status"] == "activating"
    assert result.entry_type == EntryType.NOTE


def test_vm_restore_command_all_failed_is_error(mocker, tmp_path, tenant_client):
    """
    Given: a backup with broker settings only, and a broker settings change that fails.
    When: broker-tenant-vm-restore runs.
    Then: the result is an error entry.
    """
    backup_file(mocker, tmp_path, {**BACKUP, "applets": {}})
    mocker.patch.object(TenantClient, "list_brokers", return_value={"reply": [{"device_id": "C3D4E5F6"}]})
    mocker.patch.object(TenantClient, "edit_broker", side_effect=error_with_body({"reply": {"description": "Disconnected"}}))

    result = vm_restore_command(tenant_client, {"backup_entry_id": "1@1"})

    assert result.entry_type == EntryType.ERROR
    assert "Disconnected" in result.readable_output


def test_vm_restore_command_invalid_scope(tenant_client):
    """
    Given: an unknown restore_scope.
    When: broker-tenant-vm-restore runs.
    Then: a readable error is raised.
    """
    with pytest.raises(DemistoException, match="restore_scope must be one of"):
        vm_restore_command(tenant_client, {"backup_entry_id": "1@1", "restore_scope": "all"})


SOURCE = {"device_id": "SRC1", "device_name": "broker-src", "apps": [{"name": "DB"}, {"name": "Network Scanner"}]}


def test_applet_replicate_command(mocker, tenant_client):
    """
    Given: a source with db and network_mapper active, a target with db active, and an unknown target name.
    When: broker-tenant-applet-replicate runs with no applet_names.
    Then: db is updated and network_mapper activated on the target, and the unknown target gets an error row.
    """
    target = {"device_id": "TGT1", "device_name": "broker-tgt", "apps": [{"name": "DB"}]}
    list_brokers = mocker.patch.object(TenantClient, "list_brokers", side_effect=[{"reply": [SOURCE]}, {"reply": [target]}])
    mocker.patch.object(
        TenantClient,
        "get_applet",
        side_effect=[load_fixture("applet_get_db"), {"reply": {"network_mapper_parameters": {"scan": "x"}}}],
    )
    edit_applet = mocker.patch.object(TenantClient, "edit_applet", return_value={"reply": {"status": "updating"}})
    activate_applet = mocker.patch.object(TenantClient, "activate_applet", return_value={"reply": {"status": "activating"}})

    result = applet_replicate_command(
        tenant_client, {"source_device_name": "broker-src", "target_device_names": "BROKER-TGT,broker-missing"}
    )

    assert list_brokers.call_args_list[0].args == ({"name": ["broker-src"]},)
    assert list_brokers.call_args_list[1].args == ({"name": ["BROKER-TGT", "broker-missing"]},)
    db_body = edit_applet.call_args.args[2]
    assert list(db_body["request_data"]) == ["database_connection"]
    activate_applet.assert_called_once_with(
        "TGT1", "network_mapper", {"request_data": {"network_mapper_parameters": {"scan": "x"}}}
    )
    assert [(row["applet"], row["operation"], row["fields_to_reenter"]) for row in result.outputs] == [
        ("db", "update", "password"),
        ("network_mapper", "activate", None),
    ]
    assert result.outputs[0]["source_device_id"] == "SRC1"
    assert result.outputs[0]["target_device_id"] == "TGT1"
    assert "No broker found with this device name." in result.readable_output
    assert result.entry_type == EntryType.NOTE


def test_applet_replicate_command_inactive_applet_and_source_as_target(mocker, tenant_client):
    """
    Given: an applet that is not active on the source, and the source among the targets.
    When: broker-tenant-applet-replicate runs.
    Then: every row is an error and the result is an error entry; nothing is changed.
    """
    mocker.patch.object(TenantClient, "list_brokers", side_effect=[{"reply": [SOURCE]}, {"reply": [SOURCE]}])
    activate_applet = mocker.patch.object(TenantClient, "activate_applet")

    result = applet_replicate_command(
        tenant_client, {"source_device_name": "broker-src", "target_device_names": "broker-src", "applet_names": "wec"}
    )

    activate_applet.assert_not_called()
    assert result.entry_type == EntryType.ERROR
    assert "The target is the source broker." in result.readable_output


def test_applet_replicate_command_inactive_applet_on_source(mocker, tenant_client):
    """
    Given: an applet_names value that is not active on the source.
    When: broker-tenant-applet-replicate runs.
    Then: the target row says the applet is not active on the source.
    """
    target = {"device_id": "TGT1", "device_name": "broker-tgt", "apps": []}
    mocker.patch.object(TenantClient, "list_brokers", side_effect=[{"reply": [SOURCE]}, {"reply": [target]}])

    result = applet_replicate_command(
        tenant_client, {"source_device_name": "broker-src", "target_device_names": "broker-tgt", "applet_names": "wec"}
    )

    assert result.outputs[0]["error"] == "The applet is not active on broker-src."


@pytest.mark.parametrize("reply", [None, [SOURCE, {**SOURCE, "device_id": "SRC2"}]])
def test_applet_replicate_command_source_must_be_one_broker(mocker, tenant_client, reply):
    """
    Given: a source name that matches no broker, or several.
    When: broker-tenant-applet-replicate runs.
    Then: a readable error is raised.
    """
    mocker.patch.object(TenantClient, "list_brokers", return_value={"reply": reply})
    with pytest.raises(DemistoException, match="must match exactly one broker"):
        applet_replicate_command(tenant_client, {"source_device_name": "broker-*", "target_device_names": "broker-tgt"})


def test_applet_replicate_command_nothing_to_copy(mocker, tenant_client):
    """
    Given: a source with no applet that can be copied, and no applet_names.
    When: broker-tenant-applet-replicate runs.
    Then: a readable error is raised.
    """
    source = {"device_id": "SRC1", "device_name": "broker-src", "apps": [{"name": "DSPM Fileshare"}]}
    mocker.patch.object(TenantClient, "list_brokers", return_value={"reply": [source]})
    with pytest.raises(DemistoException, match="No applet that can be copied"):
        applet_replicate_command(tenant_client, {"source_device_name": "broker-src", "target_device_names": "broker-tgt"})


# endregion
