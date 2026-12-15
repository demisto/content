import base64
import json
import re
import traceback
from collections.abc import Callable
from typing import Any

from pydantic import AnyUrl, SecretStr, validator  # pylint: disable=no-name-in-module

import demistomock as demisto
from CommonServerPython import *
from CommonServerUserPython import *

from ContentClientApiModule import *
from BaseContentApiModule import *

""" CONSTANTS """

CONTEXT_PREFIX = "PaloAltoNetworksBroker"
TENANT_BROKERS_PATH = "/public_api/v1/brokers"
APPLIANCE_API_PATH = "/public_api/v1"
DEFAULT_LIMIT = 50
MAX_NTP_SERVERS = 10
MIN_PORT = 1
MAX_PORT = 65535
CONTENT_DISPOSITION_FILENAME = re.compile(r'filename="?([^";]+)"?')
APPLIANCE_RETRYABLE_STATUS_CODES = (429, 502, 503, 504)
# Requests that start an action are sent once: a retry after a timeout or a gateway error could repeat an action
# the server already did.
SINGLE_ATTEMPT_RETRY_POLICY = RetryPolicy(max_attempts=1)  # type: ignore[call-arg]
# One tenant client serves every item of a bulk command, so a failed item (for example an unknown device ID) must not
# open the circuit and block the other items.
BULK_CIRCUIT_BREAKER_POLICY = CircuitBreakerPolicy(failure_threshold=1000)  # type: ignore[call-arg]
DISABLED_INTERFACE_TYPE = "disabled"
NO_PROXY_TYPE = "none"
STATIC_INTERFACE_TYPE = "static"

""" PARAMETERS """


class Credentials(ContentBaseModel):
    """The tenant API key ID (identifier) and API key (password)."""

    identifier: str
    password: SecretStr


class BrokerAdminPassword(ContentBaseModel):
    """The default broker admin password (username hidden in the YML)."""

    password: SecretStr | None = None


class BrokerParams(BaseParams):
    """Validated integration instance parameters."""

    url: AnyUrl
    credentials: Credentials
    broker_admin_password: BrokerAdminPassword | None = None

    @validator("url", allow_reuse=True)
    @classmethod
    def clean_url(cls, value: Any) -> str:  # pylint: disable=no-self-argument
        """Remove a trailing forward slash from the Tenant URL."""
        return str(value).rstrip("/")

    @property
    def default_admin_password(self) -> str | None:
        """The default broker admin password, if configured."""
        if self.broker_admin_password and self.broker_admin_password.password:
            return self.broker_admin_password.password.get_secret_value()
        return None


class BrokerExecutionConfig(BaseExecutionConfig):
    """Holds the executed command, the validated parameters, and the raw command arguments."""

    @property
    def params(self) -> BrokerParams:
        """The validated integration parameters."""
        return BrokerParams(**self._raw_params)

    @property
    def args(self) -> dict[str, Any]:
        """The raw command arguments."""
        return self._raw_args


""" CLIENTS """


class BrokerContentClient(ContentClient):
    """ContentClient with a single-attempt request for the endpoints that start an action."""

    def _http_request_once(self, **kwargs: Any) -> Any:
        """Send the request with no retry (ContentClient retries timeouts whatever the retry status codes are)."""
        retry_policy = self._retry_policy
        self._retry_policy = SINGLE_ATTEMPT_RETRY_POLICY
        try:
            return self._http_request(**kwargs)
        finally:
            self._retry_policy = retry_policy


class TenantClient(BrokerContentClient):
    """Client for the Broker VM tenant-side API (https://api-<tenant>/public_api/v1/brokers)."""

    def __init__(self, base_url: str, api_key: str, api_key_id: str, verify: bool, proxy: bool):
        super().__init__(
            base_url=base_url,
            verify=verify,
            proxy=proxy,
            headers={"Authorization": api_key, "x-xdr-auth-id": api_key_id, "Content-Type": "application/json"},
            circuit_breaker=BULK_CIRCUIT_BREAKER_POLICY,
            client_name="BrokerTenantClient",
            diagnostic_mode=is_debug_mode(),
        )

    def list_brokers(self, filters: dict[str, list[str]]) -> dict[str, Any]:
        """GET /brokers/ with the filters as a JSON body (the API rejects a query string)."""
        body = {"request_data": filters} if filters else {}
        return self._http_request(method="GET", url_suffix=f"{TENANT_BROKERS_PATH}/", json_data=body)

    def edit_broker(self, device_id: str, fields: dict[str, Any]) -> dict[str, Any]:
        """POST /brokers/{device_id}/ to change broker settings."""
        return self._http_request(
            method="POST", url_suffix=f"{TENANT_BROKERS_PATH}/{device_id}/", json_data={"request_data": fields}
        )

    def remove_broker(self, device_id: str) -> dict[str, Any]:
        """POST /brokers/{device_id}/delete/ to remove a broker from the tenant (sent once)."""
        return self._http_request_once(method="POST", url_suffix=f"{TENANT_BROKERS_PATH}/{device_id}/delete/")

    def reboot_broker(self, device_id: str) -> dict[str, Any]:
        """POST /brokers/{device_id}/reboot/ (sent once)."""
        return self._http_request_once(method="POST", url_suffix=f"{TENANT_BROKERS_PATH}/{device_id}/reboot/")

    def shutdown_broker(self, device_id: str) -> dict[str, Any]:
        """POST /brokers/{device_id}/shutdown/ (sent once)."""
        return self._http_request_once(method="POST", url_suffix=f"{TENANT_BROKERS_PATH}/{device_id}/shutdown/")

    def upgrade_broker(self, device_id: str) -> dict[str, Any]:
        """POST /brokers/{device_id}/upgrade/ (sent once)."""
        return self._http_request_once(method="POST", url_suffix=f"{TENANT_BROKERS_PATH}/{device_id}/upgrade/")

    def generate_registration_token(self) -> dict[str, Any]:
        """POST /brokers/registration_token/."""
        return self._http_request(method="POST", url_suffix=f"{TENANT_BROKERS_PATH}/registration_token/")

    def get_action_status(self, action_id: str) -> dict[str, Any]:
        """GET /brokers/action_status/{action_id}/."""
        return self._http_request(method="GET", url_suffix=f"{TENANT_BROKERS_PATH}/action_status/{action_id}/")

    def get_install_image(self, image_type: str) -> dict[str, Any]:
        """GET /brokers/images/ with the image type as a JSON body."""
        return self._http_request(
            method="GET", url_suffix=f"{TENANT_BROKERS_PATH}/images/", json_data={"request_data": {"type": image_type}}
        )

    def generate_log_bundle(self, device_id: str) -> dict[str, Any]:
        """POST /brokers/{device_id}/logs/generate/."""
        return self._http_request(method="POST", url_suffix=f"{TENANT_BROKERS_PATH}/{device_id}/logs/generate/")

    def get_log_bundle_status(self, device_id: str) -> dict[str, Any]:
        """GET /brokers/{device_id}/logs/status/."""
        return self._http_request(method="GET", url_suffix=f"{TENANT_BROKERS_PATH}/{device_id}/logs/status/")

    def download_log_bundle(self, device_id: str) -> Any:
        """GET /brokers/{device_id}/logs/download/ and return the raw response (binary)."""
        return self._http_request(
            method="GET", url_suffix=f"{TENANT_BROKERS_PATH}/{device_id}/logs/download/", resp_type="response"
        )

    def get_applet(self, device_id: str, applet_name: str) -> dict[str, Any]:
        """GET /brokers/{device_id}/applets/{applet_name}/."""
        return self._http_request(method="GET", url_suffix=f"{TENANT_BROKERS_PATH}/{device_id}/applets/{applet_name}/")

    def edit_applet(self, device_id: str, applet_name: str, body: dict[str, Any]) -> dict[str, Any]:
        """POST /brokers/{device_id}/applets/{applet_name}/config/."""
        return self._http_request(
            method="POST", url_suffix=f"{TENANT_BROKERS_PATH}/{device_id}/applets/{applet_name}/config/", json_data=body
        )

    def activate_applet(self, device_id: str, applet_name: str, body: dict[str, Any]) -> dict[str, Any]:
        """POST /brokers/{device_id}/applets/{applet_name}/activate/."""
        return self._http_request(
            method="POST", url_suffix=f"{TENANT_BROKERS_PATH}/{device_id}/applets/{applet_name}/activate/", json_data=body
        )

    def deactivate_applet(self, device_id: str, applet_name: str, save_config: bool) -> dict[str, Any]:
        """POST /brokers/{device_id}/applets/{applet_name}/deactivate/."""
        return self._http_request(
            method="POST",
            url_suffix=f"{TENANT_BROKERS_PATH}/{device_id}/applets/{applet_name}/deactivate/",
            json_data={"save_config": save_config},
        )

    def download_wef_cert(self, device_id: str, password: str) -> Any:
        """POST /brokers/{device_id}/applets/wec/wef_cert/ and return the raw response (binary PFX)."""
        return self._http_request(
            method="POST",
            url_suffix=f"{TENANT_BROKERS_PATH}/{device_id}/applets/wec/wef_cert/",
            json_data={"request_data": {"password": password}},
            resp_type="response",
        )

    def network_mapper_scan_now(self, device_id: str) -> dict[str, Any]:
        """POST /brokers/{device_id}/applets/network_mapper/scan_now/."""
        return self._http_request(method="POST", url_suffix=f"{TENANT_BROKERS_PATH}/{device_id}/applets/network_mapper/scan_now/")


class ApplianceClient(BrokerContentClient):
    """Client for one broker's on-appliance API (https://<broker_address>/public_api/v1)."""

    def __init__(self, broker_address: str, verify: bool, proxy: bool):
        super().__init__(
            base_url=f"https://{broker_address.removeprefix('https://').removeprefix('http://').strip('/')}",
            verify=verify,
            proxy=proxy,
            headers={"Content-Type": "application/json"},
            retry_policy=RetryPolicy(retryable_status_codes=APPLIANCE_RETRYABLE_STATUS_CODES),  # type: ignore[call-arg]
            client_name="BrokerApplianceClient",
            diagnostic_mode=is_debug_mode(),
        )
        self._token: str | None = None

    def _bearer_headers(self) -> dict[str, str]:
        """The Authorization header with the token from authenticate()."""
        if not self._token:
            raise DemistoException("The broker access token was not obtained before the call.")
        return {"Authorization": f"Bearer {self._token}"}

    def reset_initial_password(self, current_password: str, new_password: str) -> dict[str, Any]:
        """POST /auth/reset-initial-password (no Bearer; the factory password is the credential; sent once)."""
        return self._http_request_once(
            method="POST",
            url_suffix=f"{APPLIANCE_API_PATH}/auth/reset-initial-password",
            json_data={"current_password": current_password, "new_password": new_password},
        )

    def generate_token(self, password: str) -> dict[str, Any]:
        """POST /auth/token (no Bearer; the admin password is the credential)."""
        return self._http_request(method="POST", url_suffix=f"{APPLIANCE_API_PATH}/auth/token", json_data={"password": password})

    def authenticate(self, password: str) -> None:
        """Get a 10-minute token and keep it for the following calls of this client."""
        response = self.generate_token(password)
        token = (response.get("reply") or {}).get("api_key")
        if not token:
            raise DemistoException("The broker did not return an access token.")
        self._token = token

    def register(self, token: str, enforced: bool, keep_persistence: bool) -> dict[str, Any]:
        """POST /register (sent once)."""
        return self._http_request_once(
            method="POST",
            url_suffix=f"{APPLIANCE_API_PATH}/register",
            headers=self._bearer_headers(),
            json_data={"token": token, "enforced": enforced, "keep_persistence": keep_persistence},
        )

    def issue_log_bundle(self) -> Any:
        """POST /logs and return the raw response (binary)."""
        return self._http_request(
            method="POST", url_suffix=f"{APPLIANCE_API_PATH}/logs", headers=self._bearer_headers(), resp_type="response"
        )

    def set_network_interface(self, body: dict[str, Any]) -> dict[str, Any]:
        """POST /network/interface."""
        return self._http_request(
            method="POST", url_suffix=f"{APPLIANCE_API_PATH}/network/interface", headers=self._bearer_headers(), json_data=body
        )

    def set_internal_subnet(self, docker_subnet: str) -> dict[str, Any]:
        """POST /network/internal_subnet."""
        return self._http_request(
            method="POST",
            url_suffix=f"{APPLIANCE_API_PATH}/network/internal_subnet",
            headers=self._bearer_headers(),
            json_data={"docker_subnet": docker_subnet},
        )

    def set_proxy(self, body: dict[str, Any]) -> dict[str, Any]:
        """POST /network/proxy."""
        return self._http_request(
            method="POST", url_suffix=f"{APPLIANCE_API_PATH}/network/proxy", headers=self._bearer_headers(), json_data=body
        )

    def set_ntp(self, ntp_servers: list[str]) -> dict[str, Any]:
        """POST /network/ntp."""
        return self._http_request(
            method="POST",
            url_suffix=f"{APPLIANCE_API_PATH}/network/ntp",
            headers=self._bearer_headers(),
            json_data={"ntp": ntp_servers},
        )

    def set_ssl_certificate(self, body: dict[str, Any]) -> dict[str, Any]:
        """POST /network/ssl_certificate."""
        return self._http_request(
            method="POST",
            url_suffix=f"{APPLIANCE_API_PATH}/network/ssl_certificate",
            headers=self._bearer_headers(),
            json_data=body,
        )

    def set_trusted_ca(self, ca_bundle_base64: str) -> dict[str, Any]:
        """POST /network/trusted_ca."""
        return self._http_request(
            method="POST",
            url_suffix=f"{APPLIANCE_API_PATH}/network/trusted_ca",
            headers=self._bearer_headers(),
            json_data={"file": ca_bundle_base64},
        )


""" HELPERS """


def extract_error_message(error: Exception) -> str:
    """Return the API's error text (tenant `reply.description`, appliance `error`), or the exception text."""
    response = getattr(error, "response", None)
    if response is not None:
        try:
            body = response.json()
        except Exception:
            body = None
        if isinstance(body, dict):
            reply = body.get("reply")
            if isinstance(reply, dict) and reply.get("description"):
                return str(reply["description"])
            if body.get("error"):
                return str(body["error"])
    return str(error)


def run_for_each(items: list[str], operation: Callable[[str], dict[str, Any]], item_label: str) -> list[dict[str, Any]]:
    """Run an operation for every item; a failure is recorded in that item's row and does not stop the others.

    Args:
        items: The device IDs, action IDs, or broker addresses.
        operation: Called once per item; returns the item's result fields.
        item_label: The label of the item column (for example "Device ID").

    Returns:
        One row per item: the result fields, or an "Error" field.
    """
    rows: list[dict[str, Any]] = []
    for item in items:
        try:
            rows.append({item_label: item, **operation(item)})
        except Exception as error:
            demisto.debug(f"[Bulk] {item_label} {item} failed: {traceback.format_exc()}")
            rows.append({item_label: item, "Error": extract_error_message(error)})
    return rows


def successful_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The rows without an error."""
    return [row for row in rows if "Error" not in row]


def read_war_room_file(entry_id: str, arg_name: str) -> str:
    """Read a War Room file entry as text, with entry-ID-specific errors."""
    try:
        file_info = demisto.getFilePath(entry_id)
    except Exception as error:
        raise DemistoException(f"Could not find the War Room entry '{entry_id}' given in {arg_name}.") from error
    if not file_info or not file_info.get("path"):
        raise DemistoException(f"The War Room entry '{entry_id}' given in {arg_name} is not a file.")
    try:
        with open(file_info["path"], encoding="utf-8") as file:
            return file.read()
    except (OSError, UnicodeDecodeError) as error:
        raise DemistoException(f"Could not read the file of War Room entry '{entry_id}' given in {arg_name}.") from error


def resolve_text_input(args: dict[str, Any], text_arg: str, entry_id_arg: str) -> str | None:
    """Return the value of a pasted-text argument or of its War Room file entry ID argument."""
    text = args.get(text_arg)
    entry_id = args.get(entry_id_arg)
    if text and entry_id:
        raise DemistoException(f"Give either {text_arg} or {entry_id_arg}, not both.")
    if entry_id:
        return read_war_room_file(entry_id, entry_id_arg)
    return text or None


def validate_port(value: Any, arg_name: str) -> int | None:
    """Parse a port argument and check it is within 1-65535."""
    port = arg_to_number(value, arg_name=arg_name)
    if port is not None and not MIN_PORT <= port <= MAX_PORT:
        raise DemistoException(f"{arg_name} must be between {MIN_PORT} and {MAX_PORT}, got {port}.")
    return port


def file_name_from_response(response: Any, fallback: str) -> str:
    """The file name from the Content-Disposition header, or the fallback."""
    disposition = response.headers.get("Content-Disposition") or ""
    match = CONTENT_DISPOSITION_FILENAME.search(disposition)
    return match.group(1) if match else fallback


def build_bulk_results(
    rows: list[dict[str, Any]],
    title: str,
    outputs_prefix: str | None = None,
    outputs: list[dict[str, Any]] | None = None,
    outputs_key_field: str | list[str] | None = None,
) -> CommandResults:
    """Build a per-item result table, with optional context outputs; an error entry when every item failed."""
    headers = list(dict.fromkeys(key for row in rows for key in row))
    all_failed = bool(rows) and not successful_rows(rows)
    return CommandResults(
        readable_output=tableToMarkdown(title, rows, headers=headers, removeNull=True),
        outputs_prefix=f"{CONTEXT_PREFIX}.{outputs_prefix}" if outputs_prefix and outputs else None,
        outputs_key_field=outputs_key_field if outputs else None,
        outputs=outputs or None,
        raw_response=rows,
        entry_type=EntryType.ERROR if all_failed else EntryType.NOTE,
    )


def mark_errors_if_all_failed(results: list[CommandResults | dict[str, Any]]) -> list[CommandResults | dict[str, Any]]:
    """Turn the failure entries of a download command into error entries when no file was downloaded."""
    failures = [result for result in results if isinstance(result, CommandResults)]
    if failures and len(failures) == len(results):
        for failure in failures:
            failure.entry_type = EntryType.ERROR
    return results


""" TENANT COMMANDS """


def test_module(client: TenantClient) -> str:
    """Check the tenant connection with the broker list call."""
    try:
        demisto.debug("[Test Module] Listing brokers to check the tenant connection.")
        client.list_brokers({})
    except ContentClientAuthenticationError:
        demisto.debug(traceback.format_exc())
        return "Authorization Error: verify the API Key, the API Key ID, and that the key's role has Broker Service View/Edit."
    return "ok"


def vm_list_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-vm-list: list brokers, optionally filtered by ID or name."""
    all_results = argToBoolean(args.get("all_results", "false"))
    limit = arg_to_number(args.get("limit", DEFAULT_LIMIT), arg_name="limit") or DEFAULT_LIMIT
    if limit <= 0:
        raise DemistoException(f"limit must be a positive number, got {limit}.")
    filters: dict[str, list[str]] = {}
    if device_ids := argToList(args.get("device_ids")):
        filters["id"] = device_ids
    if device_names := argToList(args.get("device_names")):
        filters["name"] = device_names

    response = client.list_brokers(filters)
    brokers = response.get("reply") or []  # A filtered request with no match returns null.
    if not all_results:
        brokers = brokers[:limit]
    if not brokers:
        return CommandResults(readable_output="No brokers found.", raw_response=response)

    rows = [
        {
            "Device ID": broker.get("device_id"),
            "Name": broker.get("device_name"),
            "Status": broker.get("status"),
            "Version": broker.get("version"),
            "Configuration Status": broker.get("configuration_status"),
            "External Interface": broker.get("external_interface"),
            "FQDN": broker.get("fqdn"),
            "CPU Usage": broker.get("cpu_usage"),
            "Memory Usage": broker.get("memory_usage"),
            "Disk Usage": broker.get("disk_usage"),
            "Last Seen": broker.get("last_seen"),
            "Applets": ", ".join(str(app.get("name")) for app in broker.get("apps") or [] if app.get("name")),
        }
        for broker in brokers
    ]
    return CommandResults(
        readable_output=tableToMarkdown("Broker VMs", rows, headers=list(rows[0].keys()), removeNull=True),
        outputs_prefix=f"{CONTEXT_PREFIX}.VM",
        outputs_key_field="device_id",
        outputs=brokers,
        raw_response=response,
    )


def build_proxy_fields(args: dict[str, Any]) -> dict[str, Any]:
    """The `proxy` object of the edit-broker body, from the given proxy arguments."""
    proxy: dict[str, Any] = {}
    if proxy_type := args.get("proxy_type"):
        proxy["type"] = proxy_type
    if proxy_host := args.get("proxy_host"):
        proxy["host"] = proxy_host
    if (proxy_port := validate_port(args.get("proxy_port"), "proxy_port")) is not None:
        proxy["port"] = str(proxy_port)
    if proxy_user := args.get("proxy_user"):
        proxy["user"] = proxy_user
    if proxy_password := args.get("proxy_password"):
        proxy["pass"] = proxy_password
    return proxy


def build_upgrade_window(args: dict[str, Any]) -> dict[str, Any]:
    """The `upgrade_window` object of the edit-broker body, from the given upgrade arguments."""
    window: dict[str, Any] = {}
    if days := argToList(args.get("upgrade_days")):
        window["days"] = days
    for arg_name, field in (
        ("upgrade_start_time", "start_time"),
        ("upgrade_end_time", "end_time"),
        ("upgrade_timezone", "timezone"),
        ("upgrade_schedule", "schedule"),
    ):
        if value := args.get(arg_name):
            window[field] = value
    return window


def build_custom_ca(args: dict[str, Any]) -> dict[str, Any]:
    """The `custom_ca` object of the edit-broker body, from the given CA arguments."""
    custom_ca: dict[str, Any] = {}
    if cert := resolve_text_input(args, "custom_ca_certificate", "custom_ca_certificate_entry_id"):
        custom_ca["cert"] = cert
    if name := args.get("custom_ca_name"):
        custom_ca["name"] = name
    if details := args.get("custom_ca_details"):
        custom_ca["details"] = details
    return custom_ca


def build_broker_update_fields(args: dict[str, Any]) -> dict[str, Any]:
    """Build the edit-broker `request_data` from the given arguments only (omitted fields stay unchanged)."""
    fields: dict[str, Any] = {}
    for arg_name in ("name", "fqdn", "internal_network", "welcome_message"):
        if value := args.get(arg_name):
            fields[arg_name] = value
    if file_name := args.get("ssl_certificate_file_name"):
        fields["ssl_crt_file_name"] = file_name
    if key_file_name := args.get("ssl_key_file_name"):
        fields["ssl_key_file_name"] = key_file_name
    if broker_ui_password := args.get("broker_ui_password"):
        fields["broker_ui_password"] = broker_ui_password
    if (webui_port := validate_port(args.get("webui_port"), "webui_port")) is not None:
        fields["webui_port"] = str(webui_port)
    if ntp_servers := argToList(args.get("ntp_servers")):
        fields["ntp"] = ntp_servers
    if ssh_keys := argToList(args.get("ssh_keys")):
        fields["ssh_keys"] = ssh_keys
    for arg_name in ("auto_upgrade", "allow_monitoring", "ssh_enabled"):
        if args.get(arg_name) is not None:
            fields[arg_name] = argToBoolean(args[arg_name])
    if ssl_certificate := resolve_text_input(args, "ssl_certificate", "ssl_certificate_entry_id"):
        fields["ssl_crt"] = ssl_certificate
    if ssl_key := resolve_text_input(args, "ssl_key", "ssl_key_entry_id"):
        fields["ssl_key"] = ssl_key
    if proxy := build_proxy_fields(args):
        fields["proxy"] = proxy
    if upgrade_window := build_upgrade_window(args):
        fields["upgrade_window"] = upgrade_window
    if custom_ca := build_custom_ca(args):
        fields["custom_ca"] = custom_ca
    return fields


def vm_update_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-vm-update: change broker settings; returns the action ID right away."""
    fields = build_broker_update_fields(args)
    if not fields:
        raise DemistoException("Give at least one setting to change.")
    rows = run_for_each(
        argToList(args.get("device_ids")),
        lambda device_id: {"Action ID": (client.edit_broker(device_id, fields).get("reply") or {}).get("action_id")},
        "Device ID",
    )
    outputs = [{"device_id": row["Device ID"], "action_id": row["Action ID"]} for row in successful_rows(rows)]
    return build_bulk_results(rows, "Broker Update", "Action", outputs, "action_id")


def vm_delete_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-vm-delete: remove brokers from the tenant."""

    def remove(device_id: str) -> dict[str, Any]:
        client.remove_broker(device_id)
        return {"Result": "Removed"}

    rows = run_for_each(argToList(args.get("device_ids")), remove, "Device ID")
    return build_bulk_results(rows, "Broker Removal")


def run_lifecycle_action(action: Callable[[str], dict[str, Any]], device_ids: list[str], title: str) -> CommandResults:
    """Run a reboot, shutdown, or upgrade per device and return the action IDs."""
    rows = run_for_each(
        device_ids, lambda device_id: {"Action ID": (action(device_id).get("reply") or {}).get("action_id")}, "Device ID"
    )
    outputs = [{"device_id": row["Device ID"], "action_id": row["Action ID"]} for row in successful_rows(rows)]
    return build_bulk_results(rows, title, "Action", outputs, "action_id")


def vm_reboot_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-vm-reboot."""
    return run_lifecycle_action(client.reboot_broker, argToList(args.get("device_ids")), "Broker Reboot")


def vm_shutdown_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-vm-shutdown."""
    return run_lifecycle_action(client.shutdown_broker, argToList(args.get("device_ids")), "Broker Shutdown")


def vm_upgrade_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-vm-upgrade."""
    return run_lifecycle_action(client.upgrade_broker, argToList(args.get("device_ids")), "Broker Upgrade")


def registration_token_create_command(client: TenantClient) -> CommandResults:
    """broker-tenant-registration-token-create."""
    response = client.generate_registration_token()
    token = (response.get("reply") or {}).get("token")
    return CommandResults(
        readable_output=tableToMarkdown("Broker Registration Token", {"Token": token}),
        outputs_prefix=f"{CONTEXT_PREFIX}.RegistrationToken",
        outputs={"token": token},
        raw_response=response,
    )


def action_status_get_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-action-status-get."""
    rows = run_for_each(
        argToList(args.get("action_ids")),
        lambda action_id: {"Status": (client.get_action_status(action_id).get("reply") or {}).get("status")},
        "Action ID",
    )
    outputs = [{"action_id": row["Action ID"], "status": row["Status"]} for row in successful_rows(rows)]
    return build_bulk_results(rows, "Broker Action Status", "Action", outputs, "action_id")


def install_image_get_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-install-image-get."""
    response = client.get_install_image(args.get("image_type", ""))
    image = response.get("reply") or {}
    readable = {
        "Image Type": image.get("image_type"),
        "Version": image.get("version"),
        "File Name": image.get("file_name"),
        "Download URL": f"[{image.get('file_name')}]({image.get('download_url')})" if image.get("download_url") else None,
    }
    return CommandResults(
        readable_output=tableToMarkdown("Broker VM Install Image", readable, headers=list(readable.keys()), removeNull=True),
        outputs_prefix=f"{CONTEXT_PREFIX}.InstallImage",
        outputs=image,
        raw_response=response,
    )


def log_bundle_generate_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-log-bundle-generate."""
    rows = run_for_each(
        argToList(args.get("device_ids")),
        lambda device_id: {"Code": (client.generate_log_bundle(device_id).get("reply") or {}).get("code")},
        "Device ID",
    )
    outputs = [{"device_id": row["Device ID"], "code": row["Code"]} for row in successful_rows(rows)]
    return build_bulk_results(rows, "Broker Log Bundle Request", "LogBundle", outputs, "device_id")


def log_bundle_status_get_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-log-bundle-status-get."""
    outputs: list[dict[str, Any]] = []

    def get_status(device_id: str) -> dict[str, Any]:
        reply = client.get_log_bundle_status(device_id).get("reply") or {}
        outputs.append({"device_id": device_id, **reply})
        return {
            "Code": reply.get("code"),
            "Ready": reply.get("status"),
            "Collection Time": reply.get("log_collection_time"),
            "Bundle ID": reply.get("bundle_id"),
        }

    rows = run_for_each(argToList(args.get("device_ids")), get_status, "Device ID")
    return build_bulk_results(rows, "Broker Log Bundle Status", "LogBundle", outputs, "device_id")


def log_bundle_download_command(client: TenantClient, args: dict[str, Any]) -> list[CommandResults | dict[str, Any]]:
    """broker-tenant-log-bundle-download: one War Room file per broker."""
    results: list[CommandResults | dict[str, Any]] = []
    for device_id in argToList(args.get("device_ids")):
        try:
            response = client.download_log_bundle(device_id)
            results.append(fileResult(file_name_from_response(response, f"{device_id}_log_bundle.tar.gz"), response.content))
        except Exception as error:
            demisto.debug(f"[Bulk] Log bundle download for {device_id} failed: {traceback.format_exc()}")
            results.append(
                CommandResults(
                    readable_output=f"Could not download the log bundle of {device_id}: {extract_error_message(error)}"
                )
            )
    return mark_errors_if_all_failed(results)


def applet_get_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-applet-get."""
    applet_name = args.get("applet_name", "")
    outputs: list[dict[str, Any]] = []

    def get_applet(device_id: str) -> dict[str, Any]:
        reply = client.get_applet(device_id, applet_name).get("reply") or {}
        outputs.append(reply)
        configuration = {key: value for key, value in reply.items() if key not in ("device_id", "applet")}
        return {"Applet": reply.get("applet", applet_name), "Configuration": json.dumps(configuration)}

    rows = run_for_each(argToList(args.get("device_ids")), get_applet, "Device ID")
    return build_bulk_results(rows, f"Broker Applet: {applet_name}", "Applet", outputs, ["device_id", "applet"])


def parse_applet_config(config_json: str) -> dict[str, Any]:
    """Parse config_json and wrap it in `request_data` when the given JSON has no such key."""
    try:
        config = json.loads(config_json)
    except json.JSONDecodeError as error:
        raise DemistoException(f"config_json is not valid JSON: {error}") from error
    if not isinstance(config, dict):
        raise DemistoException(f"config_json must be a JSON object, got {type(config).__name__}.")
    return config if "request_data" in config else {"request_data": config}


def applet_update_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-applet-update."""
    applet_name = args.get("applet_name", "")
    body = parse_applet_config(args.get("config_json", ""))
    rows = run_for_each(
        argToList(args.get("device_ids")),
        lambda device_id: {
            "Applet": applet_name,
            "Status": (client.edit_applet(device_id, applet_name, body).get("reply") or {}).get("status"),
        },
        "Device ID",
    )
    return build_bulk_results(rows, f"Broker Applet Update: {applet_name}")


def applet_activate_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-applet-activate."""
    applet_name = args.get("applet_name", "")
    body = parse_applet_config(args.get("config_json", ""))
    rows = run_for_each(
        argToList(args.get("device_ids")),
        lambda device_id: {
            "Applet": applet_name,
            "Status": (client.activate_applet(device_id, applet_name, body).get("reply") or {}).get("status"),
        },
        "Device ID",
    )
    return build_bulk_results(rows, f"Broker Applet Activation: {applet_name}")


def applet_deactivate_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-applet-deactivate."""
    applet_name = args.get("applet_name", "")
    save_config = argToBoolean(args.get("save_config", "true"))

    def deactivate(device_id: str) -> dict[str, Any]:
        client.deactivate_applet(device_id, applet_name, save_config)
        return {"Applet": applet_name, "Result": "Deactivated"}

    rows = run_for_each(argToList(args.get("device_ids")), deactivate, "Device ID")
    return build_bulk_results(rows, f"Broker Applet Deactivation: {applet_name}")


def wef_certificate_download_command(client: TenantClient, args: dict[str, Any]) -> list[CommandResults | dict[str, Any]]:
    """broker-tenant-wef-certificate-download: one PFX file per broker."""
    password = args.get("password", "")
    results: list[CommandResults | dict[str, Any]] = []
    for device_id in argToList(args.get("device_ids")):
        try:
            response = client.download_wef_cert(device_id, password)
            results.append(fileResult(file_name_from_response(response, f"{device_id}-wef-cert.pfx"), response.content))
        except Exception as error:
            demisto.debug(f"[Bulk] WEF certificate download for {device_id} failed: {traceback.format_exc()}")
            results.append(
                CommandResults(
                    readable_output=f"Could not download the WEF certificate of {device_id}: {extract_error_message(error)}"
                )
            )
    return mark_errors_if_all_failed(results)


def network_mapper_scan_run_command(client: TenantClient, args: dict[str, Any]) -> CommandResults:
    """broker-tenant-network-mapper-scan-run."""

    def scan(device_id: str) -> dict[str, Any]:
        client.network_mapper_scan_now(device_id)
        return {"Result": "Scan started"}

    rows = run_for_each(argToList(args.get("device_ids")), scan, "Device ID")
    return build_bulk_results(rows, "Network Mapper Scan")


""" APPLIANCE COMMANDS """


def resolve_admin_password(args: dict[str, Any], params: BrokerParams) -> str:
    """The admin_password argument, or the Default Broker Admin Password setting."""
    password = args.get("admin_password") or params.default_admin_password
    if not password:
        raise DemistoException("Set Default Broker Admin Password in the instance settings, or give admin_password.")
    return password


def run_on_appliances(
    args: dict[str, Any],
    params: BrokerParams,
    operation: Callable[[ApplianceClient], dict[str, Any]],
    authenticate: bool = True,
) -> list[dict[str, Any]]:
    """Run an operation on every broker address with its own client; one result row per broker."""
    password = resolve_admin_password(args, params) if authenticate else ""

    def run(broker_address: str) -> dict[str, Any]:
        client = ApplianceClient(broker_address, verify=params.verify, proxy=params.proxy)
        if authenticate:
            client.authenticate(password)
        return operation(client)

    return run_for_each(argToList(args.get("broker_addresses")), run, "Broker Address")


def initial_password_reset_command(args: dict[str, Any], params: BrokerParams) -> CommandResults:
    """broker-appliance-initial-password-reset (does not use the default admin password)."""
    current_password = args.get("current_password", "")
    new_password = args.get("new_password", "")

    def reset(client: ApplianceClient) -> dict[str, Any]:
        client.reset_initial_password(current_password, new_password)
        return {"Result": "Success"}

    rows = run_on_appliances(args, params, reset, authenticate=False)
    return build_bulk_results(rows, "Broker Initial Password Reset")


def token_create_command(args: dict[str, Any], params: BrokerParams) -> CommandResults:
    """broker-appliance-token-create: the token is shown in the War Room."""
    password = resolve_admin_password(args, params)
    rows = run_on_appliances(
        args,
        params,
        lambda client: {"Token": (client.generate_token(password).get("reply") or {}).get("api_key")},
        authenticate=False,
    )
    outputs = [{"broker_address": row["Broker Address"], "api_key": row["Token"]} for row in successful_rows(rows)]
    return build_bulk_results(rows, "Broker Access Token", "ApplianceToken", outputs, "broker_address")


def register_command(args: dict[str, Any], params: BrokerParams) -> CommandResults:
    """broker-appliance-register."""
    registration_token = args.get("registration_token", "")
    enforced = argToBoolean(args.get("enforced", "false"))
    keep_persistence = argToBoolean(args.get("keep_persistence", "false"))
    rows = run_on_appliances(
        args,
        params,
        lambda client: {
            "Device ID": (client.register(registration_token, enforced, keep_persistence).get("reply") or {}).get("device_id")
        },
    )
    outputs = [{"broker_address": row["Broker Address"], "device_id": row["Device ID"]} for row in successful_rows(rows)]
    return build_bulk_results(rows, "Broker Registration", "ApplianceRegistration", outputs, "broker_address")


def appliance_log_bundle_download_command(args: dict[str, Any], params: BrokerParams) -> list[CommandResults | dict[str, Any]]:
    """broker-appliance-log-bundle-download: one War Room file per broker."""
    password = resolve_admin_password(args, params)
    results: list[CommandResults | dict[str, Any]] = []
    for broker_address in argToList(args.get("broker_addresses")):
        try:
            client = ApplianceClient(broker_address, verify=params.verify, proxy=params.proxy)
            client.authenticate(password)
            response = client.issue_log_bundle()
            results.append(fileResult(file_name_from_response(response, f"broker_log_{broker_address}.tar.gz"), response.content))
        except Exception as error:
            demisto.debug(f"[Bulk] Log bundle download from {broker_address} failed: {traceback.format_exc()}")
            results.append(
                CommandResults(
                    readable_output=f"Could not download the log bundle of {broker_address}: {extract_error_message(error)}"
                )
            )
    return mark_errors_if_all_failed(results)


def build_interface_body(args: dict[str, Any]) -> dict[str, Any]:
    """The network interface body; `disabled` is sent as the empty string."""
    interface_type = args.get("interface_type", "")
    if interface_type == STATIC_INTERFACE_TYPE and not (args.get("address") and args.get("netmask")):
        raise DemistoException("interface_type static requires address and netmask.")
    return {
        "interface_type": "" if interface_type == DISABLED_INTERFACE_TYPE else interface_type,
        "name": args.get("interface_name", ""),
        "address": args.get("address", ""),
        "netmask": args.get("netmask", ""),
        "gateway": args.get("gateway", ""),
        "dns": argToList(args.get("dns_servers")),
        "is_admin": argToBoolean(args.get("is_admin", "false")),
    }


def network_interface_update_command(args: dict[str, Any], params: BrokerParams) -> CommandResults:
    """broker-appliance-network-interface-update."""
    body = build_interface_body(args)

    def update(client: ApplianceClient) -> dict[str, Any]:
        client.set_network_interface(body)
        return {"Result": "Success"}

    return build_bulk_results(run_on_appliances(args, params, update), "Broker Network Interface Update")


def internal_subnet_update_command(args: dict[str, Any], params: BrokerParams) -> CommandResults:
    """broker-appliance-internal-subnet-update."""
    docker_subnet = args.get("docker_subnet", "")

    def update(client: ApplianceClient) -> dict[str, Any]:
        client.set_internal_subnet(docker_subnet)
        return {"Result": "Success"}

    return build_bulk_results(run_on_appliances(args, params, update), "Broker Internal Subnet Update")


def build_appliance_proxy_body(args: dict[str, Any]) -> dict[str, Any]:
    """The appliance proxy body: `none` is sent as "", `user` only when given, and `pwd` follows keep / clear / set."""
    proxy_type = args.get("proxy_type", "")
    if proxy_type == NO_PROXY_TYPE:
        return {"proxy_type": ""}
    proxy_host = args.get("proxy_host")
    proxy_port = validate_port(args.get("proxy_port"), "proxy_port")
    if not proxy_host or proxy_port is None:
        raise DemistoException("proxy_host and proxy_port are required when proxy_type is not none.")
    body: dict[str, Any] = {"proxy_type": proxy_type, "host": proxy_host, "port": proxy_port}
    if proxy_user := args.get("proxy_user"):
        body["user"] = proxy_user
    if argToBoolean(args.get("clear_proxy_password", "false")):
        body["pwd"] = ""
    elif proxy_password := args.get("proxy_password"):
        body["pwd"] = proxy_password
    return body


def proxy_update_command(args: dict[str, Any], params: BrokerParams) -> CommandResults:
    """broker-appliance-proxy-update."""
    body = build_appliance_proxy_body(args)

    def update(client: ApplianceClient) -> dict[str, Any]:
        client.set_proxy(body)
        return {"Result": "Success"}

    return build_bulk_results(run_on_appliances(args, params, update), "Broker Proxy Update")


def ntp_update_command(args: dict[str, Any], params: BrokerParams) -> CommandResults:
    """broker-appliance-ntp-update."""
    ntp_servers = argToList(args.get("ntp_servers"))
    if not 1 <= len(ntp_servers) <= MAX_NTP_SERVERS:
        raise DemistoException(f"ntp_servers takes 1 to {MAX_NTP_SERVERS} servers, got {len(ntp_servers)}.")

    def update(client: ApplianceClient) -> dict[str, Any]:
        client.set_ntp(ntp_servers)
        return {"Result": "Success"}

    return build_bulk_results(run_on_appliances(args, params, update), "Broker NTP Update")


def to_base64(text: str) -> str:
    """Base64-encode PEM text, as the appliance expects."""
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def ssl_certificate_update_command(args: dict[str, Any], params: BrokerParams) -> CommandResults:
    """broker-appliance-ssl-certificate-update."""
    ssl_certificate = resolve_text_input(args, "ssl_certificate", "ssl_certificate_entry_id")
    ssl_key = resolve_text_input(args, "ssl_key", "ssl_key_entry_id")
    if not ssl_certificate or not ssl_key:
        raise DemistoException(
            "Give the certificate (ssl_certificate or ssl_certificate_entry_id) and the key (ssl_key or ssl_key_entry_id)."
        )
    body = {"ssl_cert": to_base64(ssl_certificate), "ssl_key": to_base64(ssl_key), "ssl_key_name": args.get("ssl_key_name", "")}

    def update(client: ApplianceClient) -> dict[str, Any]:
        client.set_ssl_certificate(body)
        return {"Result": "Success"}

    return build_bulk_results(run_on_appliances(args, params, update), "Broker SSL Certificate Update")


def trusted_ca_update_command(args: dict[str, Any], params: BrokerParams) -> CommandResults:
    """broker-appliance-trusted-ca-update."""
    ca_bundle = resolve_text_input(args, "ca_bundle", "ca_bundle_entry_id")
    if not ca_bundle:
        raise DemistoException("Give the CA bundle (ca_bundle or ca_bundle_entry_id).")
    ca_bundle_base64 = to_base64(ca_bundle)

    def update(client: ApplianceClient) -> dict[str, Any]:
        client.set_trusted_ca(ca_bundle_base64)
        return {"Result": "Success"}

    return build_bulk_results(run_on_appliances(args, params, update), "Broker Trusted CA Update")


""" MAIN """

TENANT_COMMANDS: dict[str, Callable[[TenantClient, dict[str, Any]], Any]] = {
    "broker-tenant-vm-list": vm_list_command,
    "broker-tenant-vm-update": vm_update_command,
    "broker-tenant-vm-delete": vm_delete_command,
    "broker-tenant-vm-reboot": vm_reboot_command,
    "broker-tenant-vm-shutdown": vm_shutdown_command,
    "broker-tenant-vm-upgrade": vm_upgrade_command,
    "broker-tenant-action-status-get": action_status_get_command,
    "broker-tenant-install-image-get": install_image_get_command,
    "broker-tenant-log-bundle-generate": log_bundle_generate_command,
    "broker-tenant-log-bundle-status-get": log_bundle_status_get_command,
    "broker-tenant-log-bundle-download": log_bundle_download_command,
    "broker-tenant-applet-get": applet_get_command,
    "broker-tenant-applet-update": applet_update_command,
    "broker-tenant-applet-activate": applet_activate_command,
    "broker-tenant-applet-deactivate": applet_deactivate_command,
    "broker-tenant-wef-certificate-download": wef_certificate_download_command,
    "broker-tenant-network-mapper-scan-run": network_mapper_scan_run_command,
}

APPLIANCE_COMMANDS: dict[str, Callable[[dict[str, Any], BrokerParams], Any]] = {
    "broker-appliance-initial-password-reset": initial_password_reset_command,
    "broker-appliance-token-create": token_create_command,
    "broker-appliance-register": register_command,
    "broker-appliance-log-bundle-download": appliance_log_bundle_download_command,
    "broker-appliance-network-interface-update": network_interface_update_command,
    "broker-appliance-internal-subnet-update": internal_subnet_update_command,
    "broker-appliance-proxy-update": proxy_update_command,
    "broker-appliance-ntp-update": ntp_update_command,
    "broker-appliance-ssl-certificate-update": ssl_certificate_update_command,
    "broker-appliance-trusted-ca-update": trusted_ca_update_command,
}


def main() -> None:  # pragma: no cover
    """Validate the parameters and dispatch the command."""
    execution = BrokerExecutionConfig()
    command = execution.command
    demisto.debug(f"[Main] Starting to execute {command=}.")
    try:
        params = execution.params
        args = execution.args
        if command in APPLIANCE_COMMANDS:
            return_results(APPLIANCE_COMMANDS[command](args, params))
            return

        client = TenantClient(
            base_url=str(params.url),
            api_key=params.credentials.password.get_secret_value(),
            api_key_id=params.credentials.identifier,
            verify=params.verify,
            proxy=params.proxy,
        )
        if command == "test-module":
            return_results(test_module(client))
        elif command == "broker-tenant-registration-token-create":
            return_results(registration_token_create_command(client))
        elif command in TENANT_COMMANDS:
            return_results(TENANT_COMMANDS[command](client, args))
        else:
            raise NotImplementedError(f"Command {command} is not implemented.")
    except Exception as error:
        demisto.error(traceback.format_exc())
        return_error(f"Failed to execute {command} command.\nError:\n{error}", error=error)


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
