from enum import Enum
import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
from collections.abc import Callable
from typing import Any
import requests


class CloudTypes(Enum):
    AWS = "AWS"
    AZURE = "AZURE"
    GCP = "GCP"
    OCI = "OCI"


# Provider-specific account identifier names
PROVIDER_ACCOUNT_NAMES = {
    CloudTypes.GCP.value: "Project ID",
    CloudTypes.AWS.value: "AWS Account ID",
    CloudTypes.AZURE.value: "Subscription ID",
    CloudTypes.OCI.value: "Oracle Cloud Account ID",
}

# Platform API paths
GET_CTS_ACCOUNTS_TOKEN = "/cts/accounts/token"
GET_ONBOARDING_ACCOUNTS = "/onboarding/accounts"
GET_ONBOARDING_CONNECTORS = "/onboarding/connectors"


class HealthStatus(str):
    ERROR = "ERROR"
    WARNING = "WARNING"
    SUCCESS = "SUCCESS"
    OK = "ok"


class ErrorType(str):
    CONNECTIVITY_ERROR = "Connectivity Error"
    PERMISSION_ERROR = "Permission Error"
    INTERNAL_ERROR = "Internal Error"


class Capability(str):
    AUTOMATION = "AUTOMATION"
    CSPM_REMEDIATION = "CSPM_REMEDIATION"


class HealthCheckError:
    def __init__(
        self,
        account_id: str,
        connector_id: str,
        message: str,
        error_type: str,
        capability: str = Capability.AUTOMATION,
        name: str = "",
    ):
        self.account_id = account_id
        self.connector_id = connector_id
        self.message = message
        self.error_type = error_type
        self.capability = capability
        # The raw name of the missing permission (e.g. storage.buckets.list), reported for permission errors.
        self.name = name
        # Determine classification based on error type
        self.classification = HealthStatus.WARNING if self.error_type == ErrorType.PERMISSION_ERROR else HealthStatus.ERROR

    def to_dict(self) -> dict:
        error_dict = {
            "account_id": self.account_id,
            "connector_id": self.connector_id,
            "message": self.message,
            "error": self.error_type,
            "classification": self.classification,
            "capability": self.capability,
        }
        if self.name:
            error_dict["name"] = self.name
        return error_dict


class HealthCheck:
    """Health check results container for cloud connector."""

    def __init__(self, connector_id: str, capability: str = Capability.AUTOMATION):
        self.errors: list[HealthCheckError] = []
        self.connector_id = connector_id
        self.capability = capability

    def error(self, error: HealthCheckError | list[HealthCheckError]) -> None:
        """Adds a health check error or list of errors to the results.

        Each added error is stamped with the capability of the health check (AUTOMATION or CSPM_REMEDIATION).

        Args:
            error (HealthCheckError | list[HealthCheckError]): The error(s) to add to the results.
        """
        errors = error if isinstance(error, list) else [error]
        for health_check_error in errors:
            health_check_error.capability = self.capability
        self.errors.extend(errors)

    def summarize(self, account_id: str = "") -> CommandResults:
        """Summarizes the health check results by calculating severity based on error classifications.

        Args:
            account_id (str): The account the health check ran against, reported on the success entry.

        Returns:
            CommandResults:
                - If errors exist: CommandResults object with severity level and error details.
                - Otherwise: a note entry with a single SUCCESS classification dictionary.
        """

        def _calculate_severity() -> int:
            """
            Calculates the severity level based on error classifications.
            """
            return EntryType.ERROR if HealthStatus.ERROR in [error.classification for error in self.errors] else EntryType.WARNING

        demisto.debug(
            f"[COOC_HEALTHCHECK] [COOC API] Summarizing health check: connector_id={self.connector_id}, {account_id=}, "
            f"capability={self.capability}, errors_count={len(self.errors)}"
        )
        if not self.errors:
            success_entry = {
                "account_id": account_id,
                "connector_id": self.connector_id,
                "classification": HealthStatus.SUCCESS,
                "capability": self.capability,
            }
            return CommandResults(entry_type=EntryType.NOTE, content_format=EntryFormat.JSON, raw_response=[success_entry])

        error_list = [error.to_dict() for error in self.errors]
        demisto.info(f"[COOC_HEALTHCHECK] [COOC API] Health check finished with errors: {error_list}")
        return CommandResults(entry_type=_calculate_severity(), content_format=EntryFormat.JSON, raw_response=error_list)


def get_connector_id() -> str | None:
    """
    Retrieves the connector ID from the calling context.

    This function extracts the connector ID from the CloudIntegrationInfo in the calling context.

    Returns:
        str | None: The connector ID if available in the context, otherwise None.
    """
    cloud_info_context = demisto.callingContext.get("context", {}).get("CloudIntegrationInfo", {})
    demisto.debug(f"[COOC API] Cloud credentials request context: {cloud_info_context}")

    if connector_id := cloud_info_context.get("connectorID"):
        demisto.debug(f"[COOC API] Retrieved connector ID from context: {connector_id}")
    else:
        demisto.debug("[COOC API] No connector ID found in context")

    return connector_id


def get_cloud_credentials(cloud_type: str, account_id: str, scopes: list = None) -> dict:
    """Retrieves valid credentials for the specified cloud provider from CTS.

    Args:
        cloud_type (str): Cloud provider type ("GCP", "AWS", "AZURE", "OCI").
        account_id (str): Cloud account identifier - GCP: Project ID, AWS: Account ID,
                         AZURE: Subscription ID
        scopes (list, optional): Authorization scopes. Defaults to None.

    Returns:
        dict: Credentials dictionary for the specified cloud provider. The structure varies by cloud type:
            - For all providers:
                - 'expiration_time' (int): Expiration time in epoch time (milliseconds)
            - For GCP:
                - 'access_token' (str): Bearer token
            - For AWS:
                - 'access_token' (str): SecretAccessKey
                - 'session_token' (str): SessionToken
                - 'key' (str): AccessKeyId
            - For AZURE:
                - 'access_token' (str): JWT

    Raises:
        DemistoException: If token retrieval fails or response parsing fails.
        ValueError: If account_id is not provided.
    """
    if not account_id:
        name = PROVIDER_ACCOUNT_NAMES.get(cloud_type, "account identifier")
        raise ValueError(f"Missing {name} for {cloud_type}")

    if not isinstance(account_id, str):
        demisto.debug(f"[COOC API] account_id is not a string (type: {type(account_id)}). Converting to string.")
        account_id = str(account_id)

    cloud_info_context = demisto.callingContext.get("context", {}).get("CloudIntegrationInfo", {})

    request_data = {
        "connector_id": cloud_info_context.get("connectorID"),
        "account_id": account_id,
        "outpost_id": cloud_info_context.get("outpostID"),
        "cloud_type": cloud_type,
    }

    if scopes:
        request_data["scopes"] = scopes

    demisto.debug(f"[COOC API] Request data for credentials retrieval: {request_data}")
    response = None

    try:
        response = demisto._platformAPICall(path=GET_CTS_ACCOUNTS_TOKEN, method="POST", data={"request_data": request_data})
        raw_data = response.get("data")

        if not raw_data:
            raise ValueError(f"No 'data' field in CTS response: {response}")

        if isinstance(raw_data, str):
            res_json = json.loads(raw_data)
        elif isinstance(raw_data, dict):
            res_json = raw_data
        else:
            raise ValueError(f"Unexpected type for response['data']: {type(raw_data)}")

        credentials = res_json.get("data")
        if not credentials:
            raise KeyError("Did not receive any credentials from CTS.")

        expiration_time = credentials.get("expiration_time")
        demisto.debug(f"[COOC API] {account_id}: Received credentials. Expiration time: {expiration_time}")
        return credentials

    except Exception as e:
        demisto.debug(f"[COOC API] {account_id}: Error while retrieving credentials: {str(e)}. Response: {response}")
        raise DemistoException(f"Failed to get credentials from CTS: {str(e)}. Response: {response}")


def get_accounts_by_connector_id(connector_id: str, max_results: int | None = 1) -> list:
    """
    Retrieves the accounts associated with a specific connector with pagination support.
    Args:
        connector_id (str): The ID of the connector to fetch accounts for.
        max_results (int, optional): Maximum number of results to return. Defaults to None (all results).
    Returns:
        list: List of accounts (only of type ACCOUNT) associated with the specified connector.
    """
    all_accounts = []
    next_token = ""
    demisto.debug(f"[COOC_HEALTHCHECK] [COOC API] Fetching accounts for connector: {connector_id=}, {max_results=}")
    try:
        while True:
            params = {"entity_type": "connector", "entity_id": connector_id}
            if next_token:
                params["next_token"] = next_token

            result = demisto._platformAPICall(GET_ONBOARDING_ACCOUNTS, "GET", params)
            res_json = json.loads(result["data"])
            accounts = res_json.get("values", [])
            all_accounts.extend([a for a in accounts if a.get("account_type") == "ACCOUNT" and a.get("account_id")])
            next_token = res_json.get("next_token", "")
            demisto.debug(
                f"[COOC_HEALTHCHECK] [COOC API] Accounts page received: page_size={len(accounts)}, "
                f"valid_accounts_so_far={len(all_accounts)}, has_next_token={bool(next_token)}"
            )
            if not next_token or (max_results and len(all_accounts) >= max_results):
                break
    except Exception as e:
        demisto.error(
            f"[COOC_HEALTHCHECK] [COOC API] Failed to fetch accounts for connector {connector_id}: "
            f"{type(e).__name__}: {str(e)}"
        )
        raise DemistoException(f"Failed to fetch accounts for connector: {str(e)}")

    demisto.debug(f"[COOC_HEALTHCHECK] [COOC API] Found {len(all_accounts)} valid accounts for connector {connector_id}")

    if max_results:
        return all_accounts[:max_results]
    return all_accounts


def _check_account(
    account_id: str, connector_id: str, shared_creds: dict, health_check_func: Callable[[dict, str, str], HealthCheckError]
) -> HealthCheckError | None:
    """Helper function to check a single account.

    Args:
        account_id (str): The Account ID.
        connector_id (str): The connector ID.
        shared_creds (dict): Pre-fetched credentials to reuse across all accounts.
        health_check_func (callable): Function that implements the health check.

    Returns:
        HealthCheckError | None: Result of the health check, or None if account has no ID.
    """

    demisto.debug(
        f"[COOC_HEALTHCHECK] [COOC API] Running health check function "
        f"{getattr(health_check_func, '__name__', health_check_func)} for {account_id=}, {connector_id=}"
    )
    try:
        result = health_check_func(shared_creds, account_id, connector_id)
        demisto.debug(
            f"[COOC_HEALTHCHECK] [COOC API] Health check function returned for {account_id}: "
            f"{'no errors' if not result else (result.to_dict() if isinstance(result, HealthCheckError) else result)}"
        )
        return result
    except Exception as e:
        demisto.error(f"[COOC API] Error checking account {account_id}: {type(e).__name__}: {str(e)}")
        return HealthCheckError(
            account_id=account_id,
            connector_id=connector_id,
            message=f"Failed to check account: {str(e)}",
            error_type=ErrorType.INTERNAL_ERROR,
        )


def get_is_all_commands_allowed() -> bool:
    """Determines whether the current user may run all commands, based on the capabilities selected for the connector.

    The capabilities are read from the ``metadata`` of the ``CloudIntegrationInfo`` in the calling context.
    Their values may be booleans or string representations of booleans.
    Only a connector with the CSPM Remediation capability selected and the Automation capability not selected
    is restricted to the CSPM Remediation permission set.

    Returns:
        bool: False if only the CSPM Remediation capability is selected, otherwise True.
    """
    capabilities = (demisto.callingContext.get("context", {}).get("CloudIntegrationInfo") or {}).get("metadata") or {}
    is_automation = str(capabilities.get("automation")).lower() == "true"
    is_cspm_remediation = str(capabilities.get("cspm_remediation")).lower() == "true"
    demisto.debug(f"[COOC API] Connector capabilities: {is_automation=}, {is_cspm_remediation=}")
    return is_automation or not is_cspm_remediation


def get_health_check_capability(is_all_commands_allowed: bool) -> str:
    """Returns the health check capability matching the permission set granted to the account.

    Args:
        is_all_commands_allowed (bool): True if the account is granted full permissions,
            False if it is granted only the CSPM Remediation permission set.

    Returns:
        str: ``Capability.AUTOMATION`` for full permissions,
            ``Capability.CSPM_REMEDIATION`` for the CSPM Remediation permission set.
    """
    return Capability.AUTOMATION if is_all_commands_allowed else Capability.CSPM_REMEDIATION


def run_health_check_for_accounts(
    connector_id: str,
    cloud_type: str,
    health_check_func: Callable[[dict, str, str], Any],
    capability: str = Capability.AUTOMATION,
) -> CommandResults:
    """Runs a health check function for each account associated with a connector sequentially.

    Args:
        connector_id (str): The ID of the connector to fetch accounts for.
        cloud_type (str): The cloud provider type (AWS, GCP, AZURE, OCI).
        health_check_func (callable): Function that implements the health check.
                                        Should accept shared_creds, account_id and connector_id parameters
                                        and return a HealthCheckError or None.
        capability (str): The capability of the account (``Capability.AUTOMATION`` or ``Capability.CSPM_REMEDIATION``),
            reported on every health check error. Defaults to ``Capability.AUTOMATION``.

    Returns:
        CommandResults: A SUCCESS note entry, or an entry with the appropriate EntryType (WARNING / ERROR)
            and the health check errors.

    Raises:
        DemistoException: If the account retrieval fails.
    """
    demisto.info(f"[COOC_HEALTHCHECK] [COOC API] Starting health check: {connector_id=}, {cloud_type=}, {capability=}")
    health_check_result = HealthCheck(connector_id, capability)
    account_id = ""
    try:
        accounts = get_accounts_by_connector_id(connector_id)
        if not accounts:
            demisto.debug(f"[COOC API] No accounts found for connector ID: {connector_id}")
            return health_check_result.summarize()

        account_id = accounts[0]["account_id"]
        demisto.debug(f"[COOC_HEALTHCHECK] [COOC API] Selected account for health check: {account_id}")
        shared_creds = get_cloud_credentials(cloud_type, account_id)
        demisto.debug(f"[COOC API] Retrieved shared {cloud_type} credentials for all accounts")

    except Exception as e:
        error_msg = f"Failed to retrieve {cloud_type} credentials for connector {connector_id}: {str(e)}"
        demisto.error(error_msg)
        health_check_result.error(
            HealthCheckError(
                account_id=account_id,  # Empty if the failure occurred before the account was resolved
                connector_id=connector_id,
                message=error_msg,
                error_type=ErrorType.CONNECTIVITY_ERROR,
            )
        )
        return health_check_result.summarize(account_id)

    result = _check_account(account_id, connector_id, shared_creds, health_check_func)
    if result is not None:
        health_check_result.error(result)

    demisto.debug(f"[COOC API] Completed processing {account_id}")
    return health_check_result.summarize(account_id)


def get_proxydome_token() -> str:
    """
    Retrieves a Proxydome identity token from the GCP metadata server.

    This function makes a request to the GCP metadata server to obtain an identity token
    that can be used for authentication with Proxydome services. It bypasses any configured
    proxies for this request.

    Returns:
        str: The identity token as a string.

    Raises:
        requests.RequestException: If the request to the metadata server fails.
    """
    url = "http://metadata/computeMetadata/v1/instance/service-accounts/default/identity"
    params = {"audience": os.getenv("CORTEX_AUDIENCE")}
    headers = {"Metadata-Flavor": "Google"}
    proxies = {"http": "", "https": ""}

    demisto.debug(f"[COOC_HEALTHCHECK] [COOC API] Requesting ProxyDome token, audience_set={bool(params['audience'])}")
    response = requests.get(url, headers=headers, params=params, proxies=proxies)
    demisto.debug(
        f"[COOC_HEALTHCHECK] [COOC API] ProxyDome token response: status_code={response.status_code}, "
        f"token_length={len(response.text or '')}"
    )
    return response.text


def return_multiple_permissions_error(error_entries: list[Dict]) -> None:
    """
    Handles permission errors responses and exits the script execution.

    This function logs permission errors, formats them as Demisto error entries,
    and terminates script execution. It's used when cloud operations fail due to
    insufficient permissions or authentication issues.

    Args:
        error_entries (list): List of dictionaries containing error details with the following structure:
            - account_id (str): The cloud account identifier where the error occurred
            - message (str): The permission error message (including the name of the permission)
            - name (str): The RAW name of the permission itself that is missing, for example containers.list"

    Returns:
        None: This function does not return as it calls sys.exit(0)
    """
    # Input validation
    entries = []
    for entry in error_entries:
        error_entry = create_permissions_error_entry(entry.get("account_id"), entry.get("message"), entry.get("name"))
        entries.append(error_entry)
        # Log the permission error for security audit purposes
        demisto.debug(f"[COOC API] Permission error detected for account {error_entry.get('account_id')}: {error_entry}")

    # Return formatted error response
    demisto.results(
        {
            "Type": entryTypes["error"],
            "ContentsFormat": formats["json"],
            "Contents": entries,
            "EntryContext": None,
        }
    )
    # Exit the script execution
    sys.exit(0)


def create_permissions_error_entry(account_id: Optional[str], message: Optional[str], name: Optional[str]) -> dict:
    """
    Creates a standardized error entry dictionary for permission-related errors.

    This function constructs a formatted error entry containing permission error details
    that can be used for logging and error handling in cloud operations. It validates
    input parameters and creates a consistent error structure.

    Args:
        account_id (Optional[str]): The cloud account identifier where the error occurred
        message (Optional[str]): The permission error message (including the name of the permission)
        name (Optional[str]): The RAW name of the permission itself that is missing, for example containers.list

    Returns:
        dict: A dictionary containing structured error information with keys:
            - account_id: The provided account identifier
            - message: The error message
            - name: The permission name
            - classification: Set to "WARNING"
            - error: Set to "Permission Error"
    """
    # Input validation
    error_entry = {"account_id": account_id, "message": message, "name": name}
    for var_name, var_value in error_entry.items():
        if not var_value or (isinstance(var_value, str) and not var_value.strip()):
            error_entry.update({var_name: "N/A"})
            demisto.info(f"[COOC API] Invalid entry was given to the permissions entry {var_name=}:{var_value=}.")

    error_entry.update({"classification": "WARNING", "error": "Permission Error"})
    # Log the permission error for security audit purposes
    demisto.debug(f"[COOC API] Permission error detected for account {error_entry.get('account_id')}: {error_entry}")

    # Return formatted error response
    return error_entry


def is_gov_account(connector_id: str, account_id: str = "") -> bool:
    """
    Return whether the account connected to the connector_id is a gov account or not.

    Args:
        connector_id (str): The connector id of the cloud provider.
        account_id (str): The relevant account id

    Returns:
        A boolean representing whether the account is a gov account or not.
    """
    accounts_info = get_accounts_by_connector_id(connector_id, None)  # return all accounts with max_results = None

    relevant_account = {}
    if account_id:
        demisto.debug(f"[COOC API]The found {account_id=}")
        for account in accounts_info:
            if account.get("account_id") == account_id:
                relevant_account = account
                demisto.debug("[COOC API] found the account")
                break
    elif accounts_info:
        demisto.debug(f"[COOC API] {account_id=}. Getting the first account for the health check from the existing accounts.")
        relevant_account = accounts_info[0]
    else:
        demisto.debug(f"[COOC API] There are no {account_id=} or {accounts_info=} for the {connector_id=}.")
        return False

    if account_cloud_partition := relevant_account.get("cloud_partition", ""):
        demisto.debug(f"[COOC API] The found {account_cloud_partition=}")
        return account_cloud_partition.upper() == "GOV"
    else:
        demisto.debug(f"[COOC API] The information found for account_id: {account_id}, {relevant_account=}.")
        demisto.debug(
            f"[COOC API] The account {account_id} cloud partition information is {relevant_account.get('cloud_partition')=}"
        )
        return False


def validate_command_is_allowed(
    command: str,
    command_permissions: list[str],
    allowed_permissions: set[str] | frozenset[str],
    cloud_type: str,
    is_all_commands_allowed: bool,
    always_allowed_commands: set[str] | frozenset[str] = frozenset(),
    blocked_commands: set[str] | frozenset[str] = frozenset(),
) -> None:
    """
    Validate that the given command may run for the current user before any cloud API call is made.

    Users with full permissions may run every command. Users with the CSPM Remediation permission set
    may only run commands whose required permissions are all in ``allowed_permissions``.
    Commands with no known required permissions, and the commands in ``blocked_commands``, are not allowed
    with the CSPM Remediation permission set.
    The ``test-module`` command and the commands in ``always_allowed_commands`` are always allowed.

    Args:
        command (str): The command being executed (e.g. ``"aws-s3-bucket-versioning-put"``).
        command_permissions (list[str]): The cloud permissions required by the command.
        allowed_permissions (set[str] | frozenset[str]): The permissions granted by the CSPM Remediation permission set.
        cloud_type (str): The cloud provider type (AWS, GCP, AZURE), used for the error message.
        is_all_commands_allowed (bool): True if the user is granted full permissions (all commands allowed),
            False if the user is granted only the CSPM Remediation permission set.
        always_allowed_commands (set[str] | frozenset[str]): Commands that require no cloud resource permissions
            and are allowed with the CSPM Remediation permission set (e.g. authentication commands).
        blocked_commands (set[str] | frozenset[str]): Commands that are not allowed with the CSPM Remediation
            permission set even if all their required permissions are allowed (e.g. deprecated commands).

    Raises:
        DemistoException: If the command is not allowed with the CSPM Remediation permission set.
    """
    if is_all_commands_allowed or command == "test-module" or command in always_allowed_commands:
        return

    missing_permissions = set(command_permissions) - set(allowed_permissions)
    is_blocked_command = command in blocked_commands
    if command_permissions and not missing_permissions and not is_blocked_command:
        return

    demisto.debug(
        f"[COOC API] The {command=} is not allowed with the CSPM {cloud_type} permission set. "
        f"{command_permissions=}, missing_permissions={sorted(missing_permissions)}, {is_blocked_command=}"
    )
    raise DemistoException(
        f"The '{command}' command cannot be used while the CSPM Remediation {cloud_type} checkbox is selected. "
        f"To use this command, select the Automation checkbox and reapply the permissions template."
    )


def get_timeout(timeout: int | str | None) -> tuple[int, int]:
    """
    Parse the ``timeout`` integration parameter into ``(read_timeout, connect_timeout)``.

    Accepts either ``"<read>"`` (connect defaults to 10 s) or ``"<read>,<connect>"``.
    Mirrors ``AWSClient.get_timeout`` from ``AWSApiModule`` for behavioural parity with
    the legacy AWS-* packs. Intended for use by COOC integrations that support the
    XSOAR / XSIAM marketplace path.

    Args:
        timeout (int | str | None): The raw value from ``params.get("timeout")``. May be ``None``, an
            int, or a string.

    Returns:
        tuple[int, int]: ``(read_timeout, connect_timeout)`` in seconds.

    Raises:
        DemistoException: If the value is malformed.
    """
    if timeout is None or timeout == "":
        timeout = "60,10"
    try:
        if isinstance(timeout, int):
            if timeout < 0:
                raise DemistoException("Timeout values must not be negative.")
            return timeout, 10
        timeout_vals = str(timeout).split(",")
        if len(timeout_vals) > 2:
            raise DemistoException(
                f"Too many timeout values: expected 1 or 2, got {len(timeout_vals)}. "
                "You can specify just the read timeout (for example 60) or also the connect "
                "timeout followed after a comma (for example 60,10)."
            )
        read_timeout = int(timeout_vals[0])
        connect_timeout = 10 if len(timeout_vals) == 1 else int(timeout_vals[1])
        if read_timeout < 0 or connect_timeout < 0:
            raise DemistoException("Timeout values must not be negative.")
        return read_timeout, connect_timeout
    except ValueError:
        raise DemistoException(
            "You can specify just the read timeout (for example 60) or also the connect "
            "timeout followed after a comma (for example 60,10). If a connect timeout is "
            "not specified, a default of 10 seconds will be used."
        )


# ---------------------------------------------------------------------------------------------------------------
# TEMPORARY - tenant testing of the health check flow only. Do NOT merge.
# Used by the <cloud>-cspm-health-check-scenario-test commands on the tmp/...-healthcheck-tenant-test branch.
# ---------------------------------------------------------------------------------------------------------------
import copy  # noqa: E402  # TEMPORARY, part of the scenario test block

HEALTH_CHECK_SCENARIO_CAPABILITIES: dict[str, dict | None] = {
    "cspm_only": {"automation": False, "cspm_remediation": True},
    "automation_only": {"automation": True, "cspm_remediation": False},
    "both": {"automation": True, "cspm_remediation": True},
    "none": None,  # The platform sends no capability metadata.
}


class ScenarioPatchedNames:
    """Temporarily replaces names in a namespace (a module's globals), and restores them on exit."""

    def __init__(self, namespace: dict, **replacements: Any):
        self.namespace = namespace
        self.replacements = replacements
        self.originals: dict[str, Any] = {}

    def __enter__(self):
        self.originals = {name: self.namespace[name] for name in self.replacements}
        self.namespace.update(self.replacements)

    def __exit__(self, *exc_info):
        self.namespace.update(self.originals)


class _NoPatch:
    def __enter__(self):
        return None

    def __exit__(self, *exc_info):
        return None


def _scenario_raise(error: Exception) -> Callable[..., Any]:
    def _raise(*args, **kwargs):
        raise error

    return _raise


def _scenario_permission_error(name: str) -> Callable[[str, str], HealthCheckError]:
    return lambda account_id, connector_id: HealthCheckError(
        account_id=account_id,
        connector_id=connector_id,
        message=f"Missing permission {name}",
        error_type=ErrorType.PERMISSION_ERROR,
        name=name,
    )


def run_health_check_scenario(
    args: dict,
    cloud_type: str,
    automation_check: Callable[[dict, str, str], Any],
    cspm_check: Callable[[dict, str, str], Any],
    cloud_scenarios: dict[str, Callable[[], Any]],
) -> CommandResults:
    """TEMPORARY - runs the test-module health check flow with a mocked scenario, for tenant testing only.

    The flow is the same as ``test-module``: the connector capabilities choose the check and the capability,
    then ``run_health_check_for_accounts`` runs it and builds the entry. Only the inputs named by the scenario
    are mocked.

    Args:
        args (dict): ``scenario`` (default ``real``) and ``capabilities`` (default ``connector``).
        cloud_type (str): The cloud provider type (AWS, GCP, AZURE).
        automation_check (Callable): The integration's Automation health check (``health_check``).
        cspm_check (Callable): The integration's CSPM health check (``cspm_remediation_health_check``).
        cloud_scenarios (dict[str, Callable]): Scenario name to a factory returning a context manager that mocks
            the cloud API used by the CSPM health check.

    Returns:
        CommandResults: Exactly what ``test-module`` returns for the scenario.
    """
    scenario = args.get("scenario") or "real"
    capabilities = args.get("capabilities") or "connector"
    connector_id = get_connector_id()
    if not connector_id:
        raise DemistoException("The scenario test command needs a cloud connector: no connector ID in the calling context.")

    module_globals = globals()
    platform_scenarios: dict[str, Callable[[], Any]] = {
        "cts-failure": lambda: ScenarioPatchedNames(
            module_globals,
            get_cloud_credentials=_scenario_raise(DemistoException("Scenario test: CTS failed to return credentials")),
        ),
        "cts-no-token": lambda: ScenarioPatchedNames(module_globals, get_cloud_credentials=lambda *args, **kwargs: {}),
        "no-accounts": lambda: ScenarioPatchedNames(module_globals, get_accounts_by_connector_id=lambda *args, **kwargs: []),
    }
    check_scenarios: dict[str, Callable[[dict, str, str], Any]] = {
        "check-success": lambda creds, account_id, connector_id: None,
        "check-permission-warning": lambda creds, account_id, connector_id: _scenario_permission_error(
            "scenario.test.permission"
        )(account_id, connector_id),
        "check-multiple-warnings": lambda creds, account_id, connector_id: [
            _scenario_permission_error("scenario.test.first")(account_id, connector_id),
            _scenario_permission_error("scenario.test.second")(account_id, connector_id),
        ],
        "check-connectivity-error": lambda creds, account_id, connector_id: HealthCheckError(
            account_id=account_id,
            connector_id=connector_id,
            message="Scenario test: failed to connect to the cloud",
            error_type=ErrorType.CONNECTIVITY_ERROR,
        ),
        "check-crash": _scenario_raise(RuntimeError("Scenario test: unexpected crash in the health check")),
    }
    valid_scenarios = ["real", *platform_scenarios, *check_scenarios, *cloud_scenarios]
    if scenario not in valid_scenarios:
        raise DemistoException(f"Unknown scenario '{scenario}'. Valid scenarios: {', '.join(valid_scenarios)}.")
    if capabilities != "connector" and capabilities not in HEALTH_CHECK_SCENARIO_CAPABILITIES:
        raise DemistoException(
            f"Unknown capabilities '{capabilities}'. Valid values: connector, {', '.join(HEALTH_CHECK_SCENARIO_CAPABILITIES)}."
        )

    original_context = demisto.callingContext
    if capabilities != "connector":
        context = copy.deepcopy(original_context)
        cloud_info = context.setdefault("context", {}).setdefault("CloudIntegrationInfo", {})
        if (metadata := HEALTH_CHECK_SCENARIO_CAPABILITIES[capabilities]) is None:
            cloud_info.pop("metadata", None)
        else:
            cloud_info["metadata"] = metadata
        demisto.callingContext = context
    try:
        is_all_commands_allowed = get_is_all_commands_allowed()
        if scenario in cloud_scenarios and is_all_commands_allowed:
            raise DemistoException(
                f"The '{scenario}' scenario mocks the CSPM health check, but the connector capabilities resolve to "
                f"Automation. Run it with capabilities=cspm_only."
            )
        health_check_func = check_scenarios.get(scenario) or (automation_check if is_all_commands_allowed else cspm_check)
        demisto.debug(f"[COOC API] Health check scenario test: {scenario=}, {capabilities=}, {is_all_commands_allowed=}")
        patch = (platform_scenarios.get(scenario) or cloud_scenarios.get(scenario) or _NoPatch)()
        with patch:
            return run_health_check_for_accounts(
                connector_id, cloud_type, health_check_func, get_health_check_capability(is_all_commands_allowed)
            )
    finally:
        demisto.callingContext = original_context


HEALTH_CHECK_SCENARIO_CONTEXT_KEY = "cspm_health_check_scenario_test"
# TEMPORARY - test-module (the connector health check) ALWAYS returns this scenario. Change it to test other results:
#   scenario:     check-connectivity-error (error) / check-permission-warning (warning) / check-success (success)
#   capabilities: cspm_only = CSPM capability / automation_only = AUTOMATION capability / connector = real capabilities
HARDCODED_TEST_MODULE_SCENARIO = {"scenario": "check-connectivity-error", "capabilities": "cspm_only"}


def resolve_health_check_scenario_args(command: str, args: dict, scenario_command: str) -> dict | None:
    """TEMPORARY - returns the scenario args to run instead of the command, or None to run the command normally.

    - ``scenario_command`` with ``persist=true`` saves the scenario in the integration context, so the connector's
      own health check (``test-module``) runs it too. ``scenario=real persist=true`` removes the saved scenario.
    - ``test-module`` returns the saved scenario, if there is one.
    Only this key of the integration context is changed, other data (e.g. tokens) is kept.

    Args:
        command (str): The command being executed.
        args (dict): The command arguments.
        scenario_command (str): The name of the integration's scenario test command.

    Returns:
        dict | None: The scenario args to run, or None to run the command normally.
    """
    log_prefix = "[COOC API] [SCENARIO TEST]"
    if command == scenario_command:
        demisto.info(f"{log_prefix} {command=}, {args=}")
        if not argToBoolean(args.get("persist", False)):
            demisto.info(f"{log_prefix} persist is false, nothing is saved, test-module is not affected")
            return args
        integration_context = get_integration_context() or {}
        demisto.info(f"{log_prefix} integration context keys before saving: {list(integration_context)}")
        if (args.get("scenario") or "real") == "real":
            integration_context.pop(HEALTH_CHECK_SCENARIO_CONTEXT_KEY, None)
            demisto.info(f"{log_prefix} Removed the saved scenario, test-module runs the real health check")
        else:
            integration_context[HEALTH_CHECK_SCENARIO_CONTEXT_KEY] = {
                "scenario": args.get("scenario"),
                "capabilities": args.get("capabilities") or "connector",
            }
            demisto.info(f"{log_prefix} Saving the scenario {integration_context[HEALTH_CHECK_SCENARIO_CONTEXT_KEY]}")
        set_integration_context(integration_context)
        read_back = (get_integration_context() or {}).get(HEALTH_CHECK_SCENARIO_CONTEXT_KEY)
        demisto.info(f"{log_prefix} Saved scenario read back after saving: {read_back}")
        return args
    if command == "test-module":
        demisto.info(
            f"{log_prefix} test-module started: connector_id={get_connector_id()}, "
            f"returning the hard-coded scenario {HARDCODED_TEST_MODULE_SCENARIO}"
        )
        return HARDCODED_TEST_MODULE_SCENARIO
    return None
