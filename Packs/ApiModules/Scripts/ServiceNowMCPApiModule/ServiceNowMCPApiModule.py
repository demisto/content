import demistomock as demisto
from CommonServerPython import *
from MCPApiModule import *


SERVICENOW_AUTH_TYPE = AuthMethods.AUTHORIZATION_CODE.value
SERVICENOW_SCOPE = "mcp_server"
COMMAND_PREFIX = "servicenow-mcp"
SERVER_NAME = "ServiceNow MCP"
DEFAULT_MCP_SERVER_NAME = "sn_mcp_server_default"


def build_servicenow_urls(instance_url: str, server_name: str) -> tuple[str, str, str]:
    """Builds the ServiceNow MCP server URL and OAuth authorization/token endpoints from the instance URL.

    Args:
        instance_url: The full ServiceNow instance URL (e.g., 'https://dev12345.service-now.com').
        server_name: The name of the MCP server on the instance.

    Returns:
        A tuple of (base_url, authorization_endpoint, token_endpoint).
    """
    instance_url = instance_url.strip().rstrip("/")
    server_name = (server_name or DEFAULT_MCP_SERVER_NAME).strip()

    base_url = f"{instance_url}/sncapps/mcp-server/mcp/{server_name}"
    authorization_endpoint = f"{instance_url}/oauth_auth.do"
    token_endpoint = f"{instance_url}/oauth_token.do"
    return base_url, authorization_endpoint, token_endpoint


# The Automation and Remediation sub-capability of this integration in the ServiceNow connector.
UCP_SUB_CAPABILITY = "automation-and-remediation_servicenow-mcp"


def get_ucp_mcp_access_token() -> str:
    """
    Return the access token of the ServiceNow connector's OAuth 2.0 Authorization Code profile.

    Under the ServiceNow standard connector the platform runs the authorization code flow and
    renews the token, so the integration sends it as a Bearer token. A profile that carries an
    `interpolation_mapping` (grouped connector) is already in demisto.params() and is skipped.

    Returns:
        The access token, or an empty string when UCP is off or the profile is not OAuth 2.0.
    """
    try:
        if not is_ucp_enabled():
            return ""
    except NameError:  # CommonServerPython without the UCP helpers
        return ""

    method_unique_id = get_ucp_method_unique_id("automation-and-remediation", UCP_SUB_CAPABILITY)
    for profile in (demisto.unifiedConnectorMetadata() or {}).get("connectionProfiles") or []:
        if profile.get("method_unique_id") == method_unique_id and (
            ((profile.get("metadata") or {}).get("xsoar") or {}).get("interpolation_mapping")
        ):
            return ""

    credentials = get_ucp_credentials(method_unique_id) or {}
    if not str(credentials.get("type") or "").startswith("oauth2"):
        demisto.debug(f"[UCP][ServiceNowMCPApiModule.py] Expected an OAuth 2.0 profile, got {credentials.get('type')}.")
        return ""
    access_token = (credentials.get("oauth2") or credentials).get("access_token", "")
    if not access_token:
        demisto.error("[UCP][ServiceNowMCPApiModule.py] The access token is empty in the UCP OAuth 2.0 credentials.")
        raise UcpException
    return access_token


def validate_required_params(instance_url: str, client_id: str, client_secret: str) -> None:
    """Validates that required parameters are present.

    Args:
        instance_url: The full ServiceNow instance URL.
        client_id: The OAuth Client ID.
        client_secret: The OAuth Client Secret.
    """
    if not instance_url:
        raise ValueError("ServiceNow Instance URL must be provided (e.g., 'https://dev12345.service-now.com').")
    if not all((client_id, client_secret)):
        raise ValueError("Client ID and Client Secret are required for OAuth authentication.")


async def run_servicenow_mcp_integration() -> None:  # pragma: no cover
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    client = None
    try:
        instance_url = params.get("instance_url") or ""
        server_name = params.get("server_name") or ""
        client_id: str = (params.get("oauth_credentials") or {}).get("identifier") or ""
        client_secret: str = (params.get("oauth_credentials") or {}).get("password") or ""
        auth_code = (params.get("auth_code") or {}).get("password") or ""
        # Not url-decoded here: MCPApiModule.parse_authorization_response accepts either a
        # bare code or a full redirect URL and decodes each form correctly.
        redirect_uri = params.get("redirect_uri", "") or REDIRECT_URI
        verify: bool = not argToBoolean(params.get("insecure", False))
        ucp_access_token = get_ucp_mcp_access_token()

        if ucp_access_token:
            if not instance_url:
                raise ValueError("ServiceNow Instance URL must be provided (e.g., 'https://dev12345.service-now.com').")
        else:
            validate_required_params(instance_url, client_id, client_secret)

        base_url, authorization_endpoint, token_endpoint = build_servicenow_urls(instance_url, server_name)

        if ucp_access_token:
            # The platform ran the authorization code flow and renews the token.
            client = Client(
                base_url=base_url,
                auth_type=AuthMethods.BEARER.value,
                command_prefix=COMMAND_PREFIX,
                token=ucp_access_token,
                verify=verify,
            )
        else:
            client = Client(
                base_url=base_url,
                auth_type=SERVICENOW_AUTH_TYPE,
                command_prefix=COMMAND_PREFIX,
                client_id=client_id,
                client_secret=client_secret,
                auth_code=auth_code,
                token_endpoint=token_endpoint,
                scope=SERVICENOW_SCOPE,
                redirect_uri=redirect_uri,
                verify=verify,
            )
        demisto.debug(f"Command being called is {command}")

        if command == "test-module" and ucp_access_token:
            return_results(await client.test_connection())

        elif command == "test-module":
            raise DemistoException(
                "\nTest module is unavailable for this integration. "
                f"Please use the **!{COMMAND_PREFIX}-auth-test** command to test "
                "connectivity after setting the Authorization Code.",
            )

        elif command == "list-tools":
            result = await client.list_tools(SERVER_NAME)
            return_results(result)

        elif command == "call-tool":
            result = await client.call_tool(args["name"], args.get("arguments", ""))
            return_results(result)

        elif command == f"{COMMAND_PREFIX}-auth-test":
            result = await client.test_connection(auth_test=True)
            return_results(result)

        elif command == f"{COMMAND_PREFIX}-generate-login-url" and ucp_access_token:
            return_results(
                CommandResults(
                    readable_output="Sign-in is handled by the ServiceNow connector's OAuth 2.0 connection. "
                    "No login URL or authorization code is needed."
                )
            )

        elif command == f"{COMMAND_PREFIX}-generate-login-url":
            result = await generate_login_url(
                client._oauth_handler,
                auth_type=SERVICENOW_AUTH_TYPE,
                authorization_endpoint=authorization_endpoint,
                redirect_uri=redirect_uri,
                troubleshooting_redirect=True,
            )
            return_results(result)

        else:
            raise NotImplementedError(f"Command {command} is not implemented")

    except Exception as eg:
        root_msg = extract_root_error_message(eg)
        return_error(f"Failed to execute {command} command.\nError:\n{root_msg}")

    finally:
        if client:
            demisto.debug(f"Closing client connection for {command}")
            await client.close()
