import demistomock as demisto
from CommonServerPython import *
from MCPApiModule import *

import asyncio
import traceback


COMMAND_PREFIX = "discern-security-mcp"
SERVER_NAME = "Discern"
DEFAULT_BASE_URL = "https://mcp.discernsecurity.com/mcp"
DEFAULT_TOKEN_ENDPOINT = "https://api.discernsecurity.com/accounts/auth/mcp/token"
SCOPE = "discern_mcp.read"
AUTH_TYPE = AuthMethods.CLIENT_CREDENTIALS.value


def get_connection_settings(params: dict[str, Any]) -> dict[str, str]:
    """Reads the instance parameters and returns the settings used to build the MCP client.

    Args:
        params: The integration instance parameters.

    Returns:
        A dict with base_url, token_endpoint, client_id and client_secret.

    Raises:
        ValueError: If the client ID or client secret is missing.
    """
    credentials = params.get("credentials") or {}
    client_id = (credentials.get("identifier") or "").strip()
    client_secret = (credentials.get("password") or "").strip()
    if not client_id or not client_secret:
        raise ValueError("Client ID and Client Secret are required. Register a confidential MCP client in Discern to get them.")

    return {
        "base_url": (params.get("base_url") or DEFAULT_BASE_URL).strip(),
        "token_endpoint": (params.get("token_endpoint") or DEFAULT_TOKEN_ENDPOINT).strip(),
        "client_id": client_id,
        "client_secret": client_secret,
    }


def build_client(settings: dict[str, str]) -> Client:
    """Builds an MCPApiModule client that authenticates with OAuth 2.0 Client Credentials."""
    return Client(
        base_url=settings["base_url"],
        auth_type=AUTH_TYPE,
        command_prefix=COMMAND_PREFIX,
        client_id=settings["client_id"],
        client_secret=settings["client_secret"],
        token_endpoint=settings["token_endpoint"],
        scope=SCOPE,
    )


async def main() -> None:  # pragma: no cover
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    client = None
    try:
        client = build_client(get_connection_settings(params))
        demisto.debug(f"Command being called is {command}")

        if command == "test-module":
            return_results(await client.test_connection())

        elif command == "list-tools":
            return_results(await client.list_tools(SERVER_NAME))

        elif command == "call-tool":
            return_results(await client.call_tool(args["name"], args.get("arguments", "")))

        elif command == f"{COMMAND_PREFIX}-auth-test":
            return_results(await client.test_connection(auth_test=True))

        else:
            raise NotImplementedError(f"Command {command} is not implemented")

    except BaseException as eg:
        demisto.debug(f"Failed to execute {command} command. Traceback:\n{traceback.format_exc()}")
        root_msg = extract_root_error_message(eg)
        return_error(f"Failed to execute {command} command.\nError:\n{root_msg}")

    finally:
        if client:
            demisto.debug(f"Closing client connection for {command}")
            await client.close()


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    asyncio.run(main())
