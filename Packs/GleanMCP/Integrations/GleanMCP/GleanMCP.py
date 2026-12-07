import demistomock as demisto
from CommonServerPython import *
from MCPApiModule import *

import asyncio


COMMAND_PREFIX = "glean-mcp"
SERVER_NAME = "Glean MCP"
# Glean rejects the oproxy redirect URI for DCR clients at login (verified), so the loopback URI is used.
GLEAN_REDIRECT_URI = "http://127.0.0.1:8000/callback"
DEFAULT_SERVER_NAME = "default"
DEFAULT_AUTH_TYPE = AuthMethods.DYNAMIC_CLIENT_REGISTRATION.value


def build_glean_mcp_url(instance_url: str, server_name: str) -> str:
    """Builds the per-instance Glean MCP endpoint, for example https://acme-be.glean.com/mcp/default."""
    if not instance_url:
        raise ValueError("Glean instance URL must be provided.")
    return f"{instance_url.rstrip('/')}/mcp/{server_name or DEFAULT_SERVER_NAME}"


async def main() -> None:  # pragma: no cover
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    client = None
    try:
        auth_type = params.get("auth_type") or DEFAULT_AUTH_TYPE
        token = params.get("token", {}).get("password") or ""
        if auth_type == AuthMethods.BEARER and not token:
            raise DemistoException("API Token is required for Bearer authentication.")
        client = Client(
            base_url=build_glean_mcp_url(params.get("instance_url", ""), params.get("server_name", "")),
            command_prefix=COMMAND_PREFIX,
            auth_type=auth_type,
            token=token,
            auth_code=params.get("auth_code", {}).get("password") or "",
            redirect_uri=GLEAN_REDIRECT_URI,
            verify=not argToBoolean(params.get("insecure", False)),
        )
        demisto.debug(f"Command being called is {command}")

        if command == "test-module":
            if auth_type == DEFAULT_AUTH_TYPE:
                raise DemistoException(
                    "\nTest module is unavailable for OAuth 2.0 Dynamic Client Registration. "
                    f"Please use the **!{COMMAND_PREFIX}-auth-test** command to test connectivity "
                    "after setting the Redirect URL or Authorization Code.",
                )
            return_results(await client.test_connection())

        elif command == "list-tools":
            return_results(await client.list_tools(SERVER_NAME))

        elif command == "call-tool":
            return_results(await client.call_tool(args["name"], args.get("arguments", "")))

        elif command == f"{COMMAND_PREFIX}-auth-test":
            return_results(await client.test_connection(auth_test=True))

        elif command == f"{COMMAND_PREFIX}-generate-login-url":
            return_results(await generate_login_url(client._oauth_handler, auth_type=auth_type, redirect_uri=GLEAN_REDIRECT_URI))

        else:
            raise NotImplementedError(f"Command {command} is not implemented")

    except Exception as e:
        demisto.debug(traceback.format_exc())
        root_msg = extract_root_error_message(e)
        return_error(f"Failed to execute {command} command.\nError:\n{root_msg}", error=e)

    finally:
        if client:
            demisto.debug(f"Closing client connection for {command}")
            await client.close()


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    asyncio.run(main())
