import demistomock as demisto
from CommonServerPython import *
from MCPApiModule import *

import asyncio
import traceback


SOCRADAR_MSSP_BASE_URL = "https://mcp-mssp.socradar.com/mcp"
SOCRADAR_MSSP_REDIRECT_URI = REDIRECT_URI  # MCPApiModule default: https://oproxy.demisto.ninja/authcode
SOCRADAR_MSSP_AUTH_TYPE = AuthMethods.DYNAMIC_CLIENT_REGISTRATION.value
COMMAND_PREFIX = "socradar-mssp-mcp"
SERVER_NAME = "SOCRadar MSSP MCP"


async def main() -> None:  # pragma: no cover
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    client = None
    try:
        auth_code = params.get("auth_code", {}).get("password") or ""
        # Not url-decoded here: MCPApiModule.parse_authorization_response accepts either a
        # bare code or a full redirect URL and decodes each form correctly.

        client = Client(
            base_url=SOCRADAR_MSSP_BASE_URL,
            command_prefix=COMMAND_PREFIX,
            auth_type=SOCRADAR_MSSP_AUTH_TYPE,
            auth_code=auth_code,
            redirect_uri=SOCRADAR_MSSP_REDIRECT_URI,
        )
        demisto.debug(f"Command being called is {command}")

        if command == "test-module":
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

        elif command == f"{COMMAND_PREFIX}-generate-login-url":
            result = await generate_login_url(
                client._oauth_handler, auth_type=SOCRADAR_MSSP_AUTH_TYPE, redirect_uri=SOCRADAR_MSSP_REDIRECT_URI
            )
            return_results(result)

        else:
            raise NotImplementedError(f"Command {command} is not implemented")

    except Exception as eg:
        demisto.debug(traceback.format_exc())
        root_msg = extract_root_error_message(eg)
        return_error(f"Failed to execute {command} command.\nError:\n{root_msg}", error=eg)

    finally:
        if client:
            demisto.debug(f"Closing client connection for {command}")
            await client.close()


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    asyncio.run(main())
