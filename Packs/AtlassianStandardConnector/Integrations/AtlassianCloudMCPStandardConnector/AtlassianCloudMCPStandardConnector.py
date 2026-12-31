import asyncio

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
from MCPApiModule import *  # noqa: E402


BASE_URL = "https://mcp.atlassian.com/v2/mcp"
COMMAND_PREFIX = "atlassian-cloud-mcp"
SERVER_NAME = "Atlassian Cloud MCP"


def get_access_token() -> str:
    """Return the access token of the connector's Sign in profile. The platform renews it."""
    credentials = get_ucp_credentials(get_ucp_method_unique_id()) or {}
    access_token = (credentials.get("oauth2") or credentials).get("access_token", "")
    if not access_token:
        demisto.error(f"[UCP][{COMMAND_PREFIX}] The access token is empty, credential type: {credentials.get('type')}.")
        raise UcpException
    return access_token


async def main() -> None:
    args = demisto.args()
    command = demisto.command()

    client = None
    try:
        if not is_ucp_enabled():
            raise DemistoException("This integration can be used only through the Atlassian connector.")

        client = Client(
            base_url=BASE_URL,
            auth_type=AuthMethods.BEARER.value,
            command_prefix=COMMAND_PREFIX,
            token=get_access_token(),
        )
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
        return_error(f"Failed to execute {command} command.\nError:\n{extract_root_error_message(eg)}")

    finally:
        if client:
            await client.close()


if __name__ in ("__main__", "__builtin__", "builtins"):
    asyncio.run(main())
