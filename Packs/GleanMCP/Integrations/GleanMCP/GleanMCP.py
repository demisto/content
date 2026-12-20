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


def build_glean_mcp_url(instance_id: str, server_name: str) -> str:
    """Builds the per-instance Glean MCP endpoint from the instance ID, for example 'example' -> https://example-be.glean.com/mcp/default."""
    return f"https://{instance_id.strip()}-be.glean.com/mcp/{server_name or DEFAULT_SERVER_NAME}"


# Temporary workaround: remove once the Agentix runtime fix that accepts '_'-prefixed field names is available to customers.
def drop_underscore_input_properties(tool: dict[str, Any]) -> dict[str, Any]:
    """Return the tool without input properties whose names start with '_', and without them in 'required'.

    The Agentix runtime rejects field names that start with '_' (for example Glean's '_user_goal').
    Glean marks '_user_goal' as required, but its tools run without it. The input is not modified.
    """
    schema = tool.get("inputSchema")
    properties = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(schema, dict) or not isinstance(properties, dict):
        return tool
    hidden = {name for name in properties if name.startswith("_")}
    if not hidden:
        return tool
    required = schema.get("required")
    required_names: list[Any] = required if isinstance(required, list) else []
    kept = {name: prop for name, prop in properties.items() if name not in hidden}
    new_schema = {**schema, "properties": kept}
    if isinstance(required, list):
        new_schema["required"] = [name for name in required if name not in hidden]
    demisto.debug(
        f"Tool '{tool.get('name', '')}': dropped '_'-prefixed input properties. "
        f"Required: {sorted(name for name in hidden if name in required_names)}. "
        f"Optional: {sorted(name for name in hidden if name not in required_names)}. "
        f"Remaining input properties: required {[name for name in kept if name in required_names]}, "
        f"optional {[name for name in kept if name not in required_names]}."
    )
    return {**tool, "inputSchema": new_schema}


async def list_tools_command(client: Client) -> CommandResults:
    """Runs list-tools and removes the '_'-prefixed input properties from every tool."""
    result = await client.list_tools(SERVER_NAME)
    if isinstance(result.outputs, dict) and isinstance(result.outputs.get("Tools"), list):
        result.outputs = {**result.outputs, "Tools": [drop_underscore_input_properties(tool) for tool in result.outputs["Tools"]]}
    return result


async def main() -> None:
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
            base_url=build_glean_mcp_url(params.get("instance_id", ""), params.get("server_name", "")),
            command_prefix=COMMAND_PREFIX,
            auth_type=auth_type,
            token=token,
            auth_code=params.get("callback_url", {}).get("password") or "",
            redirect_uri=GLEAN_REDIRECT_URI,
            verify=not argToBoolean(params.get("insecure", False)),
        )
        demisto.debug(f"Command being called is {command}")

        if command == "test-module":
            if auth_type == AuthMethods.DYNAMIC_CLIENT_REGISTRATION.value:
                raise DemistoException(
                    "\nTest module is unavailable for OAuth 2.0 Dynamic Client Registration. "
                    f"Please use the **!{COMMAND_PREFIX}-auth-test** command to test connectivity "
                    "after setting the Callback URL.",
                )
            return_results(await client.test_connection())

        elif command == "list-tools":
            return_results(await list_tools_command(client))

        elif command == "call-tool":
            return_results(await client.call_tool(args["name"], args.get("arguments", "")))

        elif command == f"{COMMAND_PREFIX}-auth-test":
            return_results(await client.test_connection(auth_test=True))

        elif command == f"{COMMAND_PREFIX}-generate-login-url":
            return_results(
                await generate_login_url(
                    client._oauth_handler,
                    auth_type=auth_type,
                    redirect_uri=GLEAN_REDIRECT_URI,
                    auth_code_param_display="Callback URL",
                )
            )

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
