import demistomock as demisto
from CommonServerPython import *
from MCPApiModule import *

import asyncio
import traceback
from contextlib import asynccontextmanager

import httpx2
from mcp.client.client import Client as MCPClient
from mcp.client.streamable_http import streamable_http_client

COMMAND_PREFIX = "koat"
KOAT_MCP_URL = "https://mcp.koat.ai/mcp"
SERVER_NAME = "koat"
# KOAT's summary tools run an LLM over many documents and can take a minute or more; the
# default httpx read timeout (5 s) would cut them off.
HTTP_TIMEOUT = httpx2.Timeout(240.0, connect=15.0)


class KoatClient(Client):
    """MCP client for the KOAT server.

    The shared `Client` is used as is, with the API key passed as the `X-Api-Key` custom
    header (see `main`). KOAT also lets `Authorization: Bearer <key>` through the MCP
    handshake, but only X-Api-Key is exchanged for a real session token, so with Bearer
    every tool call fails in the backend ("DecodeError: Not enough segments").

    The only difference is the HTTP read timeout, raised to 240 s: the shared client's
    default is 5 s, and KOAT's summary tools run an LLM over many documents and can take a
    minute or more.
    """

    @asynccontextmanager
    async def _get_session(self):
        headers = await self._resolve_headers()
        async with (
            httpx2.AsyncClient(headers=headers, verify=self.verify, timeout=HTTP_TIMEOUT) as http_client,
            MCPClient(streamable_http_client(url=self.base_url, http_client=http_client), mode="auto") as session,
        ):
            demisto.debug(f"Connected to MCP server using protocol version {session.protocol_version}")
            server_info = session.server_info
            yield session, server_info.name if server_info else ""


def error_message(root_msg: str) -> str:
    """KOAT answers 404 to the MCP handshake when the API key is wrong; say so instead of just "Not Found"."""
    if "Not Found" in root_msg:
        return f"{root_msg}\nKOAT did not accept the request. Check that the API key is correct and has not expired."
    return root_msg


def validate_required_params(token: str) -> None:
    if not token:
        raise ValueError("API Key is required.")


async def main() -> None:
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    client = None
    try:
        # The URL is preset (hidden parameter); fall back to the constant if a platform omits it.
        base_url = params.get("base_url") or KOAT_MCP_URL
        token = params.get("token", {}).get("password")

        validate_required_params(token)

        client = KoatClient(
            base_url=base_url,
            auth_type=AuthMethods.NO_AUTHORIZATION,
            command_prefix=COMMAND_PREFIX,
            custom_headers={"X-Api-Key": token},
            verify=True,  # KOAT always serves a valid certificate
        )
        demisto.debug(f"Command being called is {command}")

        if command == "test-module":
            result = await client.test_connection()
            return_results(result)

        elif command == "list-tools":
            result = await client.list_tools(SERVER_NAME)
            return_results(result)

        elif command == "call-tool":
            result = await client.call_tool(args["name"], args.get("arguments", ""))
            return_results(result)

        else:
            raise NotImplementedError(f"Command {command} is not implemented")

    except Exception as eg:
        demisto.debug(traceback.format_exc())
        root_msg = error_message(extract_root_error_message(eg))
        return_error(f"Failed to execute {command} command.\nError:\n{root_msg}")

    finally:
        if client:
            demisto.debug(f"Closing client connection for {command}")
            await client.close()


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    asyncio.run(main())
