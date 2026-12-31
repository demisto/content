import copy
from unittest.mock import AsyncMock

import pytest
from pytest_mock import MockerFixture

import demistomock as demisto
from CommonServerPython import CommandResults
from GleanMCP import (
    DEFAULT_AUTH_TYPE,
    GLEAN_REDIRECT_URI,
    UCP_SUB_CAPABILITY,
    build_glean_mcp_url,
    drop_underscore_input_properties,
    get_connection_settings,
    main,
)

INSTANCE_ID = "example"
BEARER_AUTH_TYPE = "Bearer"


def search_tool() -> dict:
    """A Glean-like tool with a required '_user_goal' and an optional '_debug' input property."""
    return {
        "name": "search",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}, "cursor": {"type": "string"}, "_user_goal": {}, "_debug": {}},
            "required": ["query", "_user_goal"],
        },
    }


def list_tools_result(tools: list[dict]) -> CommandResults:
    """Builds a list-tools result shaped like the one MCPApiModule's Client.list_tools returns."""
    return CommandResults(outputs_prefix="ListTools", outputs={"server_name": "Glean MCP", "Tools": tools})


def patch_client(mocker: MockerFixture):
    """Patches the Client class and returns the class mock. Its return_value is the client mock."""
    client = mocker.MagicMock()
    client.close = AsyncMock()
    return mocker.patch("GleanMCP.Client", return_value=client)


def set_command(mocker: MockerFixture, command: str, params: dict, args: dict | None = None) -> None:
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "args", return_value=args or {})
    mocker.patch.object(demisto, "command", return_value=command)


def patch_ucp(mocker: MockerFixture, credentials: dict):
    """Runs the integration as if under the connector, with the given UCP credential envelope. Returns the method ID mock."""
    mocker.patch("GleanMCP.is_ucp_enabled", return_value=True)
    mocker.patch("GleanMCP.get_ucp_credentials", return_value=credentials)
    return mocker.patch("GleanMCP.get_ucp_method_unique_id", return_value="method-id")


class TestGetConnectionSettings:
    def test_ucp_plain_profile_uses_bearer(self, mocker: MockerFixture):
        """
        Given: The integration runs under the connector with the Token (plain) profile.
        When: get_connection_settings is called.
        Then: The Instance ID comes from 'username', the token from 'password', and the auth type is Bearer
              with the default server and certificate verification on. The MCP sub-capability selects the profile.
        """
        method_id_mock = patch_ucp(mocker, {"type": "plain", "plain": {"username": INSTANCE_ID, "password": "ucp-token"}})

        settings = get_connection_settings({"auth_type": DEFAULT_AUTH_TYPE, "insecure": True, "server_name": "other"})

        assert settings == {
            "instance_id": INSTANCE_ID,
            "auth_type": BEARER_AUTH_TYPE,
            "token": "ucp-token",
            "auth_code": "",
            "server_name": "default",
            "verify": True,
        }
        method_id_mock.assert_called_once_with(sub_capability=UCP_SUB_CAPABILITY)

    def test_ucp_plain_profile_without_token_raises(self, mocker: MockerFixture):
        """
        Given: The integration runs under the connector with an empty API token.
        When: get_connection_settings is called.
        Then: An error says the API token is required.
        """
        patch_ucp(mocker, {"type": "plain", "plain": {"username": INSTANCE_ID, "password": None}})

        with pytest.raises(Exception, match="API Token is required for Bearer authentication."):
            get_connection_settings({})

    def test_ucp_passthrough_profile_uses_dcr_with_callback_url(self, mocker: MockerFixture):
        """
        Given: The integration runs under the connector with the OAuth 2.0 (passthrough) profile and a pasted Callback URL.
        When: get_connection_settings is called.
        Then: The auth type is Dynamic Client Registration, the Callback URL is the auth code,
              and the Instance ID comes from the shared 'username' field.
        """
        callback_url = f"{GLEAN_REDIRECT_URI}?code=test-code&state=test-state"
        patch_ucp(
            mocker,
            {"type": "passthrough", "passthrough": {"parameters": {"username": INSTANCE_ID, "callback_url": callback_url}}},
        )

        settings = get_connection_settings({"auth_type": BEARER_AUTH_TYPE, "token": {"password": "ignored"}})

        assert settings == {
            "instance_id": INSTANCE_ID,
            "auth_type": DEFAULT_AUTH_TYPE,
            "token": "",
            "auth_code": callback_url,
            "server_name": "default",
            "verify": True,
        }

    def test_ucp_passthrough_profile_before_login_has_empty_auth_code(self, mocker: MockerFixture):
        """
        Given: The OAuth 2.0 profile on the first save, with the Callback URL not set (None).
        When: get_connection_settings is called.
        Then: The auth code is an empty string, so the user can still run the login URL command.
        """
        patch_ucp(mocker, {"type": "passthrough", "passthrough": {"parameters": {"username": INSTANCE_ID, "callback_url": None}}})

        settings = get_connection_settings({})

        assert settings["auth_type"] == DEFAULT_AUTH_TYPE
        assert settings["auth_code"] == ""

    def test_ucp_passthrough_falls_back_to_instance_id_param(self, mocker: MockerFixture):
        """
        Given: The OAuth 2.0 envelope does not carry the shared 'username' field.
        When: get_connection_settings is called.
        Then: The Instance ID comes from the 'instance_id' param.
        """
        patch_ucp(mocker, {"type": "passthrough", "passthrough": {"parameters": {}}})

        assert get_connection_settings({"instance_id": INSTANCE_ID})["instance_id"] == INSTANCE_ID

    def test_ucp_without_instance_id_raises(self, mocker: MockerFixture):
        """
        Given: Neither the envelope nor the params carry an Instance ID.
        When: get_connection_settings is called.
        Then: An error says the Instance ID is required.
        """
        patch_ucp(mocker, {"type": "passthrough", "passthrough": {"parameters": {}}})

        with pytest.raises(Exception, match="Instance ID is required."):
            get_connection_settings({})

    def test_ucp_unsupported_profile_type_raises(self, mocker: MockerFixture):
        """
        Given: The integration runs under the connector with a credential type other than plain or passthrough.
        When: get_connection_settings is called.
        Then: An error names the unsupported type.
        """
        patch_ucp(mocker, {"type": "api_key", "api_key": {"key": "k"}})

        with pytest.raises(Exception, match="Unsupported connector credential type: api_key"):
            get_connection_settings({})

    def test_legacy_params_used_outside_ucp(self, mocker: MockerFixture):
        """
        Given: The integration does not run under the connector.
        When: get_connection_settings is called with Bearer params.
        Then: The instance params are used as before and no UCP credentials are fetched.
        """
        mocker.patch("GleanMCP.is_ucp_enabled", return_value=False)
        ucp_mock = mocker.patch("GleanMCP.get_ucp_credentials")

        settings = get_connection_settings(
            {
                "instance_id": INSTANCE_ID,
                "auth_type": BEARER_AUTH_TYPE,
                "token": {"password": "param-token"},
                "server_name": "finance",
                "insecure": True,
            }
        )

        assert settings == {
            "instance_id": INSTANCE_ID,
            "auth_type": BEARER_AUTH_TYPE,
            "token": "param-token",
            "auth_code": "",
            "server_name": "finance",
            "verify": False,
        }
        ucp_mock.assert_not_called()


class TestBuildGleanMcpUrl:
    def test_uses_instance_id_and_server_name(self):
        """
        Given: An instance ID and a server name.
        When: build_glean_mcp_url is called.
        Then: The per-instance MCP endpoint on the '-be' backend host is returned.
        """
        assert build_glean_mcp_url(INSTANCE_ID, "finance") == "https://example-be.glean.com/mcp/finance"

    def test_defaults_server_name_to_default(self):
        """
        Given: An instance ID and an empty server name.
        When: build_glean_mcp_url is called.
        Then: The server name defaults to "default".
        """
        assert build_glean_mcp_url(INSTANCE_ID, "") == "https://example-be.glean.com/mcp/default"

    def test_strips_whitespace_from_instance_id(self):
        """
        Given: An instance ID with surrounding whitespace.
        When: build_glean_mcp_url is called.
        Then: The whitespace is removed from the host.
        """
        assert build_glean_mcp_url(f" {INSTANCE_ID} ", "") == "https://example-be.glean.com/mcp/default"


class TestDropUnderscoreInputProperties:
    def test_drops_required_and_optional_underscore_properties(self):
        """
        Given: A tool with a required and an optional '_'-prefixed input property.
        When: drop_underscore_input_properties is called.
        Then: Both are removed from the properties and from 'required', and the other properties are kept.
        """
        result = drop_underscore_input_properties(search_tool())

        assert result["inputSchema"]["properties"] == {"query": {"type": "string"}, "cursor": {"type": "string"}}
        assert result["inputSchema"]["required"] == ["query"]
        assert result["name"] == "search"

    def test_logs_tool_name_dropped_and_remaining_properties(self, mocker: MockerFixture):
        """
        Given: A tool with a required and an optional '_'-prefixed input property.
        When: drop_underscore_input_properties is called.
        Then: The debug log names the tool, the dropped properties and the remaining ones, split into required and optional.
        """
        debug_mock = mocker.patch.object(demisto, "debug")

        drop_underscore_input_properties(search_tool())

        debug_mock.assert_called_once_with(
            "Tool 'search': dropped '_'-prefixed input properties. Required: ['_user_goal']. Optional: ['_debug']. "
            "Remaining input properties: required ['query'], optional ['cursor']."
        )

    def test_leaves_tool_without_underscore_properties_unchanged(self, mocker: MockerFixture):
        """
        Given: A tool whose input properties do not start with '_'.
        When: drop_underscore_input_properties is called.
        Then: The tool is returned as is and nothing is logged.
        """
        debug_mock = mocker.patch.object(demisto, "debug")
        tool = {"name": "plain", "inputSchema": {"properties": {"query": {}}, "required": ["query"]}}

        assert drop_underscore_input_properties(tool) == tool
        debug_mock.assert_not_called()

    @pytest.mark.parametrize(
        "tool",
        [{"name": "no_schema"}, {"name": "no_properties", "inputSchema": {"type": "object"}}, {"inputSchema": "invalid"}],
    )
    def test_unusual_shapes_are_returned_unchanged(self, tool: dict):
        """
        Given: A tool without an input schema, without properties, or with a non-dict schema.
        When: drop_underscore_input_properties is called.
        Then: The tool is returned unchanged.
        """
        assert drop_underscore_input_properties(tool) == tool

    def test_does_not_modify_input(self):
        """
        Given: A tool with '_'-prefixed input properties.
        When: drop_underscore_input_properties is called.
        Then: The original tool dictionary is not modified.
        """
        tool = search_tool()
        original = copy.deepcopy(tool)

        drop_underscore_input_properties(tool)

        assert tool == original

    def test_output_schema_is_not_changed(self):
        """
        Given: A tool whose output schema has a '_'-prefixed property.
        When: drop_underscore_input_properties is called.
        Then: The output schema is kept as is.
        """
        tool = {**search_tool(), "outputSchema": {"properties": {"_meta": {}}}}

        assert drop_underscore_input_properties(tool)["outputSchema"] == {"properties": {"_meta": {}}}


class TestMain:
    @pytest.mark.asyncio
    async def test_default_auth_type_is_dcr_with_loopback_redirect(self, mocker: MockerFixture):
        """
        Given: An instance with no authentication type selected.
        When: Main processes a command.
        Then: The client uses Dynamic Client Registration and the loopback redirect URI.
        """
        client_cls = patch_client(mocker)
        client_cls.return_value.list_tools = AsyncMock(return_value=list_tools_result([]))
        set_command(mocker, "list-tools", {"instance_id": INSTANCE_ID})
        mocker.patch("GleanMCP.return_results")

        await main()

        kwargs = client_cls.call_args.kwargs
        assert kwargs["auth_type"] == DEFAULT_AUTH_TYPE
        assert kwargs["redirect_uri"] == GLEAN_REDIRECT_URI
        assert kwargs["base_url"] == "https://example-be.glean.com/mcp/default"

    @pytest.mark.asyncio
    async def test_test_module_dcr_raises_login_guidance(self, mocker: MockerFixture):
        """
        Given: An instance using Dynamic Client Registration.
        When: The test-module command is run.
        Then: The error tells the user to run the auth-test command instead.
        """
        patch_client(mocker)
        set_command(mocker, "test-module", {"instance_id": INSTANCE_ID, "auth_type": DEFAULT_AUTH_TYPE})
        mock_error = mocker.patch("GleanMCP.return_error")

        await main()

        message = mock_error.call_args[0][0]
        assert "Test module is unavailable" in message
        assert "glean-mcp-auth-test" in message

    @pytest.mark.asyncio
    async def test_test_module_bearer_calls_test_connection(self, mocker: MockerFixture):
        """
        Given: An instance using Bearer authentication with a token.
        When: The test-module command is run.
        Then: test_connection is awaited, the token is passed to the client, and the result is returned.
        """
        client_cls = patch_client(mocker)
        client = client_cls.return_value
        client.test_connection = AsyncMock(return_value={"status": "ok"})
        set_command(
            mocker,
            "test-module",
            {"instance_id": INSTANCE_ID, "auth_type": BEARER_AUTH_TYPE, "token": {"password": "test-token"}},
        )
        mock_results = mocker.patch("GleanMCP.return_results")

        await main()

        client.test_connection.assert_awaited_once()
        assert client_cls.call_args.kwargs["token"] == "test-token"
        mock_results.assert_called_once_with({"status": "ok"})

    @pytest.mark.asyncio
    async def test_bearer_without_token_reports_error(self, mocker: MockerFixture):
        """
        Given: An instance using Bearer authentication with no API token.
        When: The test-module command is run.
        Then: The error says the API token is required and no client is created.
        """
        client_cls = patch_client(mocker)
        set_command(mocker, "test-module", {"instance_id": INSTANCE_ID, "auth_type": BEARER_AUTH_TYPE})
        mock_error = mocker.patch("GleanMCP.return_error")

        await main()

        assert "API Token is required for Bearer authentication." in mock_error.call_args[0][0]
        client_cls.assert_not_called()

    @pytest.mark.asyncio
    async def test_list_tools_uses_server_name_and_drops_underscore_inputs(self, mocker: MockerFixture):
        """
        Given: An instance using Dynamic Client Registration, and a server tool with '_'-prefixed input properties.
        When: The list-tools command is run.
        Then: list_tools is called with the Glean MCP server name, and the returned tools have no '_'-prefixed inputs.
        """
        client_cls = patch_client(mocker)
        client = client_cls.return_value
        client.list_tools = AsyncMock(return_value=list_tools_result([search_tool()]))
        set_command(mocker, "list-tools", {"instance_id": INSTANCE_ID})
        mock_results = mocker.patch("GleanMCP.return_results")

        await main()

        client.list_tools.assert_awaited_once_with("Glean MCP")
        outputs = mock_results.call_args[0][0].outputs
        assert outputs["server_name"] == "Glean MCP"
        [tool] = outputs["Tools"]
        assert set(tool["inputSchema"]["properties"]) == {"query", "cursor"}
        assert tool["inputSchema"]["required"] == ["query"]

    @pytest.mark.asyncio
    async def test_call_tool_passes_name_and_arguments(self, mocker: MockerFixture):
        """
        Given: The call-tool command with a tool name and arguments.
        When: Main processes the command.
        Then: call_tool is called with the provided name and arguments.
        """
        client_cls = patch_client(mocker)
        client = client_cls.return_value
        client.call_tool = AsyncMock(return_value={"result": "success"})
        set_command(
            mocker,
            "call-tool",
            {"instance_id": INSTANCE_ID},
            {"name": "search", "arguments": '{"query": "runbook"}'},
        )
        mock_results = mocker.patch("GleanMCP.return_results")

        await main()

        client.call_tool.assert_awaited_once_with("search", '{"query": "runbook"}')
        mock_results.assert_called_once_with({"result": "success"})

    @pytest.mark.asyncio
    async def test_auth_test_calls_test_connection_with_auth_test(self, mocker: MockerFixture):
        """
        Given: The glean-mcp-auth-test command.
        When: Main processes the command.
        Then: test_connection is called with auth_test=True.
        """
        client_cls = patch_client(mocker)
        client = client_cls.return_value
        client.test_connection = AsyncMock(return_value={"status": "authenticated"})
        set_command(mocker, "glean-mcp-auth-test", {"instance_id": INSTANCE_ID})
        mock_results = mocker.patch("GleanMCP.return_results")

        await main()

        client.test_connection.assert_awaited_once_with(auth_test=True)
        mock_results.assert_called_once_with({"status": "authenticated"})

    @pytest.mark.asyncio
    async def test_generate_login_url_uses_loopback_redirect(self, mocker: MockerFixture):
        """
        Given: The glean-mcp-generate-login-url command.
        When: Main processes the command.
        Then: generate_login_url is called with the loopback redirect URI and names the Callback URL parameter.
        """
        patch_client(mocker)
        generate_mock = mocker.patch(
            "GleanMCP.generate_login_url", new=AsyncMock(return_value={"login_url": "https://example.com"})
        )
        set_command(mocker, "glean-mcp-generate-login-url", {"instance_id": INSTANCE_ID})
        mock_results = mocker.patch("GleanMCP.return_results")

        await main()

        assert generate_mock.await_args is not None
        assert generate_mock.await_args.kwargs["redirect_uri"] == GLEAN_REDIRECT_URI
        assert generate_mock.await_args.kwargs["auth_code_param_display"] == "Callback URL"
        mock_results.assert_called_once_with({"login_url": "https://example.com"})

    @pytest.mark.asyncio
    async def test_callback_url_is_passed_to_client(self, mocker: MockerFixture):
        """
        Given: An instance with the Callback URL parameter set to the full redirect URL.
        When: Main processes a command.
        Then: The full URL is passed to the client as the authorization response.
        """
        callback_url = f"{GLEAN_REDIRECT_URI}?code=test-code&state=test-state"
        client_cls = patch_client(mocker)
        client_cls.return_value.list_tools = AsyncMock(return_value=list_tools_result([]))
        set_command(mocker, "list-tools", {"instance_id": INSTANCE_ID, "callback_url": {"password": callback_url}})
        mocker.patch("GleanMCP.return_results")

        await main()

        assert client_cls.call_args.kwargs["auth_code"] == callback_url

    @pytest.mark.asyncio
    async def test_test_module_under_ucp_uses_bearer_token(self, mocker: MockerFixture):
        """
        Given: The integration runs under the connector with the Token profile, and no auth params are set.
        When: The test-module command is run.
        Then: The client is built with Bearer and the UCP token, and test_connection is awaited.
        """
        patch_ucp(mocker, {"type": "plain", "plain": {"username": INSTANCE_ID, "password": "ucp-token"}})
        client_cls = patch_client(mocker)
        client_cls.return_value.test_connection = AsyncMock(return_value="ok")
        set_command(mocker, "test-module", {})
        mock_results = mocker.patch("GleanMCP.return_results")

        await main()

        kwargs = client_cls.call_args.kwargs
        assert kwargs["auth_type"] == BEARER_AUTH_TYPE
        assert kwargs["token"] == "ucp-token"
        assert kwargs["base_url"] == "https://example-be.glean.com/mcp/default"
        mock_results.assert_called_once_with("ok")

    @pytest.mark.asyncio
    async def test_test_module_under_ucp_dcr_returns_ok(self, mocker: MockerFixture):
        """
        Given: The integration runs under the connector with the OAuth 2.0 profile, before the user signed in.
        When: The test-module command is run.
        Then: "ok" is returned without testing the connection, so the connector can save the instance.
        """
        patch_ucp(mocker, {"type": "passthrough", "passthrough": {"parameters": {"username": INSTANCE_ID}}})
        client_cls = patch_client(mocker)
        client_cls.return_value.test_connection = AsyncMock()
        set_command(mocker, "test-module", {})
        mock_results = mocker.patch("GleanMCP.return_results")

        await main()

        mock_results.assert_called_once_with("ok")
        client_cls.return_value.test_connection.assert_not_awaited()
        assert client_cls.call_args.kwargs["auth_type"] == DEFAULT_AUTH_TYPE

    @pytest.mark.asyncio
    async def test_generate_login_url_under_ucp_dcr(self, mocker: MockerFixture):
        """
        Given: The integration runs under the connector with the OAuth 2.0 profile.
        When: The glean-mcp-generate-login-url command is run.
        Then: generate_login_url is called with the DCR auth type and the loopback redirect URI.
        """
        patch_ucp(mocker, {"type": "passthrough", "passthrough": {"parameters": {"username": INSTANCE_ID}}})
        patch_client(mocker)
        generate_mock = mocker.patch(
            "GleanMCP.generate_login_url", new=AsyncMock(return_value={"login_url": "https://example.com"})
        )
        set_command(mocker, "glean-mcp-generate-login-url", {})
        mocker.patch("GleanMCP.return_results")

        await main()

        assert generate_mock.await_args is not None
        assert generate_mock.await_args.kwargs["auth_type"] == DEFAULT_AUTH_TYPE
        assert generate_mock.await_args.kwargs["redirect_uri"] == GLEAN_REDIRECT_URI

    @pytest.mark.asyncio
    async def test_unknown_command_reports_error(self, mocker: MockerFixture):
        """
        Given: An unknown command.
        When: Main processes the command.
        Then: The error names the command as not implemented.
        """
        patch_client(mocker)
        set_command(mocker, "unknown-command", {"instance_id": INSTANCE_ID})
        mock_error = mocker.patch("GleanMCP.return_error")

        await main()

        assert "Command unknown-command is not implemented" in mock_error.call_args[0][0]
