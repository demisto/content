from unittest.mock import AsyncMock

import pytest
from pytest_mock import MockerFixture

import demistomock as demisto
from GleanMCP import DEFAULT_AUTH_TYPE, GLEAN_REDIRECT_URI, build_glean_mcp_url, main

INSTANCE_URL = "https://acme-be.glean.com"
BEARER_AUTH_TYPE = "Bearer"


def patch_client(mocker: MockerFixture):
    """Patches the Client class and returns the class mock. Its return_value is the client mock."""
    client = mocker.MagicMock()
    client.close = AsyncMock()
    return mocker.patch("GleanMCP.Client", return_value=client)


def set_command(mocker: MockerFixture, command: str, params: dict, args: dict | None = None) -> None:
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "args", return_value=args or {})
    mocker.patch.object(demisto, "command", return_value=command)


class TestBuildGleanMcpUrl:
    def test_uses_instance_url_and_server_name(self):
        """
        Given: An instance URL and a server name.
        When: build_glean_mcp_url is called.
        Then: The per-instance MCP endpoint is returned.
        """
        assert build_glean_mcp_url(INSTANCE_URL, "finance") == "https://acme-be.glean.com/mcp/finance"

    def test_defaults_server_name_to_default(self):
        """
        Given: An instance URL and an empty server name.
        When: build_glean_mcp_url is called.
        Then: The server name defaults to "default".
        """
        assert build_glean_mcp_url(INSTANCE_URL, "") == "https://acme-be.glean.com/mcp/default"

    def test_strips_trailing_slash_from_instance_url(self):
        """
        Given: An instance URL with a trailing slash.
        When: build_glean_mcp_url is called.
        Then: The URL has no double slash before /mcp.
        """
        assert build_glean_mcp_url(f"{INSTANCE_URL}/", "") == "https://acme-be.glean.com/mcp/default"

    def test_rejects_empty_instance_url(self):
        """
        Given: An empty instance URL.
        When: build_glean_mcp_url is called.
        Then: A ValueError is raised.
        """
        with pytest.raises(ValueError, match="Glean instance URL must be provided"):
            build_glean_mcp_url("", "default")


class TestMain:
    @pytest.mark.asyncio
    async def test_default_auth_type_is_dcr_with_loopback_redirect(self, mocker: MockerFixture):
        """
        Given: An instance with no authentication type selected.
        When: Main processes a command.
        Then: The client uses Dynamic Client Registration and the loopback redirect URI.
        """
        client_cls = patch_client(mocker)
        client_cls.return_value.list_tools = AsyncMock(return_value={"tools": []})
        set_command(mocker, "list-tools", {"instance_url": INSTANCE_URL})
        mocker.patch("GleanMCP.return_results")

        await main()

        kwargs = client_cls.call_args.kwargs
        assert kwargs["auth_type"] == DEFAULT_AUTH_TYPE
        assert kwargs["redirect_uri"] == GLEAN_REDIRECT_URI
        assert kwargs["base_url"] == "https://acme-be.glean.com/mcp/default"

    @pytest.mark.asyncio
    async def test_test_module_dcr_raises_login_guidance(self, mocker: MockerFixture):
        """
        Given: An instance using Dynamic Client Registration.
        When: The test-module command is run.
        Then: The error tells the user to run the auth-test command instead.
        """
        patch_client(mocker)
        set_command(mocker, "test-module", {"instance_url": INSTANCE_URL, "auth_type": DEFAULT_AUTH_TYPE})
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
            {"instance_url": INSTANCE_URL, "auth_type": BEARER_AUTH_TYPE, "token": {"password": "test-token"}},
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
        set_command(mocker, "test-module", {"instance_url": INSTANCE_URL, "auth_type": BEARER_AUTH_TYPE})
        mock_error = mocker.patch("GleanMCP.return_error")

        await main()

        assert "API Token is required for Bearer authentication." in mock_error.call_args[0][0]
        client_cls.assert_not_called()

    @pytest.mark.asyncio
    async def test_list_tools_uses_server_name(self, mocker: MockerFixture):
        """
        Given: An instance using Dynamic Client Registration.
        When: The list-tools command is run.
        Then: list_tools is called with the Glean MCP server name.
        """
        client_cls = patch_client(mocker)
        client = client_cls.return_value
        client.list_tools = AsyncMock(return_value={"tools": []})
        set_command(mocker, "list-tools", {"instance_url": INSTANCE_URL})
        mock_results = mocker.patch("GleanMCP.return_results")

        await main()

        client.list_tools.assert_awaited_once_with("Glean MCP")
        mock_results.assert_called_once_with({"tools": []})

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
            {"instance_url": INSTANCE_URL},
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
        set_command(mocker, "glean-mcp-auth-test", {"instance_url": INSTANCE_URL})
        mock_results = mocker.patch("GleanMCP.return_results")

        await main()

        client.test_connection.assert_awaited_once_with(auth_test=True)
        mock_results.assert_called_once_with({"status": "authenticated"})

    @pytest.mark.asyncio
    async def test_generate_login_url_uses_loopback_redirect(self, mocker: MockerFixture):
        """
        Given: The glean-mcp-generate-login-url command.
        When: Main processes the command.
        Then: generate_login_url is called with the loopback redirect URI.
        """
        patch_client(mocker)
        generate_mock = mocker.patch(
            "GleanMCP.generate_login_url", new=AsyncMock(return_value={"login_url": "https://example.com"})
        )
        set_command(mocker, "glean-mcp-generate-login-url", {"instance_url": INSTANCE_URL})
        mock_results = mocker.patch("GleanMCP.return_results")

        await main()

        assert generate_mock.await_args is not None
        assert generate_mock.await_args.kwargs["redirect_uri"] == GLEAN_REDIRECT_URI
        mock_results.assert_called_once_with({"login_url": "https://example.com"})

    @pytest.mark.asyncio
    async def test_unknown_command_reports_error(self, mocker: MockerFixture):
        """
        Given: An unknown command.
        When: Main processes the command.
        Then: The error names the command as not implemented.
        """
        patch_client(mocker)
        set_command(mocker, "unknown-command", {"instance_url": INSTANCE_URL})
        mock_error = mocker.patch("GleanMCP.return_error")

        await main()

        assert "Command unknown-command is not implemented" in mock_error.call_args[0][0]
