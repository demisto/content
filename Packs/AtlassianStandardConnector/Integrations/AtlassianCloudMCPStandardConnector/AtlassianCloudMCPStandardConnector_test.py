import AtlassianCloudMCPStandardConnector as integration
import demistomock as demisto
import pytest
from CommonServerPython import DemistoException, UcpException


@pytest.fixture
def ucp(mocker):
    mocker.patch.object(integration, "is_ucp_enabled", return_value=True)
    mocker.patch.object(integration, "get_ucp_method_unique_id", return_value="method")
    mocker.patch.object(demisto, "args", return_value={"name": "search", "arguments": "{}"})
    return mocker.patch.object(
        integration, "get_ucp_credentials", return_value={"type": "oauth2", "oauth2": {"access_token": "token"}}
    )


@pytest.mark.parametrize(
    "credentials", [{"type": "oauth2", "oauth2": {"access_token": "t"}}, {"type": "oauth2", "access_token": "t"}]
)
def test_get_access_token(ucp, credentials):
    ucp.return_value = credentials
    assert integration.get_access_token() == "t"


def test_get_access_token_empty(mocker, ucp):
    mocker.patch.object(demisto, "error")
    ucp.return_value = {"type": "oauth2", "oauth2": {}}
    with pytest.raises(UcpException):
        integration.get_access_token()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "command, method, call",
    [
        ("test-module", "test_connection", {}),
        ("list-tools", "list_tools", None),
        ("call-tool", "call_tool", None),
        ("atlassian-cloud-mcp-auth-test", "test_connection", {"auth_test": True}),
    ],
)
async def test_main(mocker, ucp, command, method, call):
    client = mocker.MagicMock()
    for name in ("test_connection", "list_tools", "call_tool", "close"):
        setattr(client, name, mocker.AsyncMock(return_value=name))
    client_class = mocker.patch.object(integration, "Client", return_value=client)
    mocker.patch.object(demisto, "command", return_value=command)
    results = mocker.patch.object(integration, "return_results")

    await integration.main()

    assert client_class.call_args.kwargs["base_url"] == "https://mcp.atlassian.com/v2/mcp"
    assert client_class.call_args.kwargs["auth_type"] == "Bearer"
    assert client_class.call_args.kwargs["token"] == "token"
    if call is not None:
        assert getattr(client, method).call_args.kwargs == call
    results.assert_called_once_with(method)
    client.close.assert_awaited_once()


@pytest.mark.asyncio
async def test_main_outside_the_connector(mocker):
    mocker.patch.object(integration, "is_ucp_enabled", return_value=False)
    mocker.patch.object(demisto, "command", return_value="test-module")
    error = mocker.patch.object(integration, "return_error", side_effect=DemistoException("stop"))
    with pytest.raises(DemistoException):
        await integration.main()
    assert "only through the Atlassian connector" in error.call_args[0][0]
