import pytest

from DiscernSecurityMCP import (
    AUTH_TYPE,
    COMMAND_PREFIX,
    DEFAULT_BASE_URL,
    DEFAULT_TOKEN_ENDPOINT,
    SCOPE,
    AuthMethods,
    build_client,
    get_connection_settings,
)


def test_get_connection_settings_uses_defaults():
    """
    Given: Only a client ID and client secret.
    When: get_connection_settings is called.
    Then: The default Discern server URL and token endpoint are used.
    """
    settings = get_connection_settings({"credentials": {"identifier": "client-id", "password": "client-secret"}})

    assert settings == {
        "base_url": DEFAULT_BASE_URL,
        "token_endpoint": DEFAULT_TOKEN_ENDPOINT,
        "client_id": "client-id",
        "client_secret": "client-secret",
    }


def test_get_connection_settings_uses_overrides_and_strips_whitespace():
    """
    Given: Overridden server URL and token endpoint, and credentials with surrounding whitespace.
    When: get_connection_settings is called.
    Then: The overrides are used and every value is stripped.
    """
    settings = get_connection_settings(
        {
            "credentials": {"identifier": " client-id ", "password": " client-secret\n"},
            "base_url": " https://mcp.example.test/mcp ",
            "token_endpoint": "https://api.example.test/token ",
        }
    )

    assert settings == {
        "base_url": "https://mcp.example.test/mcp",
        "token_endpoint": "https://api.example.test/token",
        "client_id": "client-id",
        "client_secret": "client-secret",
    }


@pytest.mark.parametrize(
    "credentials",
    [
        None,
        {},
        {"identifier": "client-id"},
        {"password": "client-secret"},
        {"identifier": " ", "password": "client-secret"},
    ],
)
def test_get_connection_settings_requires_credentials(credentials):
    """
    Given: A missing or incomplete client ID and client secret.
    When: get_connection_settings is called.
    Then: ValueError is raised.
    """
    with pytest.raises(ValueError, match="Client ID and Client Secret are required"):
        get_connection_settings({"credentials": credentials})


def test_build_client_uses_client_credentials():
    """
    Given: Valid connection settings.
    When: build_client is called.
    Then: The client authenticates with OAuth 2.0 Client Credentials, the Discern scope and the given token endpoint.
    """
    settings = {
        "base_url": DEFAULT_BASE_URL,
        "token_endpoint": DEFAULT_TOKEN_ENDPOINT,
        "client_id": "client-id",
        "client_secret": "client-secret",
    }

    client = build_client(settings)

    assert AUTH_TYPE == AuthMethods.CLIENT_CREDENTIALS
    assert client.auth_type == AuthMethods.CLIENT_CREDENTIALS
    assert client.base_url == DEFAULT_BASE_URL
    assert client._oauth_handler.client_id == "client-id"
    assert client._oauth_handler.client_secret == "client-secret"
    assert client._oauth_handler.token_endpoint == DEFAULT_TOKEN_ENDPOINT
    assert client._oauth_handler.scope == SCOPE
    assert client._oauth_handler.command_prefix == COMMAND_PREFIX
