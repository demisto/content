from unittest.mock import call

import pytest

import demistomock as demisto
import ServiceNowApiModule
from Packs.ApiModules.Scripts.ServiceNowv2ApiModule.test_data.response_constants import JWT_PARAMS
from ServiceNowApiModule import *

PARAMS = {
    "insecure": False,
    "credentials": {"identifier": "user1", "password": "12345"},
    "proxy": False,
    "client_id": "client_id",
    "client_secret": "client_secret",
    "use_oauth": True,
}


# Unit tests for OAuth authorization
def test_get_access_token(mocker):
    """Unit test
    Given
    A client using OAuth authorization
    - (a) Integration context with a valid access token.
    - (b) Integration context with an expired access token.
    - (c) Empty integration context (mocks the case that the user didn't run the login command first).
    When
    - Calling the get_access_token function while using OAuth 2.0 authorization.
    Then
    - (a) Validate that the previous access token is returned, since it is still valid.
    - (b) Validate that a new access token is returned, as the previous one expired.
    - (c) Validate that an error is raised, asking the user to first run the login command.
    """
    valid_access_token = {"access_token": "previous_token", "refresh_token": "refresh_token", "expiry_time": 1}
    expired_access_token = {"access_token": "previous_token", "refresh_token": "refresh_token", "expiry_time": -1}

    from requests.models import Response

    new_token_response = Response()
    new_token_response._content = b'{"access_token": "new_token", "refresh_token": "refresh_token", "expires_in": 1}'
    new_token_response.status_code = 200

    mocker.patch("ServiceNowApiModule.date_to_timestamp", return_value=0)
    client = ServiceNowClient(
        username=PARAMS.get("credentials", {}).get("identifier", ""),
        password=PARAMS.get("credentials", {}).get("password", ""),
        use_oauth=True,
        client_id=PARAMS.get("client_id", ""),
        client_secret=PARAMS.get("client_secret", ""),
        url=PARAMS.get("url", ""),
        verify=PARAMS.get("insecure", False),
        proxy=PARAMS.get("proxy", False),
        headers=PARAMS.get("headers", ""),
    )

    # Validate the previous access token is returned, as it is still valid
    mocker.patch.object(demisto, "getIntegrationContext", return_value=valid_access_token)
    assert client.get_access_token() == "previous_token"

    # Validate that a new access token is returned when the previous has expired
    mocker.patch.object(demisto, "getIntegrationContext", return_value=expired_access_token)
    mocker.patch.object(BaseClient, "_http_request", return_value=new_token_response)
    assert client.get_access_token() == "new_token"

    # Validate that an error is returned in case the user didn't run the login command first
    mocker.patch.object(demisto, "getIntegrationContext", return_value={})
    try:
        client.get_access_token()
    except Exception as e:
        assert "Could not create an access token" in e.args[0]


def test_get_access_token_with_automatic_retry(mocker):
    """
    Given:
    - A client using OAuth authorization with username and password stored
    - Integration context with an expired access token and refresh token
    - First attempt to get access token fails with an error (simulating expired refresh token)

    When:
    - Calling the get_access_token function while using OAuth 2.0 authorization

    Then:
    - Ensure the login method is called automatically to regenerate the refresh token
    - Ensure get_access_token is called recursively with retry_attempted=True
    - Ensure a new access token is returned after the automatic retry
    - Ensure debug logging indicates the automatic retry
    """
    from requests.models import Response

    expired_access_token = {"access_token": "previous_token", "refresh_token": "expired_refresh_token", "expiry_time": -1}

    # First response: error indicating refresh token issue
    error_response = Response()
    error_response._content = b'{"error": "invalid_grant", "error_description": "Refresh token expired"}'
    error_response.status_code = 200

    # Second response: successful token after login
    success_response = Response()
    success_response._content = (
        b'{"access_token": "new_token_after_retry", "refresh_token": "new_refresh_token", "expires_in": 3600}'
    )
    success_response.status_code = 200

    mocker.patch("ServiceNowApiModule.date_to_timestamp", return_value=0)

    client = ServiceNowClient(
        username=PARAMS.get("credentials", {}).get("identifier", ""),
        password=PARAMS.get("credentials", {}).get("password", ""),
        use_oauth=True,
        client_id=PARAMS.get("client_id", ""),
        client_secret=PARAMS.get("client_secret", ""),
        url=PARAMS.get("url", ""),
        verify=PARAMS.get("insecure", False),
        proxy=PARAMS.get("proxy", False),
        headers=PARAMS.get("headers", ""),
    )

    mocker.patch.object(demisto, "getIntegrationContext", return_value=expired_access_token)
    mock_login = mocker.patch.object(client, "login")
    mock_debug = mocker.patch.object(demisto, "debug")
    mock_http_request = mocker.patch.object(BaseClient, "_http_request", side_effect=[error_response, success_response])

    result = client.get_access_token()

    # Validate that login was called once to regenerate refresh token
    mock_login.assert_called_once_with(username=client.username, password=client.password)

    # Validate debug message was logged
    assert mock_debug.call_count == 2
    debug_calls = [call[0][0] for call in mock_debug.call_args_list]
    assert "Refresh token may have expired, automatically generating new refresh token via login" in debug_calls
    assert "Setting integration context" in debug_calls

    # Validate that _http_request was called twice (first attempt + retry)
    assert mock_http_request.call_count == 2

    # Validate that the new token is returned
    assert result == "new_token_after_retry"


def test_get_access_token_retry_only_once(mocker):
    """
    Given:
    - A client using OAuth authorization with username and password stored
    - Integration context with an expired access token
    - Both first and second attempts to get access token fail with errors

    When:
    - Calling the get_access_token function while using OAuth 2.0 authorization

    Then:
    - Ensure the login method is called once
    - Ensure that after the retry fails, an error is raised (not infinite loop)
    - Ensure that retry_attempted flag prevents multiple retry attempts
    """
    from requests.models import Response

    expired_access_token = {"access_token": "previous_token", "refresh_token": "expired_refresh_token", "expiry_time": -1}

    # Both responses return errors
    error_response = Response()
    error_response._content = b'{"error": "invalid_grant", "error_description": "Refresh token expired"}'
    error_response.status_code = 200

    mocker.patch("ServiceNowApiModule.date_to_timestamp", return_value=0)

    client = ServiceNowClient(
        username=PARAMS.get("credentials", {}).get("identifier", ""),
        password=PARAMS.get("credentials", {}).get("password", ""),
        use_oauth=True,
        client_id=PARAMS.get("client_id", ""),
        client_secret=PARAMS.get("client_secret", ""),
        url=PARAMS.get("url", ""),
        verify=PARAMS.get("insecure", False),
        proxy=PARAMS.get("proxy", False),
        headers=PARAMS.get("headers", ""),
    )

    mocker.patch.object(demisto, "getIntegrationContext", return_value=expired_access_token)
    mock_login = mocker.patch.object(client, "login")
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(BaseClient, "_http_request", return_value=error_response)

    # Call get_access_token - should retry once then raise error
    # After retry, return_error() is called which raises SystemExit
    with pytest.raises(SystemExit):
        client.get_access_token()

    # Validate that login was called exactly once (no infinite loop)
    mock_login.assert_called_once_with(username=client.username, password=client.password)


def test_separate_client_id_and_refresh_token():
    """Unit test
    Given
    - Integration parameters and a client_id parameter which contains a '@' characters that separates between the 'real'
      client id and the refresh token.
    When
    - Calling the ServiceNowClient constructor while using OAuth 2.0 authorization.
    Then
    - Verify that the client_id field of the client contains only the 'real' client id.
    """
    client_id_with_strudel = "client_id@refresh_token"
    client = ServiceNowClient(
        username=PARAMS.get("credentials", {}).get("identifier", ""),
        password=PARAMS.get("credentials", {}).get("password", ""),
        use_oauth=True,
        client_id=client_id_with_strudel,
        client_secret=PARAMS.get("client_secret", ""),
        url=PARAMS.get("url", ""),
        verify=PARAMS.get("insecure", False),
        proxy=PARAMS.get("proxy", False),
        headers=PARAMS.get("headers", ""),
    )
    assert client.client_id == "client_id"


@pytest.mark.parametrize("label", ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY"])
def test_valid_private_key_formatting(label):
    """
    Given:
    - A private key string with correct BEGIN/END labels and valid base64 content
    - The key has inconsistent newlines or extra whitespace

    When:
    - Calling ServiceNowClient._validate_and_format_private_key

    Then:
    - The key is cleaned and formatted to PEM standard
    - Base64 content is wrapped at 64 characters
    - BEGIN/END labels are preserved
    """
    key_data = "MIIBVgIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAlS3dJdfO8Xf\nj57s\n=="
    raw_key = f"""-----BEGIN {label}-----

    {key_data}

    -----END {label}-----
    """
    result = ServiceNowClient._validate_and_format_private_key(raw_key)

    expected_lines = key_data.replace("\n", "").replace(" ", "")
    expected_lines = [expected_lines[i : i + 64] for i in range(0, len(expected_lines), 64)]
    expected_key = f"-----BEGIN {label}-----\n" + "\n".join(expected_lines) + f"\n-----END {label}-----"

    assert result == expected_key


def test_invalid_private_key_raises():
    """
    Given:
    - A string that is not a valid private key (missing proper PEM headers)

    When:
    - Calling ServiceNowClient._validate_and_format_private_key

    Then:
    - A ValueError is raised indicating invalid format
    """
    invalid_key = "this is not a private key"

    with pytest.raises(ValueError, match="Invalid private key format."):
        ServiceNowClient._validate_and_format_private_key(invalid_key)


def test_private_key_with_extra_characters_is_cleaned():
    """
    Given:
    - A private key string with tabs, spaces, and newline characters in the base64 content

    When:
    - Calling ServiceNowClient._validate_and_format_private_key

    Then:
    - All non-base64 characters are removed
    - The cleaned content is returned in 64-character lines
    - PEM format is preserved
    """
    label = "RSA PRIVATE KEY"
    key_data = "MIIB\tVgI BADA\nNBgkqhkiG9w0BAQ EFAASCAT8wggE7AgEAAkEA\nlS3dJd=="

    raw_key = f"""-----BEGIN {label}-----
    {key_data}
    -----END {label}-----"""

    result = ServiceNowClient._validate_and_format_private_key(raw_key)

    clean_base64 = re.sub(r"[^A-Za-z0-9+/=]", "", key_data)
    expected_lines = [clean_base64[i : i + 64] for i in range(0, len(clean_base64), 64)]
    expected_key = f"-----BEGIN {label}-----\n" + "\n".join(expected_lines) + f"\n-----END {label}-----"

    assert result == expected_key


def test_private_key_preserves_label():
    """
    Given:
    - A valid EC PRIVATE KEY with properly labeled BEGIN/END headers
    - Base64 content longer than 64 characters

    When:
    - Calling ServiceNowClient._validate_and_format_private_key

    Then:
    - The returned PEM keeps the original label in both headers
    - Base64 content is correctly wrapped at 64-character lines
    """
    label = "EC PRIVATE KEY"
    content = "A" * 70  # arbitrary base64 content
    raw_key = f"-----BEGIN {label}-----\n{content}\n-----END {label}-----"

    result = ServiceNowClient._validate_and_format_private_key(raw_key)

    expected_lines = [content[i : i + 64] for i in range(0, len(content), 64)]
    expected_key = f"-----BEGIN {label}-----\n" + "\n".join(expected_lines) + f"\n-----END {label}-----"

    assert result == expected_key


def test_servicenow_client_jwt_init(mocker):
    """
    Given:
    - JWT credentials (jwt_params)
    When:
    - Initializing ServiceNowClient with jwt_params
    Then:
    - JWT is created and assigned to self.jwt
    - No exceptions are raised
    """
    mocker.patch("jwt.encode", return_value="jwt_token_stub")
    client = ServiceNowClient(
        username=PARAMS.get("credentials", {}).get("identifier", ""),
        password=PARAMS.get("credentials", {}).get("password", ""),
        use_oauth=True,
        client_id=PARAMS.get("client_id", ""),
        client_secret=PARAMS.get("client_secret", ""),
        url="https://example.com",
        verify=PARAMS.get("insecure", False),
        proxy=PARAMS.get("proxy", False),
        headers=None,
        jwt_params=JWT_PARAMS,
    )
    assert hasattr(client, "jwt")
    assert client.jwt == "jwt_token_stub"


def test_servicenow_client_jwt_none():
    """
    Given:
    - No jwt_params provided
    When:
    - Initializing ServiceNowClient
    Then:
    - The client should not have a 'jwt' attribute
    """
    client = ServiceNowClient(
        username=PARAMS.get("credentials", {}).get("identifier", ""),
        password=PARAMS.get("credentials", {}).get("password", ""),
        use_oauth=True,
        client_id=PARAMS.get("client_id", ""),
        client_secret=PARAMS.get("client_secret", ""),
        url="https://example.com",
        verify=PARAMS.get("insecure", False),
        proxy=PARAMS.get("proxy", False),
        headers=None,
        jwt_params=None,
    )
    assert not hasattr(client, "jwt") or client.jwt is None


""" CONNECTUS (UCP) """

UCP_PROFILES = [
    {"method_unique_id": "plain-id", "type": "plain", "capability": "automation-and-remediation"},
    {"method_unique_id": "oauth-id", "type": "oauth2_client_credentials", "capability": "automation-and-remediation"},
    {"method_unique_id": "jwt-id", "type": "passthrough", "capability": "automation-and-remediation"},
    {
        "method_unique_id": "grouped-id",
        "type": "passthrough",
        "capability": "automation-and-remediation",
        "metadata": {"xsoar": {"interpolation_mapping": "username:basic_credentials.identifier"}},
    },
]

UCP_CREDENTIALS = {
    "plain-id": {"type": "plain", "plain": {"username": "snow_user", "password": "snow_pass"}},
    "oauth-id": {"type": "oauth2_client_credentials", "oauth2": {"access_token": "platform_token"}},
    "jwt-id": {
        "type": "passthrough",
        "passthrough": {
            "parameters": {
                "client_id": "jwt_client",
                "client_secret": "jwt_secret",
                "private_key": "-----BEGIN PRIVATE KEY----- key -----END PRIVATE KEY-----",
                "kid": "kid1",
                "sub": "svc_user",
                "iss": "",
            }
        },
    },
}


@pytest.fixture
def ucp_profile(mocker):
    """
    Run under UCP with the profile whose method_unique_id is passed to the returned setter.
    """
    mocker.patch.object(demisto, "unifiedConnectorMetadata", return_value={"connectionProfiles": UCP_PROFILES})
    credentials_mock = mocker.patch.object(
        ServiceNowApiModule, "get_ucp_credentials", side_effect=lambda method_unique_id=None: UCP_CREDENTIALS[method_unique_id]
    )

    def select(method_unique_id: str):
        mocker.patch.object(ServiceNowApiModule, "get_ucp_method_unique_id", return_value=method_unique_id)
        return credentials_mock

    return select


class TestGetServiceNowUcpAuth:
    def test_returns_empty_without_ucp(self, mocker):
        mocker.patch.object(demisto, "unifiedConnectorMetadata", return_value={})
        assert get_servicenow_ucp_auth() == {}

    def test_returns_basic_for_plain_profile(self, ucp_profile):
        ucp_profile("plain-id")
        assert get_servicenow_ucp_auth() == {"type": "basic", "username": "snow_user", "password": "snow_pass"}

    def test_returns_oauth2_for_client_credentials_profile(self, ucp_profile):
        ucp_profile("oauth-id")
        assert get_servicenow_ucp_auth() == {"type": "oauth2"}

    def test_returns_jwt_fields_for_passthrough_profile(self, ucp_profile):
        ucp_profile("jwt-id")
        auth = get_servicenow_ucp_auth()
        assert auth["type"] == "jwt"
        assert (auth["client_id"], auth["kid"], auth["sub"], auth["iss"]) == ("jwt_client", "kid1", "svc_user", "")

    def test_skips_interpolated_profile(self, ucp_profile):
        credentials_mock = ucp_profile("grouped-id")
        assert get_servicenow_ucp_auth() == {}
        assert credentials_mock.call_count == 0

    def test_raises_when_jwt_field_missing(self, ucp_profile, mocker):
        ucp_profile("jwt-id")
        envelope = {"type": "passthrough", "passthrough": {"parameters": {"client_id": "jwt_client"}}}
        mocker.patch.object(ServiceNowApiModule, "get_ucp_credentials", return_value=envelope)
        with pytest.raises(UcpException):
            get_servicenow_ucp_auth()

    def test_raises_on_unsupported_type(self, ucp_profile, mocker):
        ucp_profile("plain-id")
        mocker.patch.object(ServiceNowApiModule, "get_ucp_credentials", return_value={"type": "api_key"})
        with pytest.raises(UcpException):
            get_servicenow_ucp_auth()


class TestApplyServiceNowUcpAuth:
    def test_keeps_params_without_ucp(self, mocker):
        mocker.patch.object(demisto, "unifiedConnectorMetadata", return_value={})
        params = {"url": "https://x.service-now.com", "use_oauth": True}
        assert apply_servicenow_ucp_auth(params) is params

    def test_sets_basic_credentials(self, ucp_profile):
        ucp_profile("plain-id")
        params = apply_servicenow_ucp_auth({"url": "https://x.service-now.com"})
        assert params["use_oauth"] is False
        assert params["use_jwt"] is False
        assert params["basic_credentials"] == {"identifier": "snow_user", "password": "snow_pass"}
        assert params["url"] == "https://x.service-now.com"

    def test_sets_oauth_flag(self, ucp_profile):
        ucp_profile("oauth-id")
        params = apply_servicenow_ucp_auth({})
        assert (params["use_oauth"], params["use_jwt"]) == (True, False)

    def test_sets_jwt_params_with_iss_defaulting_to_client_id(self, ucp_profile):
        ucp_profile("jwt-id")
        params = apply_servicenow_ucp_auth({})
        assert (params["use_oauth"], params["use_jwt"]) == (False, True)
        assert params["credentials"] == {"identifier": "jwt_client", "password": "jwt_secret"}
        assert params["private_key"] == {"password": UCP_CREDENTIALS["jwt-id"]["passthrough"]["parameters"]["private_key"]}
        assert (params["kid"], params["sub"], params["iss"]) == ("kid1", "svc_user", "jwt_client")


class TestServiceNowClientUcpOAuth:
    @pytest.fixture
    def client(self, ucp_profile):
        ucp_profile("oauth-id")
        return ServiceNowClient(use_oauth=True, url="https://x.service-now.com", headers={})

    def test_uses_platform_token(self, client, mocker):
        context_mock = mocker.patch.object(demisto, "getIntegrationContext")
        assert client.use_ucp_oauth is True
        assert client.get_access_token() == "platform_token"
        assert context_mock.call_count == 0

    def test_refresh_invalidates_cached_token(self, client, mocker):
        invalidate_mock = mocker.patch.object(ServiceNowApiModule, "invalidate_ucp_credentials")
        assert client.get_access_token(retry_attempted=True) == "platform_token"
        assert invalidate_mock.call_args == call("oauth-id")

    def test_login_is_rejected(self, client):
        with pytest.raises(DemistoException, match="not needed"):
            client.login("user", "pass")

    def test_raises_on_empty_token(self, client, mocker):
        mocker.patch.object(ServiceNowApiModule, "get_ucp_credentials", return_value={"type": "oauth2", "oauth2": {}})
        with pytest.raises(UcpException):
            client.get_access_token()

    def test_not_used_for_jwt(self, ucp_profile, mocker):
        ucp_profile("oauth-id")
        mocker.patch("ServiceNowApiModule.jwt.encode", return_value="jwt_token_stub")
        client = ServiceNowClient(use_oauth=True, url="https://x.service-now.com", jwt_params=JWT_PARAMS)
        assert client.use_ucp_oauth is False

    def test_not_used_without_ucp(self, mocker):
        mocker.patch.object(demisto, "unifiedConnectorMetadata", return_value={})
        client = ServiceNowClient(use_oauth=True, url="https://x.service-now.com")
        assert client.use_ucp_oauth is False


class TestResolveServiceNowUcpCapability:
    def test_adds_sub_capability_for_automation(self, mocker):
        mocker.patch.object(ServiceNowApiModule, "resolve_ucp_capability", return_value="automation-and-remediation")
        set_servicenow_ucp_sub_capability("automation-and-remediation_servicenow-v2")
        try:
            assert resolve_servicenow_ucp_capability() == (
                "automation-and-remediation",
                "automation-and-remediation_servicenow-v2",
            )
        finally:
            set_servicenow_ucp_sub_capability(None)

    def test_no_sub_capability_for_fetch(self, mocker):
        mocker.patch.object(ServiceNowApiModule, "resolve_ucp_capability", return_value="fetch-issues")
        set_servicenow_ucp_sub_capability("automation-and-remediation_servicenow-v2")
        try:
            assert resolve_servicenow_ucp_capability() == ("fetch-issues", None)
        finally:
            set_servicenow_ucp_sub_capability(None)

    @pytest.mark.parametrize("command", ["fetch-incidents", "get-remote-data", "update-remote-system", "test-module"])
    def test_fetch_only_instance_selects_fetch_profile(self, mocker, command):
        """
        The Fetch Issues handler declares only fetch-issues, so its mirroring commands and test-module
        (mapped to automation-and-remediation by default) must still select the fetch-issues profile.
        """
        profiles = [
            {"method_unique_id": "fetch-oauth-id", "type": "oauth2_client_credentials", "capability": "fetch-issues"},
        ]
        mocker.patch.object(demisto, "unifiedConnectorMetadata", return_value={"connectionProfiles": profiles})
        mocker.patch.object(demisto, "command", return_value=command)
        set_servicenow_ucp_sub_capability("automation-and-remediation_servicenow-v2")
        try:
            assert resolve_servicenow_ucp_capability() == ("fetch-issues", None)
            assert get_servicenow_ucp_method_unique_id() == "fetch-oauth-id"
        finally:
            set_servicenow_ucp_sub_capability(None)
