import time
from datetime import datetime
from unittest.mock import patch

import httpx
import pytest

import demistomock as demisto
from CommonServerPython import DemistoException
from GenericAPIEventCollector import (
    AuthorizationCodeHandler,
    Client,
    PaginationLogic,
    RequestData,
    RetryPolicy,
    TimestampFieldConfig,
    datetime_to_timestamp_format,
    derive_authorize_url,
    extract_pagination_params,
    fetch_events,
    generate_authentication_headers,
    generate_headers,
    generate_login_url_command,
    get_oauth2_auth_handler,
    get_time_field_from_event_to_dt,
    is_pagination_needed,
    iso8601_to_datetime_str,
    organize_events_to_xsiam_format,
    parse_json_param,
    recursive_replace,
    setup_search_events,
    timestamp_format_to_datetime,
    is_milliseconds,
    is_microseconds,
    convert_epoch_to_timestamp,
)
from ContentClientApiModule import ContentClientAuthenticationError, OAuth2ClientCredentialsHandler

# Async tests below carry an explicit @pytest.mark.asyncio. The test image ships pytest-asyncio
# 0.21, which is strict-mode only: a bare `async def` test is reported as "async def functions
# are not natively supported" and fails. A module-level pytestmark would also work, but it tags
# the sync tests too and each one then emits a warning, so the marker is applied per test - the
# same convention used across the repo.


def test_datetime_to_timestamp_format():
    dt = datetime(2023, 5, 1, 12, 0, 0)
    assert datetime_to_timestamp_format(dt, "%Y-%m-%dT%H:%M:%SZ") == "2023-05-01T12:00:00Z"
    assert datetime_to_timestamp_format(dt, "epoch") == str(dt.timestamp())


def test_timestamp_format_to_datetime():
    dt_str = "2023-05-01T12:00:00Z"
    assert timestamp_format_to_datetime(dt_str, "%Y-%m-%dT%H:%M:%SZ") == datetime(2023, 5, 1, 12, 0, 0)
    epoch_str = str(datetime(2023, 5, 1, 12, 0, 0).timestamp())
    assert timestamp_format_to_datetime(epoch_str, "epoch") == datetime(2023, 5, 1, 12, 0, 0)


def test_recursive_replace():
    org_dict = {"key1": "value1", "key2": {"key3": "value3"}}
    substitutions = [("value1", "new_value1"), ("value3", "new_value3")]
    result = recursive_replace(org_dict, substitutions)
    assert result == {"key1": "new_value1", "key2": {"key3": "new_value3"}}


def test_recursive_replace_with_none():
    assert recursive_replace(None, []) is None


def test_recursive_replace_omits_unresolved_placeholders():
    """
    Given: query params referencing @last_fetched_id while the last run has no stored ID yet.
    When: recursive_replace substitutes only the placeholders that have values.
    Then: the unresolved parameter is omitted instead of being sent literally (regression test, XSUP-78726).
    """
    query_params = {"limit": "@fetch_size_limit", "seqUpdate": "@last_fetched_id", "nested": {"cursor": "@last_fetched_id"}}

    result = recursive_replace(query_params, [("@fetch_size_limit", "10")])

    assert result == {"limit": "10", "nested": {}}


def test_get_time_field_from_event_to_dt():
    event = {"timestamp": "2023-05-01T12:00:00Z"}
    config = TimestampFieldConfig(["timestamp"], "%Y-%m-%dT%H:%M:%SZ")
    result = get_time_field_from_event_to_dt(event, config)
    assert isinstance(result, datetime)
    assert result == datetime(2023, 5, 1, 12, 0, 0)


def test_get_time_field_from_event_to_dt_throws_exception():
    event = {"non_timestamp_field": "2023-05-01T12:00:00Z"}
    config = TimestampFieldConfig(["timestamp"], "%Y-%m-%dT%H:%M:%SZ")
    with pytest.raises(DemistoException) as exc_info:
        get_time_field_from_event_to_dt(event, config)
    assert "Timestamp field: ['timestamp'] not found in event" in str(exc_info.value)


def test_is_pagination_needed():
    events = {"next_page": "page2", "has_more": True}
    pagination_logic = PaginationLogic(True, ["next_page"], ["has_more"])
    needed, next_page = is_pagination_needed(events, pagination_logic)
    assert needed is True
    assert next_page == "page2"


def test_is_pagination_not_needed():
    events = {"has_more": False}
    pagination_logic = PaginationLogic(True, ["next_page"], ["has_more"])
    needed, next_page = is_pagination_needed(events, pagination_logic)
    assert needed is False
    assert next_page is None


def test_iso8601_to_datetime_str():
    iso_time = "2023-05-01T12:00:00.1234567Z"
    result = iso8601_to_datetime_str(iso_time)
    assert result == "2023-05-01T12:00:00.123456Z"


def test_parse_json_param():
    json_param_value = '{"key": "value"}'
    result = parse_json_param(json_param_value, "test_param")
    assert result == {"key": "value"}


def test_parse_json_param_none_value():
    result = parse_json_param(None, "test_param")
    assert result is None


def test_organize_events_to_xsiam_format():
    raw_events = {"data": {"events": [{"id": 1, "name": "event1"}, {"id": 2, "name": "event2"}]}}
    events_keys = ["data", "events"]
    expected_output = [{"id": 1, "name": "event1"}, {"id": 2, "name": "event2"}]
    assert organize_events_to_xsiam_format(raw_events, events_keys) == expected_output


def test_organize_events_to_xsiam_format_empty():
    raw_events = {}
    events_keys = ["data", "events"]
    expected_output = []
    assert organize_events_to_xsiam_format(raw_events, events_keys) == expected_output


def test_organize_events_to_xsiam_format_no_events_key():
    raw_events = {"data": {"no_events": [{"id": 1, "name": "event1"}, {"id": 2, "name": "event2"}]}}
    events_keys = ["data", "events"]
    expected_output = []
    assert organize_events_to_xsiam_format(raw_events, events_keys) == expected_output


def test_generate_authentication_headers_basic():
    params = {"authentication": "Basic", "credentials": {"identifier": "user", "password": "pass"}}
    headers = generate_authentication_headers(params)
    assert headers["Authorization"].startswith("Basic ")


@patch("GenericAPIEventCollector.return_error")
@patch("GenericAPIEventCollector.demisto.error")
def test_generate_authentication_headers_basic_no_password(mock_error, mock_return_error):
    params = {"authentication": "Basic", "credentials": {"identifier": "user"}}
    generate_authentication_headers(params)
    mock_error.assert_called_once_with("Password is required for Basic Authentication.")
    mock_return_error.assert_called_once_with("Password is required for Basic Authentication.")


def test_generate_authentication_headers_bearer():
    params = {"authentication": "Bearer", "token": {"password": "test_token"}}
    headers = generate_authentication_headers(params)
    assert headers["Authorization"] == "Bearer test_token"


@patch("GenericAPIEventCollector.return_error")
@patch("GenericAPIEventCollector.demisto.error")
def test_generate_authentication_headers_bearer_no_token(mock_error, mock_return_error):
    params = {"authentication": "Bearer"}
    generate_authentication_headers(params)
    mock_error.assert_called_once_with("API Token is required.")
    mock_return_error.assert_called_once_with("API Token is required.")


def test_generate_authentication_headers_token():
    params = {"authentication": "Token", "token": {"password": "test_token"}}
    headers = generate_authentication_headers(params)
    assert headers["Authorization"] == "Token test_token"


@patch("GenericAPIEventCollector.return_error")
@patch("GenericAPIEventCollector.demisto.error")
def test_generate_authentication_headers_token_no_token(mock_error, mock_return_error):
    params = {"authentication": "Token"}
    generate_authentication_headers(params)
    mock_error.assert_called_once_with("API Token is required.")
    mock_return_error.assert_called_once_with("API Token is required.")


def test_generate_authentication_headers_api_key():
    params = {"authentication": "Api-Key", "token": {"password": "test_token"}}
    headers = generate_authentication_headers(params)
    assert headers["api-key"] == "test_token"


@patch("GenericAPIEventCollector.return_error")
@patch("GenericAPIEventCollector.demisto.error")
def test_generate_authentication_headers_api_key_no_token(mock_error, mock_return_error):
    params = {"authentication": "Api-Key"}
    generate_authentication_headers(params)
    mock_error.assert_called_once_with("API Token is required.")
    mock_return_error.assert_called_once_with("API Token is required.")


def test_generate_authentication_headers_raw_token():
    params = {"authentication": "RawToken", "token": {"password": "test_token"}}
    headers = generate_authentication_headers(params)
    assert headers["Authorization"] == "test_token"


@patch("GenericAPIEventCollector.return_error")
@patch("GenericAPIEventCollector.demisto.error")
def test_generate_authentication_headers_raw_token_no_token(mock_error, mock_return_error):
    params = {"authentication": "RawToken"}
    generate_authentication_headers(params)
    mock_error.assert_called_once_with("API Token is required.")
    mock_return_error.assert_called_once_with("API Token is required.")


def test_generate_authentication_headers_no_auth():
    params = {"authentication": "No Authorization"}
    headers = generate_authentication_headers(params)
    assert headers == {}


@patch("GenericAPIEventCollector.return_error")
@patch("GenericAPIEventCollector.demisto.error")
def test_generate_authentication_headers_invalid_auth(mock_error, mock_return_error):
    params = {"authentication": "InvalidAuth"}
    generate_authentication_headers(params)
    mock_error.assert_called_once_with(
        "Please insert a valid authentication method, options are: Basic, Bearer, Token, Api-Key, RawToken, "
        "OAuth 2.0, No Authorization, got: InvalidAuth"
    )
    mock_return_error.assert_called_once_with(
        "Please insert a valid authentication method, options are: Basic, Bearer, Token, Api-Key, RawToken, "
        "OAuth 2.0, No Authorization, got: InvalidAuth"
    )


def test_extract_pagination_params():
    params = {"pagination_needed": "true", "pagination_field_name": "next_page", "pagination_flag": "has_more"}
    pagination_logic = extract_pagination_params(params)
    assert pagination_logic.pagination_needed is True
    assert pagination_logic.pagination_field_name == ["next_page"]
    assert pagination_logic.pagination_flag == ["has_more"]


def test_setup_search_events():
    first_fetch_datetime = datetime(2023, 1, 1, 0, 0, 0)
    last_run = {}
    params = {
        "request_data": '{"key": "value"}',
        "request_json": '{"json_key": "json_value"}',
        "query_params": '{"param_key": "param_value"}',
        "pagination_needed": "true",
        "pagination_field_name": "next_page",
        "pagination_flag": "has_more",
        "timestamp_field_name": "timestamp",
        "timestamp_format": "%Y-%m-%dT%H:%M:%SZ",
    }
    timestamp_field_config = TimestampFieldConfig(["timestamp"], "%Y-%m-%dT%H:%M:%SZ")

    last_fetched_datetime, pagination_logic, request_data = setup_search_events(
        first_fetch_datetime, last_run, params, timestamp_field_config
    )

    assert last_fetched_datetime == first_fetch_datetime
    assert pagination_logic == PaginationLogic(True, ["next_page"], ["has_more"])
    assert request_data == RequestData({"key": "value"}, {"json_key": "json_value"}, {"param_key": "param_value"})


def test_setup_search_events_with_last_run():
    first_fetch_datetime = datetime(2023, 1, 1, 0, 0, 0)
    last_run = {"@last_fetched_datetime": "2023-01-02T00:00:00"}
    params = {
        "request_data": '{"key": "value"}',
        "request_json": '{"json_key": "json_value"}',
        "query_params": '{"param_key": "param_value"}',
        "pagination_needed": "true",
        "pagination_field_name": "next_page",
        "pagination_flag": "has_more",
        "timestamp_field_name": "timestamp",
        "timestamp_format": "%Y-%m-%dT%H:%M:%SZ",
    }
    timestamp_field_config = TimestampFieldConfig(["timestamp"], "%Y-%m-%dT%H:%M:%SZ")

    last_fetched_datetime, pagination_logic, request_data = setup_search_events(
        first_fetch_datetime, last_run, params, timestamp_field_config
    )

    assert last_fetched_datetime == datetime(2023, 1, 2, 0, 0, 0)
    assert pagination_logic == PaginationLogic(True, ["next_page"], ["has_more"])
    assert request_data == RequestData({"key": "value"}, {"json_key": "json_value"}, {"param_key": "param_value"})


def test_setup_search_events_first_fetch():
    first_fetch_datetime = datetime(2023, 1, 1, 0, 0, 0)
    last_run = {}
    params = {
        "request_data": '{"key": "value"}',
        "request_json": '{"json_key": "json_value"}',
        "query_params": '{"param_key": "param_value"}',
        "pagination_needed": "true",
        "pagination_field_name": "next_page",
        "pagination_flag": "has_more",
        "timestamp_field_name": "timestamp",
        "timestamp_format": "%Y-%m-%dT%H:%M:%SZ",
        "initial_query_params": '{"initial_param_key": "initial_param_value"}',
        "initial_pagination_params": {
            "pagination_needed": "true",
            "pagination_field_name": "next_page",
            "pagination_flag": "has_more",
        },
        "initial_request_data": '{"initial_key": "initial_value"}',
        "initial_request_json": '{"initial_json_key": "initial_json_value"}',
    }
    timestamp_field_config = TimestampFieldConfig(["timestamp"], "%Y-%m-%dT%H:%M:%SZ")

    last_fetched_datetime, pagination_logic, request_data = setup_search_events(
        first_fetch_datetime, last_run, params, timestamp_field_config
    )

    assert last_fetched_datetime == first_fetch_datetime
    assert pagination_logic == PaginationLogic(True, ["next_page"], ["has_more"])
    assert request_data == RequestData(
        {"initial_key": "initial_value"}, {"initial_json_key": "initial_json_value"}, {"initial_param_key": "initial_param_value"}
    )


@patch("GenericAPIEventCollector.generate_authentication_headers")
def test_generate_headers_basic(mock_generate_authentication_headers):
    params = {
        "authentication": "Basic",
        "credentials": {"identifier": "user", "password": "pass"},
        "add_fields_to_header": '{"Custom-Header": "CustomValue"}',
    }
    mock_generate_authentication_headers.return_value = {"Authorization": "Basic d5Nl4jp3YX2z"}
    headers = generate_headers(params)
    assert headers == {"Authorization": "Basic d5Nl4jp3YX2z", "Custom-Header": "CustomValue"}


@patch("GenericAPIEventCollector.generate_authentication_headers")
def test_generate_headers_bearer(mock_generate_authentication_headers):
    params = {
        "authentication": "Bearer",
        "token": {"password": "test_token"},
        "add_fields_to_header": '{"Custom-Header": "CustomValue"}',
    }
    mock_generate_authentication_headers.return_value = {"Authorization": "Bearer test_token"}
    headers = generate_headers(params)
    assert headers == {"Authorization": "Bearer test_token", "Custom-Header": "CustomValue"}


@patch("GenericAPIEventCollector.generate_authentication_headers")
def test_generate_headers_token(mock_generate_authentication_headers):
    params = {
        "authentication": "Token",
        "token": {"password": "test_token"},
        "add_fields_to_header": '{"Custom-Header": "CustomValue"}',
    }
    mock_generate_authentication_headers.return_value = {"Authorization": "Token test_token"}
    headers = generate_headers(params)
    assert headers == {"Authorization": "Token test_token", "Custom-Header": "CustomValue"}


@patch("GenericAPIEventCollector.generate_authentication_headers")
def test_generate_headers_api_key(mock_generate_authentication_headers):
    params = {
        "authentication": "Api-Key",
        "token": {"password": "test_token"},
        "add_fields_to_header": '{"Custom-Header": "CustomValue"}',
    }
    mock_generate_authentication_headers.return_value = {"api-key": "test_token"}
    headers = generate_headers(params)
    assert headers == {"api-key": "test_token", "Custom-Header": "CustomValue"}


@patch("GenericAPIEventCollector.generate_authentication_headers")
def test_generate_headers_raw_token(mock_generate_authentication_headers):
    params = {
        "authentication": "RawToken",
        "token": {"password": "test_token"},
        "add_fields_to_header": '{"Custom-Header": "CustomValue"}',
    }
    mock_generate_authentication_headers.return_value = {"Authorization": "test_token"}
    headers = generate_headers(params)
    assert headers == {"Authorization": "test_token", "Custom-Header": "CustomValue"}


@patch("GenericAPIEventCollector.generate_authentication_headers")
def test_generate_headers_no_auth(mock_generate_authentication_headers):
    params = {"authentication": "No Authorization", "add_fields_to_header": '{"Custom-Header": "CustomValue"}'}
    mock_generate_authentication_headers.return_value = {}
    headers = generate_headers(params)
    assert headers == {"Custom-Header": "CustomValue"}


@pytest.mark.parametrize(
    "input_str,expected",
    [
        ("12345678901", True),  # 11 chars - should be detected as milliseconds
        ("1234567890", False),  # 10 chars - should not be detected as milliseconds
        ("", False),  # Empty string
    ],
)
def test_is_milliseconds(input_str, expected):
    """Tests the is_milliseconds function with various inputs."""
    result = is_milliseconds(input_str)
    assert result == expected


@pytest.mark.parametrize(
    "input_str,expected",
    [
        ("1234567890123456", True),  # 16 chars - should be detected as microseconds
        ("123456789012345", False),  # 15 chars - should not be detected as microseconds
        ("", False),  # Empty string
        ("12345678901234567", True),  # Longer than 16 chars
    ],
)
def test_is_microseconds(input_str, expected):
    """Tests the is_microseconds function with various inputs."""
    result = is_microseconds(input_str)
    assert result == expected


@patch("GenericAPIEventCollector.demisto.debug")
def test_convert_epoch_to_timestamp_seconds(mock_debug):
    """Test converting epoch in seconds to timestamp."""
    # Unix timestamp for 2022-01-01 00:00:00 UTC
    epoch_seconds = "1640995200"
    expected_datetime = datetime.fromtimestamp(float(epoch_seconds))

    result = convert_epoch_to_timestamp(epoch_seconds)

    assert result == expected_datetime
    # For seconds, debug should not be called
    mock_debug.assert_not_called()


@patch("GenericAPIEventCollector.demisto.debug")
def test_convert_epoch_to_timestamp_milliseconds(mock_debug):
    """Test converting epoch in milliseconds to timestamp."""
    # '1640995200000' is 2022-01-01 00:00:00 UTC in milliseconds
    epoch_milliseconds = "1640995200000"
    expected_datetime = datetime.fromtimestamp(float(epoch_milliseconds) / 1000)

    result = convert_epoch_to_timestamp(epoch_milliseconds)

    assert result == expected_datetime
    # Called once per event, so it must not log (each log is a server round trip, XSUP-81993)
    mock_debug.assert_not_called()


@patch("GenericAPIEventCollector.demisto.debug")
def test_convert_epoch_to_timestamp_microseconds(mock_debug):
    """Test converting epoch in microseconds to timestamp."""
    # '1640995200000000' is 2022-01-01 00:00:00 UTC in microseconds
    epoch_microseconds = "1640995200000000"
    expected_datetime = datetime.fromtimestamp(float(epoch_microseconds) / 1_000_000)

    result = convert_epoch_to_timestamp(epoch_microseconds)

    assert result == expected_datetime
    # Called once per event, so it must not log (each log is a server round trip, XSUP-81993)
    mock_debug.assert_not_called()


@patch("GenericAPIEventCollector.demisto.debug")
def test_convert_epoch_to_timestamp_boundary_conditions(mock_debug):
    """Test boundary conditions for epoch conversion."""
    # Test with exactly 10 chars (milliseconds' threshold)
    epoch_10_chars = "12345678901"  # 10 digits - should be treated as milliseconds
    result_10 = convert_epoch_to_timestamp(epoch_10_chars)
    expected_10 = datetime.fromtimestamp(float(epoch_10_chars) / 1_000)

    assert result_10 == expected_10
    # Reset the mock to check the next call
    mock_debug.reset_mock()

    # Test with exactly 16 chars (microseconds' threshold)
    epoch_16_chars = "1234567890123456"  # 16 digits - should be treated as microseconds
    result_16 = convert_epoch_to_timestamp(epoch_16_chars)
    expected_16 = datetime.fromtimestamp(float(epoch_16_chars) / 1_000_000)

    assert result_16 == expected_16


# ---------------------------------------------------------------------------
# generate_authentication_headers - OAuth 2.0
# ---------------------------------------------------------------------------


def test_generate_authentication_headers_oauth2_returns_empty_headers():
    """
    Given: params with authentication set to "OAuth 2.0".
    When: generate_authentication_headers is called.
    Then: An empty headers dict is returned (the access token is applied dynamically
          by the OAuth2ClientCredentialsHandler, not via a static header).
    """
    params = {
        "authentication": "OAuth 2.0",
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
        "oauth_client_secret": {"password": "my-secret"},
    }
    headers = generate_authentication_headers(params)
    assert headers == {}


# ---------------------------------------------------------------------------
# get_oauth2_auth_handler
# ---------------------------------------------------------------------------


def test_get_oauth2_auth_handler_returns_none_for_non_oauth2():
    """
    Given: params whose authentication method is not "OAuth 2.0".
    When: get_oauth2_auth_handler is called.
    Then: None is returned (no OAuth handler is built).
    """
    params = {"authentication": "Bearer", "token": {"password": "abc"}}
    assert get_oauth2_auth_handler(params) is None


def test_get_oauth2_auth_handler_client_credentials_grant():
    """
    Given: OAuth 2.0 params with a token url, client id and client secret but no
           authorization code / redirect uri.
    When: get_oauth2_auth_handler is called.
    Then: A client credentials OAuth2ClientCredentialsHandler is returned with the
          configured values and no authorization-code auth_params.
    """
    params = {
        "authentication": "OAuth 2.0",
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
        "oauth_client_secret": "my-secret",
        "oauth_scopes": "read write",
    }
    handler = get_oauth2_auth_handler(params)
    assert isinstance(handler, OAuth2ClientCredentialsHandler)
    assert handler.token_url == "https://auth.example.com/oauth/token"
    assert handler.client_id == "my-client-id"
    assert handler.client_secret == "my-secret"
    assert handler.scope == "read write"
    assert handler.auth_params == {}


def test_get_oauth2_auth_handler_authorization_code_grant():
    """
    Given: OAuth 2.0 params that include both an authorization code and a redirect uri.
    When: get_oauth2_auth_handler is called.
    Then: An OAuth2ClientCredentialsHandler using the authorization_code grant is
          returned with the code and redirect uri populated in auth_params.
    """
    params = {
        "authentication": "OAuth 2.0",
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
        "oauth_client_secret": "my-secret",
        "authorization_code": "the-auth-code",
        "redirect_uri": "https://redirect.example.com/callback",
    }
    handler = get_oauth2_auth_handler(params)
    assert isinstance(handler, OAuth2ClientCredentialsHandler)
    assert handler.auth_params == {
        "grant_type": "authorization_code",
        "code": "the-auth-code",
        "redirect_uri": "https://redirect.example.com/callback",
    }


def test_get_oauth2_auth_handler_scope_defaults_to_none_when_empty():
    """
    Given: OAuth 2.0 params where oauth_scopes is an empty string.
    When: get_oauth2_auth_handler is called.
    Then: The resulting handler has scope set to None (falsy scope is normalized).
    """
    params = {
        "authentication": "OAuth 2.0",
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
        "oauth_client_secret": "my-secret",
        "oauth_scopes": "",
    }
    handler = get_oauth2_auth_handler(params)
    assert isinstance(handler, OAuth2ClientCredentialsHandler)
    assert handler.scope is None


@patch("GenericAPIEventCollector.return_error", side_effect=SystemExit)
def test_get_oauth2_auth_handler_missing_token_url(mock_return_error):
    """
    Given: OAuth 2.0 params missing the oauth_token_url.
    When: get_oauth2_auth_handler is called.
    Then: The misconfiguration is reported, rather than building a handler that would fail
          later with an opaque error at request time.
    """
    params = {
        "authentication": "OAuth 2.0",
        "oauth_client_id": "my-client-id",
        "oauth_client_secret": "my-secret",
    }
    with pytest.raises(SystemExit):
        get_oauth2_auth_handler(params)
    mock_return_error.assert_called_once_with("OAuth token url is required for OAuth 2.0 Authentication.")


@patch("GenericAPIEventCollector.return_error", side_effect=SystemExit)
def test_get_oauth2_auth_handler_missing_client_id(mock_return_error):
    """
    Given: OAuth 2.0 params missing the oauth_client_id.
    When: get_oauth2_auth_handler is called.
    Then: The misconfiguration is reported with a client-id specific message.
    """
    params = {
        "authentication": "OAuth 2.0",
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_secret": "my-secret",
    }
    with pytest.raises(SystemExit):
        get_oauth2_auth_handler(params)
    mock_return_error.assert_called_once_with("OAuth client id is required for OAuth 2.0 Authentication.")


@patch("GenericAPIEventCollector.return_error", side_effect=SystemExit)
def test_get_oauth2_auth_handler_missing_client_secret(mock_return_error):
    """
    Given: OAuth 2.0 params missing the oauth_client_secret.
    When: get_oauth2_auth_handler is called.
    Then: The misconfiguration is reported with a client-secret specific message.
    """
    params = {
        "authentication": "OAuth 2.0",
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
    }
    with pytest.raises(SystemExit):
        get_oauth2_auth_handler(params)
    mock_return_error.assert_called_once_with("OAuth client secret is required for OAuth 2.0 Authentication.")


# ---------------------------------------------------------------------------
# generate_authentication_headers - OAuth 2.0 validation
# ---------------------------------------------------------------------------


@patch("GenericAPIEventCollector.return_error", side_effect=SystemExit)
def test_generate_authentication_headers_oauth_missing_token_url(mock_return_error):
    """
    Given: OAuth 2.0 params missing the oauth_token_url.
    When: generate_authentication_headers is called.
    Then: return_error is called with a token-url specific message.
    """
    params = {
        "authentication": "OAuth 2.0",
        "oauth_client_id": "my-client-id",
        "oauth_client_secret": "my-secret",
    }
    with pytest.raises(SystemExit):
        generate_authentication_headers(params)
    mock_return_error.assert_called_once_with("OAuth token url is required for OAuth 2.0 Authentication.")


@patch("GenericAPIEventCollector.return_error", side_effect=SystemExit)
def test_generate_authentication_headers_oauth_missing_client_id(mock_return_error):
    """
    Given: OAuth 2.0 params missing the oauth_client_id.
    When: generate_authentication_headers is called.
    Then: return_error is called with a client-id specific message.
    """
    params = {
        "authentication": "OAuth 2.0",
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_secret": "my-secret",
    }
    with pytest.raises(SystemExit):
        generate_authentication_headers(params)
    mock_return_error.assert_called_once_with("OAuth client id is required for OAuth 2.0 Authentication.")


@patch("GenericAPIEventCollector.return_error", side_effect=SystemExit)
def test_generate_authentication_headers_oauth_missing_client_secret(mock_return_error):
    """
    Given: OAuth 2.0 params missing the oauth_client_secret.
    When: generate_authentication_headers is called.
    Then: return_error is called with a client-secret specific message.
    """
    params = {
        "authentication": "OAuth 2.0",
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
    }
    with pytest.raises(SystemExit):
        generate_authentication_headers(params)
    mock_return_error.assert_called_once_with("OAuth client secret is required for OAuth 2.0 Authentication.")


# ---------------------------------------------------------------------------
# generate_login_url_command
# ---------------------------------------------------------------------------


def test_generate_login_url_command_builds_authorize_url():
    """
    Given: params with an Auth0-style token url, client id and redirect uri configured.
    When: generate_login_url_command is called.
    Then: The command returns readable output containing a login URL that points at Auth0's
          real /authorize endpoint (at the root, not /oauth/authorize) with the expected
          query parameters.
    """
    params = {
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
        "redirect_uri": "https://redirect.example.com/callback",
    }
    result = generate_login_url_command(params)
    readable = result.readable_output
    assert "https://auth.example.com/authorize?" in readable
    assert "response_type=code" in readable
    assert "client_id=my-client-id" in readable
    assert "redirect_uri=https%3A%2F%2Fredirect.example.com%2Fcallback" in readable
    assert "state=" in readable


def test_generate_login_url_command_includes_scope_when_provided():
    """
    Given: params that include an oauth_scopes value.
    When: generate_login_url_command is called.
    Then: The generated login URL includes the url-encoded scope query parameter.
    """
    params = {
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
        "redirect_uri": "https://redirect.example.com/callback",
        "oauth_scopes": "read write",
    }
    result = generate_login_url_command(params)
    assert "scope=read+write" in result.readable_output


def test_generate_login_url_command_omits_scope_when_not_provided():
    """
    Given: params without an oauth_scopes value.
    When: generate_login_url_command is called.
    Then: The generated login URL does not contain a scope query parameter.
    """
    params = {
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
        "redirect_uri": "https://redirect.example.com/callback",
    }
    result = generate_login_url_command(params)
    assert "scope=" not in result.readable_output


@patch("GenericAPIEventCollector.return_error", side_effect=SystemExit)
def test_generate_login_url_command_missing_token_url(mock_return_error):
    """
    Given: params missing the oauth_token_url.
    When: generate_login_url_command is called.
    Then: return_error is called with a token-url specific message.
    """
    params = {
        "oauth_client_id": "my-client-id",
        "redirect_uri": "https://redirect.example.com/callback",
    }
    with pytest.raises(SystemExit):
        generate_login_url_command(params)
    mock_return_error.assert_called_once_with("Oauth token url is required to generate the login url.")


@patch("GenericAPIEventCollector.return_error", side_effect=SystemExit)
def test_generate_login_url_command_missing_client_id(mock_return_error):
    """
    Given: params missing the oauth_client_id.
    When: generate_login_url_command is called.
    Then: return_error is called with a client-id specific message.
    """
    params = {
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "redirect_uri": "https://redirect.example.com/callback",
    }
    with pytest.raises(SystemExit):
        generate_login_url_command(params)
    mock_return_error.assert_called_once_with("Oauth client id is required to generate the login url.")


@patch("GenericAPIEventCollector.return_error", side_effect=SystemExit)
def test_generate_login_url_command_missing_redirect_uri(mock_return_error):
    """
    Given: params missing the redirect_uri.
    When: generate_login_url_command is called.
    Then: return_error is called with a redirect-uri specific message.
    """
    params = {
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
    }
    with pytest.raises(SystemExit):
        generate_login_url_command(params)
    mock_return_error.assert_called_once_with("Redirect uri is required to generate the login url.")


# ---------------------------------------------------------------------------
# TEXT_AREA_ENCRYPTED (parameter type 14) credential delivery
#
# NOTE: `oauth_client_secret` and `authorization_code` are declared as
# TEXT_AREA_ENCRYPTED (parameter type 14) in the yml. Per the demisto-sdk
# parameter type enum, this type is an encrypted text area that is delivered to
# the integration as a plain string - unlike the AUTH type (9), which is
# delivered as a credentials dict `{"identifier": ..., "password": ...}`. The
# tests below therefore mock these values as plain strings, matching real XSOAR
# behavior for TEXT_AREA_ENCRYPTED parameters.
# ---------------------------------------------------------------------------


def test_get_oauth2_auth_handler_secret_is_passed_unwrapped_as_plain_string():
    """
    Given: OAuth 2.0 params where oauth_client_secret is a plain string
           (real XSOAR delivery for a type: 14 / TEXT_AREA_ENCRYPTED parameter).
    When: get_oauth2_auth_handler is called.
    Then: The client secret is forwarded to the handler unchanged as a plain
          string (not wrapped in / read from a credentials dict).
    """
    params = {
        "authentication": "OAuth 2.0",
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
        "oauth_client_secret": "my-secret",
    }
    handler = get_oauth2_auth_handler(params)
    assert isinstance(handler, OAuth2ClientCredentialsHandler)
    assert handler.client_secret == "my-secret"


def test_get_oauth2_auth_handler_authorization_code_is_plain_string():
    """
    Given: OAuth 2.0 params where authorization_code is a plain string
           (real XSOAR delivery for a type: 14 / TEXT_AREA_ENCRYPTED parameter).
    When: get_oauth2_auth_handler is called with a redirect uri present.
    Then: The authorization_code grant auth_params carry the plain-string code
          verbatim (not a stringified credentials dict).
    """
    params = {
        "authentication": "OAuth 2.0",
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
        "oauth_client_secret": "my-secret",
        "authorization_code": "the-auth-code",
        "redirect_uri": "https://redirect.example.com/callback",
    }
    handler = get_oauth2_auth_handler(params)
    assert isinstance(handler, OAuth2ClientCredentialsHandler)
    assert handler.auth_params["code"] == "the-auth-code"


@patch("GenericAPIEventCollector.add_sensitive_log_strs")
def test_generate_authentication_headers_oauth2_masks_unwrapped_secret(mock_add_sensitive):
    """
    Given: OAuth 2.0 params where oauth_client_secret is a plain string
           (type: 14 / TEXT_AREA_ENCRYPTED delivery).
    When: generate_authentication_headers is called.
    Then: add_sensitive_log_strs is called with the plain-string secret so it is
          masked in the logs (and an empty headers dict is returned, since the
          token is applied dynamically by the auth handler).
    """
    params = {
        "authentication": "OAuth 2.0",
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
        "oauth_client_secret": "my-secret",
    }
    headers = generate_authentication_headers(params)
    assert headers == {}
    mock_add_sensitive.assert_called_once_with("my-secret")


def test_timestamp_format_to_datetime_unparseable_raises():
    """
    Given: a timestamp string that cannot be parsed by any strategy.
    When: timestamp_format_to_datetime is called.
    Then: a DemistoException is raised so the caller skips the event, instead of stamping it
          with the current time and advancing the last run watermark past unfetched events.
    """
    with pytest.raises(DemistoException):
        timestamp_format_to_datetime("not-a-real-timestamp", "%Y-%m-%dT%H:%M:%SZ")


def test_timestamp_format_to_datetime_honors_configured_format():
    """
    Given: an ambiguous date and a configured day-first format.
    When: timestamp_format_to_datetime is called.
    Then: the configured format wins, so 03/04/2024 with "%d/%m/%Y" is the 3rd of April
          rather than being reinterpreted as the 4th of March.
    """
    assert timestamp_format_to_datetime("03/04/2024", "%d/%m/%Y") == datetime(2024, 4, 3)


def test_timestamp_format_to_datetime_falls_back_for_mismatched_format():
    """
    Given: a valid ISO 8601 timestamp that does not match the configured format.
    When: timestamp_format_to_datetime is called.
    Then: the generic parser resolves it rather than failing the event.
    """
    assert timestamp_format_to_datetime("2023-05-01T12:00:00Z", "%d/%m/%Y") == datetime(2023, 5, 1, 12, 0, 0)


@patch("GenericAPIEventCollector.demisto.error")
def test_fetch_events_skips_unparsable_timestamp_without_moving_watermark(mock_error):
    """
    Given: a page of events where one event carries an unparsable timestamp.
    When: fetch_events is called.
    Then: the malformed event is skipped and the watermark advances only to the newest VALID
          event, so subsequent fetches do not silently skip events (regression test).

    demisto.error is mocked because the skip is reported through it, and the test runner
    fails any test that writes to stdout.
    """

    class FakeClient:
        def search_events(self, **kwargs):
            return {
                "value": [
                    {"id": "1", "ts": "2024-01-01T10:00:00Z"},
                    {"id": "2", "ts": "NOT-A-TIMESTAMP"},
                    {"id": "3", "ts": "2024-01-01T11:00:00Z"},
                ]
            }

    next_run, events = fetch_events(
        client=FakeClient(),
        params={"events_keys": "value"},
        last_run={"@first_fetch_datetime": "2024-01-01T00:00:00Z"},
        first_fetch_datetime=datetime(2024, 1, 1),
        endpoint="/e",
        http_method="GET",
        ok_codes=[200],
        events_keys=["value"],
        timestamp_field_config=TimestampFieldConfig(["ts"], "%Y-%m-%dT%H:%M:%SZ"),
    )

    assert len(events) == 2
    assert next_run["@last_fetched_datetime"] == datetime(2024, 1, 1, 11, 0, 0).isoformat()
    # The skip must be reported, not silently swallowed.
    mock_error.assert_called_once()
    assert "NOT-A-TIMESTAMP" in mock_error.call_args[0][0]


class RecordingClient:
    """Returns the given pages in order and records the request of every call."""

    def __init__(self, pages):
        self.pages = list(pages)
        self.requests: list[RequestData] = []

    def search_events(self, **kwargs):
        self.requests.append(kwargs["request_data"])
        return self.pages.pop(0) if self.pages else {"items": []}


def run_fetch(client, params, last_run, http_method="GET"):
    return fetch_events(
        client=client,
        params=params,
        last_run=last_run,
        first_fetch_datetime=datetime(2026, 10, 11),
        endpoint="/e",
        http_method=http_method,
        ok_codes=[200],
        events_keys=["items"],
        timestamp_field_config=TimestampFieldConfig(["datetime"], "%Y-%m-%dT%H:%M:%S"),
    )


def test_fetch_events_pagination_sends_cursor_as_query_param():
    """
    Given: pagination configured with a cursor field that is a list (as built by argToList).
    When: fetch_events paginates a GET endpoint.
    Then: no "unhashable type: 'list'" error, the cursor is sent as a query parameter on the next
          request, and pagination stops on an empty page (regression test, XSUP-78726).
    """
    client = RecordingClient(
        [
            {"items": [{"datetime": "2026-10-12T00:00:00", "seqUpdate": 5}], "seqUpdate": 5},
            {"items": [], "seqUpdate": 5},
        ]
    )
    params = {"pagination_needed": "true", "pagination_field_name": "seqUpdate", "pagination_flag": "seqUpdate"}

    _, events = run_fetch(client, params, {"@first_fetch_datetime": "2026-10-11T00:00:00"})

    assert len(events) == 1
    assert len(client.requests) == 2
    assert client.requests[1].query_params == {"seqUpdate": 5}


def test_fetch_events_pagination_stops_when_cursor_does_not_advance():
    """
    Given: an API that always returns the pagination flag with the same cursor.
    When: fetch_events paginates.
    Then: it stops instead of looping forever.
    """
    page = {"items": [{"datetime": "2026-10-12T00:00:00"}], "next": "abc"}
    client = RecordingClient([page, page, page])
    params = {"pagination_needed": "true", "pagination_field_name": "next", "pagination_flag": "next"}

    run_fetch(client, params, {"@first_fetch_datetime": "2026-10-11T00:00:00"}, http_method="POST")

    assert len(client.requests) == 2
    assert client.requests[1].request_json == {"next": "abc"}


@pytest.mark.parametrize("empty_cursor", ["", 0])
def test_fetch_events_pagination_stops_on_empty_cursor(empty_cursor):
    """
    Given: an API that returns the pagination flag with an empty cursor ("" or 0) on the first page.
    When: fetch_events paginates.
    Then: no extra request is sent with the empty cursor.
    """
    client = RecordingClient([{"items": [{"datetime": "2026-10-12T00:00:00"}], "more": True, "next": empty_cursor}])
    params = {"pagination_needed": "true", "pagination_field_name": "next", "pagination_flag": "more"}

    run_fetch(client, params, {"@first_fetch_datetime": "2026-10-11T00:00:00"})

    assert len(client.requests) == 1


def test_fetch_events_integer_id_first_fetch_accepts_events_with_old_timestamps():
    """
    Given: ID type "integer" and no stored ID yet (first fetch).
    When: the API returns events whose timestamps are older than the first fetch time.
    Then: they are collected and the cursor is set to the highest ID.
    """
    client = RecordingClient(
        [{"items": [{"datetime": "2014-06-04T01:28:00", "seq": 7}, {"datetime": "2020-01-01T00:00:00", "seq": 9}]}]
    )
    params = {"id_keys": "seq", "id_type": "integer"}

    next_run, events = run_fetch(client, params, {"@first_fetch_datetime": "2026-10-11T00:00:00"})

    assert [event["seq"] for event in events] == [7, 9]
    assert next_run["@last_fetched_id"] == "9"


@pytest.mark.parametrize("id_type", ["integer", "string"])
def test_fetch_events_event_without_id_keeps_cursor(id_type):
    """
    Given: a stored cursor and a batch whose last event has no ID.
    When: fetch_events runs.
    Then: the stored cursor is kept instead of being wiped.
    """
    client = RecordingClient([{"items": [{"datetime": "2026-10-12T00:00:00", "seq": 5}, {"datetime": "2026-10-12T00:00:01"}]}])
    params = {"id_keys": "seq", "id_type": id_type}
    last_run = {"@first_fetch_datetime": "2026-10-11T00:00:00", "@last_fetched_id": "3"}

    next_run, _ = run_fetch(client, params, last_run)

    assert next_run["@last_fetched_id"] == "5"


def test_fetch_events_pagination_stops_at_configured_limit():
    """
    Given: a limit of 2 and an API that keeps returning pages with an advancing cursor.
    When: fetch_events paginates.
    Then: it stops once the limit is reached instead of paging up to MAX_INCIDENTS_TO_FETCH.
    """
    client = RecordingClient([{"items": [{"datetime": "2026-10-12T00:00:00"}], "next": str(page)} for page in range(5)])
    params = {"limit": "2", "pagination_needed": "true", "pagination_field_name": "next", "pagination_flag": "next"}

    run_fetch(client, params, {"@first_fetch_datetime": "2026-10-11T00:00:00"})

    assert len(client.requests) == 2


@patch("GenericAPIEventCollector.demisto.error")
def test_fetch_events_skips_event_with_non_integer_id(mock_error):
    """
    Given: ID type "integer" and one event whose ID is not a number.
    When: fetch_events runs.
    Then: that event is skipped and logged, the other events are kept, and the cursor stays numeric.
    """
    client = RecordingClient(
        [
            {
                "items": [
                    {"datetime": "2026-10-12T00:00:00", "seq": 5},
                    {"datetime": "2026-10-12T00:00:01", "seq": "not-a-number"},
                ]
            }
        ]
    )
    params = {"id_keys": "seq", "id_type": "integer"}

    next_run, events = run_fetch(client, params, {"@first_fetch_datetime": "2026-10-11T00:00:00"})

    assert [event["seq"] for event in events] == [5]
    assert next_run["@last_fetched_id"] == "5"
    mock_error.assert_called_once()


def test_fetch_events_integer_id_cursor_accepts_events_with_old_timestamps():
    """
    Given: a feed ordered by an integer update sequence whose timestamp is the original content date
           (Group-IB darkweb items), and a last run holding the previous sequence.
    When: fetch_events runs with ID type "integer".
    Then: events with a higher sequence are ingested even though their timestamp is old, events at
          or below the stored sequence are dropped, and the cursor becomes the maximum sequence
          even when the API returns items out of order (regression test, XSUP-78726).
    """
    client = RecordingClient(
        [
            {
                "items": [
                    {"datetime": "2014-06-04T01:28:00", "seqUpdate": 300},
                    {"datetime": "2025-03-09T17:15:00", "seqUpdate": 100},
                    {"datetime": "2023-12-23T15:28:00", "seqUpdate": 200},
                ]
            }
        ]
    )
    params = {"id_keys": "seqUpdate", "id_type": "integer"}
    last_run = {
        "@first_fetch_datetime": "2026-10-11T00:00:00",
        "@last_fetched_datetime": "2026-10-11T00:00:00",
        "@last_fetched_id": "100",
    }

    next_run, events = run_fetch(client, params, last_run)

    assert [event["seqUpdate"] for event in events] == [300, 200]
    assert next_run["@last_fetched_id"] == "300"
    assert next_run["@last_fetched_datetime"] == "2026-10-11T00:00:00"


def test_fetch_events_integer_id_wrapped_in_one_item_list():
    """
    Given: an integer ID returned as a one-item list (Group-IB breacheddb addInfo.updateTimestampLong).
    When: fetch_events runs with ID type "integer".
    Then: the list is unwrapped, so the fetch does not fail with "is not a valid number" and the cursor
          is saved as a plain number (regression test, XSUP-78726).
    """
    client = RecordingClient(
        [
            {
                "items": [
                    {"datetime": "2020-01-18T12:50:49", "addInfo": {"updateTimestampLong": [1579333849000000]}},
                    {"datetime": "2020-01-18T17:25:52", "addInfo": {"updateTimestampLong": [1579350352000000]}},
                ]
            }
        ]
    )
    params = {"id_keys": "addInfo.updateTimestampLong", "id_type": "integer"}
    last_run = {
        "@first_fetch_datetime": "2026-10-11T00:00:00",
        "@last_fetched_datetime": "2026-10-11T00:00:00",
        "@last_fetched_id": "1579333849000000",
    }

    next_run, events = run_fetch(client, params, last_run)

    assert len(events) == 1
    assert next_run["@last_fetched_id"] == "1579350352000000"


def test_fetch_events_string_id_keeps_time_filter():
    """
    Given: ID type "string".
    When: fetch_events runs with events older than the last fetched time.
    Then: the time filter still applies (string IDs are not comparable), and the last event's ID is kept.
    """
    client = RecordingClient([{"items": [{"datetime": "2020-01-01T00:00:00", "id": "b"}]}])
    params = {"id_keys": "id", "id_type": "string"}
    last_run = {
        "@first_fetch_datetime": "2026-10-11T00:00:00",
        "@last_fetched_datetime": "2026-10-11T00:00:00",
        "@last_fetched_id": "a",
    }

    next_run, events = run_fetch(client, params, last_run)

    assert events == []
    assert next_run["@last_fetched_id"] == "b"


def test_derive_authorize_url_swaps_last_path_segment():
    """
    Given: a Microsoft Entra style token endpoint.
    When: derive_authorize_url is called.
    Then: the sibling authorize endpoint is returned.
    """
    assert (
        derive_authorize_url("https://login.microsoftonline.com/my-tenant/oauth2/v2.0/token")
        == "https://login.microsoftonline.com/my-tenant/oauth2/v2.0/authorize"
    )


def test_derive_authorize_url_handles_auth0():
    """
    Given: an Auth0 token endpoint (the example documented in the integration parameters).
    When: derive_authorize_url is called.
    Then: /authorize at the root is returned, not the non-existent /oauth/authorize.
    """
    assert derive_authorize_url("https://my-tenant.us.auth0.com/oauth/token") == "https://my-tenant.us.auth0.com/authorize"


@patch("GenericAPIEventCollector.return_error", side_effect=SystemExit)
def test_get_oauth2_auth_handler_rejects_partial_authorization_code_config(mock_return_error):
    """
    Given: an authorization code without a redirect uri.
    When: get_oauth2_auth_handler is called.
    Then: the misconfiguration is reported instead of silently degrading to client credentials.
    """
    params = {
        "authentication": "OAuth 2.0",
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
        "oauth_client_secret": "my-secret",
        "authorization_code": "the-auth-code",
    }
    with pytest.raises(SystemExit):
        get_oauth2_auth_handler(params)
    mock_return_error.assert_called_once()


@pytest.mark.parametrize(
    "retry_policy, expected_requests",
    [
        (RetryPolicy(max_attempts=2, retryable_status_codes=()), 1),  # type: ignore[call-arg]  # what main() pins
        (None, 5),  # ContentClient's default, shown for contrast
    ],
)
def test_client_retry_attempts(mocker, retry_policy, expected_requests):
    """
    Given: a Client configured with the pinned retry policy (and, for contrast, the default).
    When: a request repeatedly hits a 503.
    Then: the pinned policy issues exactly one HTTP request.

    ContentClient retries 5 times by default, whereas the BaseClient this integration used
    before OAuth 2.0 support did not retry at all. This guards against silently changing
    fetch duration and failure semantics for existing instances.
    """
    import httpx

    # ContentClient reports each failed attempt through demisto.error; the test runner fails
    # any test that writes to stdout, so capture it here instead.
    mock_error = mocker.patch.object(demisto, "error")

    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(503, json={"error": "boom"})

    kwargs = {"retry_policy": retry_policy} if retry_policy else {}
    client = Client(base_url="https://api.example.com", verify=False, headers={}, proxy=False, **kwargs)

    # _get_async_client() builds a fresh client per event loop, so patch it to keep the
    # mock transport in place for the duration of the request.
    mocker.patch.object(
        Client,
        "_get_async_client",
        side_effect=lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    # Avoid paying the real exponential backoff between attempts.
    mocker.patch("ContentClientApiModule.anyio.sleep", new_callable=mocker.AsyncMock)

    with pytest.raises(Exception):
        client.search_events(
            endpoint="/events",
            http_method="GET",
            request_data=RequestData(None, None, None),
            ok_codes=[200],
        )

    assert calls["count"] == expected_requests
    # Every attempt is reported, and nothing reached stdout.
    assert mock_error.call_count == expected_requests


def test_authorization_code_handler_prefers_stored_refresh_token(mocker):
    """
    Given: a refresh token persisted in the integration context by a previous execution.
    When: the authorization code handler is built.
    Then: the refresh_token grant is used, because replaying the already-redeemed
          authorization code is rejected by the IdP (Entra AADSTS54005).
    """
    mocker.patch.object(demisto, "getIntegrationContext", return_value={"oauth2_refresh_token": "stored-refresh"})
    params = {
        "authentication": "OAuth 2.0",
        "oauth_token_url": "https://auth.example.com/oauth/token",
        "oauth_client_id": "my-client-id",
        "oauth_client_secret": "my-secret",
        "authorization_code": "the-auth-code",
        "redirect_uri": "https://redirect.example.com/callback",
    }
    handler = get_oauth2_auth_handler(params)
    assert handler.auth_params == {"grant_type": "refresh_token", "refresh_token": "stored-refresh"}


# region AuthorizationCodeHandler


def build_authorization_code_handler(mocker, context: dict | None = None) -> AuthorizationCodeHandler:
    """Builds a handler with a controlled integration context.

    The integration context is process-global in demistomock, so every test that touches it
    seeds its own value rather than relying on leftovers from a previously run test.
    """
    store: dict = dict(context or {})
    mocker.patch.object(demisto, "getIntegrationContext", side_effect=lambda: dict(store))
    mocker.patch.object(demisto, "setIntegrationContext", side_effect=store.update)
    return AuthorizationCodeHandler(
        authorization_code="the-auth-code",
        redirect_uri="https://redirect.example.com/callback",
        token_url="https://auth.example.com/oauth/token",
        client_id="my-client-id",
        client_secret="my-secret",
        scope="events:read offline_access",
    )


def make_token_client_factory(mocker, responses: list):
    """Patches httpx.AsyncClient so token POSTs are served from ``responses`` in order.

    Each entry is either an ``httpx.Response`` to return or an exception instance to raise,
    which lets a single test drive the "first call fails, second succeeds" fallback path.
    Returns a dict recording every POST body, so the grant actually sent can be asserted.
    """
    recorded: dict = {"posts": []}
    remaining = list(responses)

    async def fake_post(self, url, data=None, **kwargs):
        recorded["posts"].append({"url": url, "data": data})
        outcome = remaining.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        # raise_for_status() requires a request on the response; a bare httpx.Response has
        # none, so bind the one that would have produced it.
        outcome.request = httpx.Request("POST", url, data=data)
        return outcome

    mocker.patch.object(httpx.AsyncClient, "post", new=fake_post)
    return recorded


class _FakeClient:
    """Stands in for ContentClient: _refresh_token only reads ``_verify`` off it."""

    _verify = False


@pytest.mark.asyncio
async def test_refresh_token_stores_rotated_refresh_token_and_sets_expiry(mocker):
    """
    Given: an IdP that returns a new access token and a rotated refresh token.
    When: _refresh_token is awaited.
    Then: the access token is applied, the rotated refresh token is persisted to the
          integration context, and the grant switches to refresh_token for the next call.
    """
    mocker.patch.object(demisto, "debug")
    mock_add_sensitive = mocker.patch("GenericAPIEventCollector.add_sensitive_log_strs")
    handler = build_authorization_code_handler(mocker)
    make_token_client_factory(
        mocker,
        [httpx.Response(200, json={"access_token": "new-access", "refresh_token": "rotated-refresh", "expires_in": 120})],
    )

    await handler._refresh_token(_FakeClient())

    assert handler._access_token == "new-access"
    assert handler._stored_refresh_token == "rotated-refresh"
    # The next acquisition must not replay the single-use authorization code.
    assert handler.auth_params == {"grant_type": "refresh_token", "refresh_token": "rotated-refresh"}
    # Both the access token and the rotated refresh token must be masked in the logs.
    masked = [call.args[0] for call in mock_add_sensitive.call_args_list]
    assert "new-access" in masked
    assert "rotated-refresh" in masked


@pytest.mark.asyncio
async def test_refresh_token_expiry_uses_the_same_clock_as_the_base_class(mocker):
    """
    Given: a token response with an expires_in of 120 seconds.
    When: _refresh_token is awaited.
    Then: _expires_at is derived from the monotonic clock the base class compares against.

    The base class checks ``_now() >= self._expires_at - 60``, and ``_now()`` is
    time.monotonic(). Writing a wall-clock value here would mix clocks and the token would
    never be seen as expired, so collection would keep sending a dead bearer token.
    """
    mocker.patch.object(demisto, "debug")
    mocker.patch("GenericAPIEventCollector.add_sensitive_log_strs")
    handler = build_authorization_code_handler(mocker)
    make_token_client_factory(
        mocker,
        [httpx.Response(200, json={"access_token": "new-access", "refresh_token": "r", "expires_in": 120})],
    )

    before = time.monotonic()
    await handler._refresh_token(_FakeClient())
    after = time.monotonic()

    assert before + 120 <= handler._expires_at <= after + 120
    assert not handler._should_refresh()


@pytest.mark.asyncio
async def test_refresh_token_falls_back_to_authorization_code_when_refresh_token_rejected(mocker):
    """
    Given: a stored refresh token that the IdP rejects with an HTTP 400.
    When: _refresh_token is awaited.
    Then: the authorization code is redeemed as a one-time fallback and succeeds.
    """
    mocker.patch.object(demisto, "debug")
    mocker.patch("GenericAPIEventCollector.add_sensitive_log_strs")
    handler = build_authorization_code_handler(mocker, {"oauth2_refresh_token": "stale-refresh"})
    assert handler.auth_params["grant_type"] == "refresh_token"

    rejection = httpx.HTTPStatusError(
        "invalid_grant",
        request=httpx.Request("POST", "https://auth.example.com/oauth/token"),
        response=httpx.Response(400, json={"error": "invalid_grant"}),
    )
    recorded = make_token_client_factory(
        mocker,
        [rejection, httpx.Response(200, json={"access_token": "new-access", "refresh_token": "fresh-refresh"})],
    )

    await handler._refresh_token(_FakeClient())

    assert handler._access_token == "new-access"
    assert len(recorded["posts"]) == 2
    assert recorded["posts"][0]["data"]["grant_type"] == "refresh_token"
    # The fallback redeems the configured authorization code exactly once.
    assert recorded["posts"][1]["data"]["grant_type"] == "authorization_code"
    assert recorded["posts"][1]["data"]["code"] == "the-auth-code"


@pytest.mark.xfail(
    strict=True,
    reason=(
        "Known defect: _request_token wraps every exception - including httpx.TimeoutException - "
        "into ContentClientAuthenticationError, so _refresh_token cannot distinguish 'the IdP "
        "rejected the refresh token' from 'the network blipped' and redeems the single-use "
        "authorization code on a transient fault. Narrow the fallback to httpx.HTTPStatusError "
        "causes; this test then passes and the marker should be removed."
    ),
)
@pytest.mark.asyncio
async def test_refresh_token_does_not_burn_the_authorization_code_on_a_timeout(mocker):
    """
    Given: a stored refresh token and a transient network timeout during the token request.
    When: _refresh_token is awaited.
    Then: the error propagates and the single-use authorization code is NOT replayed.

    An authorization code can be redeemed once. Treating a timeout as "refresh token
    rejected" would burn the code on a transient fault and permanently lock the instance out,
    since both the stale refresh token and the redeemed code would then be dead.
    """
    mocker.patch.object(demisto, "debug")
    mocker.patch("GenericAPIEventCollector.add_sensitive_log_strs")
    handler = build_authorization_code_handler(mocker, {"oauth2_refresh_token": "stored-refresh"})
    recorded = make_token_client_factory(mocker, [httpx.TimeoutException("connection timed out")])

    with pytest.raises(ContentClientAuthenticationError):
        await handler._refresh_token(_FakeClient())

    assert len(recorded["posts"]) == 1, "a timeout must not trigger the authorization-code fallback"
    assert recorded["posts"][0]["data"]["grant_type"] == "refresh_token"
    assert handler._stored_refresh_token == "stored-refresh"


@pytest.mark.asyncio
async def test_refresh_token_raises_when_the_response_has_no_access_token(mocker):
    """
    Given: an IdP that returns HTTP 200 with a body that omits access_token.
    When: _refresh_token is awaited.
    Then: a ContentClientAuthenticationError is raised rather than a None bearer token
          being silently attached to every subsequent request.
    """
    mocker.patch.object(demisto, "debug")
    mocker.patch("GenericAPIEventCollector.add_sensitive_log_strs")
    handler = build_authorization_code_handler(mocker)
    make_token_client_factory(mocker, [httpx.Response(200, json={"token_type": "Bearer"})])

    with pytest.raises(ContentClientAuthenticationError, match="No access_token in response"):
        await handler._refresh_token(_FakeClient())

    assert handler._access_token is None


@pytest.mark.xfail(
    strict=True,
    reason=(
        "Known gap: when the IdP returns no refresh_token, _store_refresh_token silently "
        "returns and the handler stays on the authorization_code grant, so the next expiry "
        "replays an already-redeemed code and fails with an opaque error an hour later. "
        "generate_login_url_command warns about the missing offline_access scope up front, but "
        "nothing detects it at runtime. Emit a demisto.error here; this test then passes and "
        "the marker should be removed."
    ),
)
@pytest.mark.asyncio
async def test_refresh_token_warns_when_the_idp_returns_no_refresh_token(mocker):
    """
    Given: an authorization-code redemption that returns no refresh token (a missing
           offline_access scope is the usual cause).
    When: _refresh_token is awaited.
    Then: the problem is reported immediately instead of surfacing an hour later as an
          opaque auth failure when the access token expires.
    """
    mocker.patch.object(demisto, "debug")
    mocker.patch("GenericAPIEventCollector.add_sensitive_log_strs")
    mock_error = mocker.patch.object(demisto, "error")
    handler = build_authorization_code_handler(mocker)
    make_token_client_factory(mocker, [httpx.Response(200, json={"access_token": "only-access", "expires_in": 3600})])

    await handler._refresh_token(_FakeClient())

    assert handler._stored_refresh_token is None
    assert mock_error.called, "a missing refresh token must be reported when it happens"
    assert "offline_access" in " ".join(str(call.args[0]) for call in mock_error.call_args_list)


def test_store_refresh_token_persists_masks_and_short_circuits(mocker):
    """
    Given: a handler with no stored refresh token.
    When: _store_refresh_token is called with a new value, then the same value, then an
          empty value.
    Then: only the genuinely new value is written to the integration context and masked.
    """
    mocker.patch.object(demisto, "debug")
    mock_add_sensitive = mocker.patch("GenericAPIEventCollector.add_sensitive_log_strs")
    handler = build_authorization_code_handler(mocker)
    mock_set_context = mocker.patch("GenericAPIEventCollector.set_integration_context")

    handler._store_refresh_token("brand-new")
    assert mock_set_context.call_count == 1
    assert mock_set_context.call_args.args[0]["oauth2_refresh_token"] == "brand-new"
    mock_add_sensitive.assert_called_with("brand-new")

    # An unchanged token must not churn the context.
    handler._store_refresh_token("brand-new")
    assert mock_set_context.call_count == 1

    # An empty token must never overwrite a good one.
    handler._store_refresh_token("")
    assert mock_set_context.call_count == 1
    assert handler._stored_refresh_token == "brand-new"


def test_store_refresh_token_preserves_other_integration_context_keys(mocker):
    """
    Given: an integration context that already holds unrelated state.
    When: a rotated refresh token is persisted.
    Then: the unrelated keys survive, so the handler does not clobber other state.
    """
    mocker.patch.object(demisto, "debug")
    mocker.patch("GenericAPIEventCollector.add_sensitive_log_strs")
    handler = build_authorization_code_handler(mocker, {"unrelated_key": "keep-me"})
    mock_set_context = mocker.patch("GenericAPIEventCollector.set_integration_context")

    handler._store_refresh_token("rotated")

    written = mock_set_context.call_args.args[0]
    assert written["oauth2_refresh_token"] == "rotated"
    assert written["unrelated_key"] == "keep-me"


def test_authorization_code_handler_uses_code_grant_when_context_is_empty(mocker):
    """
    Given: an empty integration context (a first-ever run).
    When: the handler is built.
    Then: the authorization_code grant carries both the code and the redirect uri, which
          the IdP requires to match the one used to obtain the code.
    """
    mocker.patch.object(demisto, "debug")
    handler = build_authorization_code_handler(mocker)

    assert handler.auth_params == {
        "grant_type": "authorization_code",
        "code": "the-auth-code",
        "redirect_uri": "https://redirect.example.com/callback",
    }
    assert handler.name == "oauth2_authorization_code"


@pytest.mark.asyncio
async def test_request_token_wraps_http_errors_with_status_and_body(mocker):
    """
    Given: an IdP that rejects the token request with an HTTP 401.
    When: _request_token is awaited.
    Then: the failure is wrapped in ContentClientAuthenticationError carrying the status
          code and body, so the cause is diagnosable from the war room.
    """
    mocker.patch.object(demisto, "debug")
    handler = build_authorization_code_handler(mocker)
    make_token_client_factory(
        mocker,
        [
            httpx.HTTPStatusError(
                "unauthorized",
                request=httpx.Request("POST", "https://auth.example.com/oauth/token"),
                response=httpx.Response(401, text="invalid_client"),
            )
        ],
    )

    with pytest.raises(ContentClientAuthenticationError) as exc_info:
        await handler._request_token(_FakeClient(), {"grant_type": "refresh_token"})

    assert "401" in str(exc_info.value)
    assert "invalid_client" in str(exc_info.value)


@pytest.mark.asyncio
async def test_request_token_includes_credentials_and_scope_in_the_body(mocker):
    """
    Given: a handler configured with a scope.
    When: _request_token is awaited.
    Then: the POST body carries the client credentials, the grant, and the scope.
    """
    mocker.patch.object(demisto, "debug")
    handler = build_authorization_code_handler(mocker)
    recorded = make_token_client_factory(mocker, [httpx.Response(200, json={"access_token": "a"})])

    await handler._request_token(_FakeClient(), {"grant_type": "refresh_token", "refresh_token": "r"})

    body = recorded["posts"][0]["data"]
    assert body["client_id"] == "my-client-id"
    assert body["client_secret"] == "my-secret"
    assert body["grant_type"] == "refresh_token"
    assert body["scope"] == "events:read offline_access"


@pytest.mark.asyncio
async def test_request_token_omits_scope_when_not_configured(mocker):
    """
    Given: a handler with no scope configured.
    When: _request_token is awaited.
    Then: no scope key is sent, since some IdPs reject an empty scope parameter.
    """
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(demisto, "getIntegrationContext", return_value={})
    handler = AuthorizationCodeHandler(
        authorization_code="the-auth-code",
        redirect_uri="https://redirect.example.com/callback",
        token_url="https://auth.example.com/oauth/token",
        client_id="my-client-id",
        client_secret="my-secret",
        scope=None,
    )
    recorded = make_token_client_factory(mocker, [httpx.Response(200, json={"access_token": "a"})])

    await handler._request_token(_FakeClient(), {"grant_type": "refresh_token", "refresh_token": "r"})

    assert "scope" not in recorded["posts"][0]["data"]


# endregion


@pytest.mark.parametrize(
    "token_url, expected",
    [
        # A bare domain has no path segment to swap.
        ("https://auth.example.com", "https://auth.example.com/authorize"),
        ("https://auth.example.com/", "https://auth.example.com/authorize"),
        # A trailing slash must not produce a doubled or empty final segment.
        (
            "https://login.microsoftonline.com/tid/oauth2/v2.0/token/",
            "https://login.microsoftonline.com/tid/oauth2/v2.0/authorize",
        ),
        # Auth0 keeps /authorize at the root rather than beside the token endpoint.
        ("https://my-tenant.us.auth0.com/oauth/token/", "https://my-tenant.us.auth0.com/authorize"),
        # Query strings and fragments on the token URL must not leak into the authorize URL.
        ("https://auth.example.com/oauth2/token?foo=bar", "https://auth.example.com/oauth2/authorize"),
    ],
)
def test_derive_authorize_url_edge_cases(token_url, expected):
    """
    Given: token endpoint URLs with no path, a trailing slash, or a query string.
    When: derive_authorize_url is called.
    Then: a well-formed authorize URL is produced without empty or doubled path segments.
    """
    assert derive_authorize_url(token_url) == expected


def test_fetch_events_logging_does_not_scale_with_event_count(mocker):
    """
    Given: a response with many events, most older than the last fetch and several with a bad timestamp.
    When: fetch_events processes them.
    Then: the number of demisto.debug/error calls does not grow with the event count, because each
          call is a synchronous server round trip that made large fetches time out (XSUP-81993).
    """
    mock_debug = mocker.patch.object(demisto, "debug")
    mock_error = mocker.patch.object(demisto, "error")
    old_events = [{"datetime": "2020-04-16T16:36:26", "seq": i} for i in range(500)]
    bad_events = [{"datetime": "NOT-A-TIMESTAMP", "seq": 1000 + i} for i in range(5)]
    client = RecordingClient([{"items": old_events + bad_events + [{"datetime": "2026-10-12T00:00:00", "seq": 9999}]}])

    _, events = run_fetch(client, {"id_keys": "seq", "id_type": "string"}, {"@first_fetch_datetime": "2026-10-11T00:00:00"})

    assert [event["seq"] for event in events] == [9999]
    assert mock_debug.call_count < 30
    mock_error.assert_called_once()
    summary = next(call.args[0] for call in mock_debug.call_args_list if call.args[0].startswith("Processed "))
    assert "506 events: 1 new, 500 older than" in summary
    assert "5 with an unparsable timestamp" in summary
