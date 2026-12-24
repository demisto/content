import demistomock as demisto
import pytest
from CommonServerPython import CommandResults, DemistoException
from pytest import raises  # noqa: PT013
from SingleConnect import (
    DEPRECATED_COMMANDS,
    Client,
    get_sapm_user_info_command,
    list_all_sapm_accounts_command,
    main,
    search_sapm_with_secret_name_command,
    show_password_command,
)
from test_data.http_responses import (
    EMPTY_SEARCH_SAPM_ACCOUNTS_RESPONSE,
    ERROR_MESSAGE_RESPONSE,
    GET_SAPM_USER_INFO_RESPONSE,
    SEARCH_SAPM_ACCOUNTS_RESPONSE,
    SHOW_PASSWORD_RESPONSE,
)

UNEXPECTED_RESPONSE_FORMAT = "Unexpected response format"

ERROR_KRON_PAM = "Error in Kron PAM API call"

ARGS_SEARCH_SAPM_WITH_SECRET_NAME = {"secret_name": "account7"}

ARGS_GET_SAPM_USER_INFO = {"device_ip": "123141"}

ARGS_SHOW_PASSWORD = {"password_expiration_in_minute": 30, "vault_db_id": 642365, "comment": "reason for password request"}

EMPTY_DICT = {}

EMPTY_LIST = []

AUTHENTICATION_ERROR_RESPONSE = "Error in API call [401]"

AUTHENTICATION_ERROR_MESSAGE = "Authentication Error: Make sure username and password are correctly set"

HEADER_XSRF_TOKEN = {"XSRF-TOKEN": "4b6794ebc982f8aa3786d745555d8dc3"}

PARAMS = {"url": "https://localhost", "credentials": {"identifier": "admin", "password": "admin"}}


@pytest.mark.parametrize(
    "search_command, args, invalid_response_type",
    [
        (list_all_sapm_accounts_command, {}, EMPTY_DICT),
        (search_sapm_with_secret_name_command, ARGS_SEARCH_SAPM_WITH_SECRET_NAME, EMPTY_DICT),
    ],
)
def test_search_sapm_account_commands(search_command, args, invalid_response_type, mocker):
    mocker.patch.object(Client, "_generate_token")

    mocker.patch.object(
        Client,
        "_http_request",
        side_effect=[
            SEARCH_SAPM_ACCOUNTS_RESPONSE,
            EMPTY_SEARCH_SAPM_ACCOUNTS_RESPONSE,
            invalid_response_type,
            ERROR_MESSAGE_RESPONSE,
        ],
    )

    client = Client(base_url="https://localhost", username="admin", password="admin", use_ssl=False, proxy=False)

    command_output = search_command(client, **args)
    assert type(command_output) is CommandResults
    assert command_output.outputs == SEARCH_SAPM_ACCOUNTS_RESPONSE.get("searchResults")

    command_output_empty_body = search_command(client, **args)
    assert type(command_output_empty_body) is CommandResults
    assert command_output_empty_body.outputs == EMPTY_SEARCH_SAPM_ACCOUNTS_RESPONSE.get("searchResults")

    with raises(Exception, match=UNEXPECTED_RESPONSE_FORMAT):
        search_command(client, **args)
    with raises(Exception, match=ERROR_KRON_PAM):
        search_command(client, **args)


@pytest.mark.parametrize(
    "command, args, http_response, invalid_response_type",
    [
        (get_sapm_user_info_command, ARGS_GET_SAPM_USER_INFO, GET_SAPM_USER_INFO_RESPONSE, EMPTY_DICT),
        (show_password_command, ARGS_SHOW_PASSWORD, SHOW_PASSWORD_RESPONSE, EMPTY_LIST),
    ],
)
def test_single_connect_commands(command, args, http_response, invalid_response_type, mocker):
    mocker.patch.object(Client, "_generate_token")

    mocker.patch.object(Client, "_http_request", side_effect=[http_response, invalid_response_type, ERROR_MESSAGE_RESPONSE])

    client = Client(base_url="https://localhost", username="admin", password="admin", use_ssl=False, proxy=False)

    command_output = command(client, **args)
    assert type(command_output) is CommandResults
    assert command_output.outputs == http_response

    with raises(Exception, match=UNEXPECTED_RESPONSE_FORMAT):
        command(client, **args)
    with raises(Exception, match=ERROR_KRON_PAM):
        command(client, **args)


def test_generate_token_authentication_fail(mocker):
    mocker.patch.object(Client, "_http_request", side_effect=[DemistoException(AUTHENTICATION_ERROR_RESPONSE)])

    with raises(DemistoException, match=AUTHENTICATION_ERROR_MESSAGE):
        Client(base_url="https://localhost", username="admin", password="admin", use_ssl=False, proxy=False)


def test_generate_token_success(requests_mock):
    requests_mock.post("https://localhost/aioc-rest-web/rest/login", headers=HEADER_XSRF_TOKEN)
    client = Client(base_url="https://localhost", username="admin", password="admin", use_ssl=False, proxy=False)
    assert HEADER_XSRF_TOKEN.get("XSRF-TOKEN") == client._token


@pytest.mark.parametrize("deprecated_command, replacement_command", list(DEPRECATED_COMMANDS.items()))
def test_deprecated_commands_return_error(deprecated_command, replacement_command, mocker):
    mocker.patch.object(demisto, "command", return_value=deprecated_command)
    mocker.patch.object(demisto, "params", return_value=PARAMS)
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch.object(Client, "_generate_token")
    mocker.patch.object(Client, "logout")
    return_error_mock = mocker.patch("SingleConnect.return_error")

    main()

    assert return_error_mock.call_args[0][0] == (
        f"Failed to execute {deprecated_command} command. "
        f"Error: {deprecated_command} command is deprecated. Use {replacement_command} instead."
    )
