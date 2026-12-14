import copy

import demistomock as demisto
import pytest
from CommonServerPython import DemistoException
from CyberArkAIM_v2 import Client, fetch_credentials, list_credentials_command
from test_data.context import LIST_CREDENTIALS_CONTEXT
from test_data.get_credentials_res import LIST_CREDENTIALS_RAW


@pytest.mark.parametrize(
    "command, get_credentials_res, context",
    [(list_credentials_command, copy.deepcopy(LIST_CREDENTIALS_RAW), LIST_CREDENTIALS_CONTEXT)],
)
def test_cyberark_aim_commands(command, get_credentials_res, context, mocker):
    """Unit test
    Given
    - raw response of the http request
    When
    - mock the http request result
    Then
    - create the context
    - validate the expected_result and the created context
    - make sure the key "Content" that contains the password doesn't appear in content or raw_response
    """
    client = Client(
        server_url="https://api.cyberark.com/",
        use_ssl=False,
        proxy=False,
        app_id="app",
        folder="Root",
        safe="safe1",
        credentials_object="name1,name2",
        username="",
        password="",
        cert_text="",
        key_text="",
    )
    mocker.patch.object(Client, "get_credentials", side_effect=lambda name: get_credentials_res[name])

    outputs = command(client)
    results = outputs.to_context()
    assert results.get("EntryContext") == context
    assert not results.get("EntryContext")["CyberArkAIM(val.Name && val.Name == obj.Name)"][0].get("Content")
    assert not results.get("Contents")[0].get("Content")


@pytest.mark.parametrize(
    "creds_name_to_fetch, expected_res",
    [
        (
            "name1",
            [
                {
                    "user": "username1",
                    "password": "password1",
                    "name": "name1",
                }
            ],
        ),
        (
            None,
            [
                {
                    "user": "username1",
                    "password": "password1",
                    "name": "name1",
                },
                {
                    "user": "username2",
                    "password": "password2",
                    "name": "name2",
                },
                {
                    "user": "username3",
                    "password": "password3",
                    "name": "name3",
                },
            ],
        ),
    ],
)
def test_cyberark_fetch_credentials(creds_name_to_fetch, expected_res, mocker):
    """
    Given
    - Case A: Creds name to fetch credentials is 'name1'
    - Case B: No specific creds were asked in fetch credentials
    When
    - Running fetch-credentials process
    Then
    - Ensure that the credentials returned to demisto are: [(username1,password1,name1)]
    - Ensure that all credentials were returned to demisto:
        [(username1,password1,name1),(username2,password2,name2),(username3,password3,name3)]
    """
    client = Client(
        server_url="https://api.cyberark.com/",
        use_ssl=False,
        proxy=False,
        app_id="app",
        folder="Root",
        safe="safe1",
        credentials_object="name1,name2,name3",
        username="",
        password="",
        cert_text="",
        key_text="",
    )
    mocker.patch.object(Client, "get_credentials", side_effect=lambda name: LIST_CREDENTIALS_RAW[name])
    mocker.patch.object(demisto, "credentials")
    fetch_credentials(client, {"identifier": creds_name_to_fetch})
    demisto.credentials.assert_called_with(expected_res)


@pytest.mark.parametrize("creds_name_to_fetch, get_call_num, expected_res", [("name1, name2", 2, "ok"), ("", 1, "ok")])
def test_test_module_passes(creds_name_to_fetch, get_call_num, expected_res, mocker):
    """
    Given
    - Case A: Creds name to fetch credentials is 'name1, name2'
    - Case B: No specific creds were asked in fetch credentials
    When
    - Running fetch-credentials process
    Then
    - Ensure that the credentials returned to demisto are: [(username1,password1,name1)]
    - Ensure that all credentials were returned to demisto: [(username1,password1,name1),(username2,password2,name2)]
    """
    from CyberArkAIM_v2 import test_module

    client = Client(
        server_url="https://api.example.com/",
        use_ssl=False,
        proxy=False,
        app_id="app",
        folder="Root",
        safe="safe1",
        credentials_object=creds_name_to_fetch,
        username="",
        password="",
        cert_text="",
        key_text="",
    )
    get_mock = mocker.patch.object(Client, "get_credentials")
    res = test_module(client)
    assert get_mock.call_count == get_call_num
    assert res == expected_res


NOT_FOUND_ERROR = (
    'Error in API call [404] - Not Found {"ErrorCode": "APPAP004E", "ErrorMsg": "Password object matching query '
    '[Folder=Root;Object=missing_name;Safe=safe1] was not found (Diagnostic Info: 1)."}'
)


def get_credentials_or_not_found(name: str) -> dict:
    """Mock of Client.get_credentials that raises the CyberArk 404 for names missing from the vault."""
    if name not in LIST_CREDENTIALS_RAW:
        raise DemistoException(NOT_FOUND_ERROR)
    return LIST_CREDENTIALS_RAW[name]


def create_client(credentials_object: str) -> Client:
    return Client(
        server_url="https://api.cyberark.com/",
        use_ssl=False,
        proxy=False,
        app_id="app",
        folder="Root",
        safe="safe1",
        credentials_object=credentials_object,
        username="",
        password="",
        cert_text="",
        key_text="",
    )


@pytest.mark.parametrize(
    "credentials_object, expected_res",
    [
        (
            "name1,missing_name,name3",
            [
                {"user": "username1", "password": "password1", "name": "name1"},
                {"user": "username3", "password": "password3", "name": "name3"},
            ],
        ),
        ("missing_name", []),
    ],
)
def test_fetch_credentials_skips_failed_names(credentials_object, expected_res, mocker):
    """
    Given
    - Case A: Three configured credential names, one of them missing in the vault (CyberArk returns 404 APPAP004E).
    - Case B: A single configured credential name that is missing in the vault (XSUP-82372).
    When
    - Running fetch-credentials without a specific identifier.
    Then
    - The fetch does not fail, and only the credentials that were found are returned to the server.
    - An error is logged for each name that failed.
    """
    client = create_client(credentials_object)
    mocker.patch.object(Client, "get_credentials", side_effect=get_credentials_or_not_found)
    mocker.patch.object(demisto, "credentials")
    error_log = mocker.patch.object(demisto, "error")

    fetch_credentials(client, {})

    demisto.credentials.assert_called_with(expected_res)
    error_log.assert_called_once()
    assert "missing_name" in error_log.call_args[0][0]


def test_test_module_fails_on_missing_credential_name(mocker):
    """
    Given
    - A configured credential name that is missing in the vault.
    When
    - Running test-module.
    Then
    - The error is raised, so a misconfigured name is still reported when the user clicks Test.
    """
    from CyberArkAIM_v2 import test_module

    client = create_client("name1,missing_name")
    mocker.patch.object(Client, "get_credentials", side_effect=get_credentials_or_not_found)

    with pytest.raises(DemistoException, match="APPAP004E"):
        test_module(client)


def test_list_credentials_command_fails_on_missing_credential_name(mocker):
    """
    Given
    - A configured credential name that is missing in the vault.
    When
    - Running cyberark-aim-list-credentials.
    Then
    - The error is raised, so a user running the command sees the misconfiguration.
    """
    client = create_client("name1,missing_name")
    mocker.patch.object(Client, "get_credentials", side_effect=get_credentials_or_not_found)

    with pytest.raises(DemistoException, match="APPAP004E"):
        list_credentials_command(client)
