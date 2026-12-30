from unittest.mock import call

import demistomock as demisto
import pytest
import ServiceNowIAMApiModule
import CommonServerPython
from CommonServerPython import UcpException
from IAMApiModule import *
from requests import Response, Session
from ServiceNowIAMApiModule import (
    Client,
    get_ucp_basic_credentials,
    create_user_command,
    disable_user_command,
    get_mapping_fields_command,
    get_user_command,
    update_user_command,
)

SERVICENOW_USER_OUTPUT = {
    "sys_id": "mock_id",
    "user_name": "mock_user_name",
    "first_name": "mock_first_name",
    "last_name": "mock_last_name",
    "active": "true",
    "email": "testdemisto2@paloaltonetworks.com",
}

SERVICENOW_DISABLED_USER_OUTPUT = {
    "sys_id": "mock_id",
    "user_name": "mock_user_name",
    "first_name": "mock_first_name",
    "last_name": "mock_last_name",
    "active": "false",
    "email": "testdemisto2@paloaltonetworks.com",
}

BASE_URL = "https://test.com"


def mock_client():
    client = Client(base_url=BASE_URL)
    return client


def get_outputs_from_user_profile(user_profile):
    entry_context = user_profile.to_entry()
    outputs = entry_context.get("Contents")
    return outputs


@pytest.mark.parametrize(
    "args, mock_url",
    [
        (
            {"user-profile": {"email": "testdemisto2@paloaltonetworks.com"}},
            f"{BASE_URL}/table/sys_user?email=testdemisto2@paloaltonetworks.com",
        ),
        (
            {"user-profile": {"email": "testdemisto2@paloaltonetworks.com", "user_name": "mock_user_name"}},
            f"{BASE_URL}/table/sys_user?user_name=mock_user_name",
        ),
        (
            {"user-profile": {"email": "testdemisto2@paloaltonetworks.com", "id": "mock_id", "user_name": "mock_user_name"}},
            f"{BASE_URL}/table/sys_user?sys_id=mock_id",
        ),
    ],
)
def test_get_user_command__existing_user(mocker, args, mock_url, requests_mock):
    """
    Given:
        - A ServiceNow IAM client object
        - A user-profile argument that contains an email of a user
    When:
        - The user exists in ServiceNow
        - Calling function get_user_command
        Cases:
        Case a: User profile contains username data.
        Case b: User profile contains username and email data.
        Case c: User profile contains username, email and ID data.
    Then:
        - Ensure the resulted User Profile object holds the correct user details
        Cases:
        Case a: Mocked URL querying by username is called.
        Case b: Mocked URL querying by email is called.
        Case c: Mocked URL querying by ID is called.
    """
    client = mock_client()
    requests_mock.get(mock_url, json={"result": [SERVICENOW_USER_OUTPUT]})
    mocker.patch.object(IAMUserProfile, "update_with_app_data", return_value={})

    user_profile = get_user_command(client, args, "mapper_in", "mapper_out")
    outputs = get_outputs_from_user_profile(user_profile)

    assert outputs.get("action") == IAMActions.GET_USER
    assert outputs.get("success") is True
    assert outputs.get("active") is True
    assert outputs.get("id") == "mock_id"
    assert outputs.get("username") == "mock_user_name"
    assert outputs.get("details", {}).get("first_name") == "mock_first_name"
    assert outputs.get("details", {}).get("last_name") == "mock_last_name"


def test_get_user_command__non_existing_user(mocker):
    """
    Given:
        - A ServiceNow IAM client object
        - A user-profile argument that contains an email a user
    When:
        - The user does not exist in ServiceNow
        - Calling function get_user_command
    Then:
        - Ensure the resulted User Profile object holds information about an unsuccessful result.
    """
    client = mock_client()
    args = {"user-profile": {"email": "testdemisto2@paloaltonetworks.com"}}

    mocker.patch.object(client, "get_user", return_value=None)

    user_profile = get_user_command(client, args, "mapper_in", "mapper_out")
    outputs = get_outputs_from_user_profile(user_profile)

    assert outputs.get("action") == IAMActions.GET_USER
    assert outputs.get("success") is False
    assert outputs.get("errorCode") == IAMErrors.USER_DOES_NOT_EXIST[0]
    assert outputs.get("errorMessage") == IAMErrors.USER_DOES_NOT_EXIST[1]


def test_get_user_command__bad_response(mocker):
    """
    Given:
        - A ServiceNow IAM client object
        - A user-profile argument that contains an email of a non-existing user in ServiceNow
    When:
        - Calling function get_user_command
        - A bad response (500) is returned from ServiceNow's API
    Then:
        - Ensure the resulted User Profile object holds information about the bad response.
    """
    import demistomock as demisto

    client = mock_client()
    args = {"user-profile": {"email": "testdemisto2@paloaltonetworks.com"}}

    bad_response = Response()
    bad_response.status_code = 500
    bad_response._content = b'{"error": {"detail": "details", "message": "message"}}'

    mocker.patch.object(demisto, "error")
    mocker.patch.object(Session, "request", return_value=bad_response)

    user_profile = get_user_command(client, args, "mapper_in", "mapper_out")
    outputs = get_outputs_from_user_profile(user_profile)

    assert outputs.get("action") == IAMActions.GET_USER
    assert outputs.get("success") is False
    assert outputs.get("errorCode") == 500
    assert outputs.get("errorMessage") == "message: details"


def test_create_user_command__success(mocker):
    """
    Given:
        - A ServiceNow IAM client object
        - A user-profile argument that contains an email of a non-existing user in ServiceNow
    When:
        - Calling function create_user_command
    Then:
        - Ensure a User Profile object with the user data is returned
    """
    client = mock_client()
    args = {"user-profile": {"email": "testdemisto2@paloaltonetworks.com"}}

    mocker.patch.object(client, "get_user", return_value=None)
    mocker.patch.object(client, "create_user", return_value=SERVICENOW_USER_OUTPUT)

    user_profile = create_user_command(
        client, args, "mapper_out", is_command_enabled=True, is_update_enabled=False, is_enable_enabled=False
    )
    outputs = get_outputs_from_user_profile(user_profile)

    assert outputs.get("action") == IAMActions.CREATE_USER
    assert outputs.get("success") is True
    assert outputs.get("active") is True
    assert outputs.get("id") == "mock_id"
    assert outputs.get("username") == "mock_user_name"
    assert outputs.get("details", {}).get("first_name") == "mock_first_name"
    assert outputs.get("details", {}).get("last_name") == "mock_last_name"


def test_create_user_command__user_already_exists(mocker):
    """
    Given:
        - A ServiceNow IAM client object
        - A user-profile argument that contains an email of a user
    When:
        - The user already exists in ServiceNow and disabled
        - allow-enable argument is false
        - Calling function create_user_command
    Then:
        - Ensure the command is considered successful and the user is still disabled
    """
    client = mock_client()
    args = {"user-profile": {"email": "testdemisto2@paloaltonetworks.com"}, "allow-enable": "false"}

    mocker.patch.object(client, "get_user", return_value=SERVICENOW_DISABLED_USER_OUTPUT)
    mocker.patch.object(client, "update_user", return_value=SERVICENOW_DISABLED_USER_OUTPUT)

    user_profile = create_user_command(
        client, args, "mapper_out", is_command_enabled=True, is_update_enabled=True, is_enable_enabled=True
    )
    outputs = get_outputs_from_user_profile(user_profile)

    assert outputs.get("action") == IAMActions.UPDATE_USER
    assert outputs.get("success") is True
    assert outputs.get("active") is False
    assert outputs.get("id") == "mock_id"
    assert outputs.get("username") == "mock_user_name"
    assert outputs.get("details", {}).get("first_name") == "mock_first_name"
    assert outputs.get("details", {}).get("last_name") == "mock_last_name"


def test_update_user_command__non_existing_user(mocker):
    """
    Given:
        - A ServiceNow IAM client object
        - A user-profile argument that contains user data
    When:
        - The user does not exist in ServiceNow
        - create-if-not-exists parameter is checked
        - Create User command is enabled
        - Calling function update_user_command
    Then:
        - Ensure the create action is executed
        - Ensure a User Profile object with the user data is returned
    """
    client = mock_client()
    args = {"user-profile": {"email": "testdemisto2@paloaltonetworks.com", "givenname": "mock_first_name"}}

    mocker.patch.object(client, "get_user", return_value=None)
    mocker.patch.object(client, "create_user", return_value=SERVICENOW_USER_OUTPUT)

    user_profile = update_user_command(
        client,
        args,
        "mapper_out",
        is_command_enabled=True,
        is_enable_enabled=False,
        is_create_user_enabled=True,
        create_if_not_exists=True,
    )
    outputs = get_outputs_from_user_profile(user_profile)

    assert outputs.get("action") == IAMActions.CREATE_USER
    assert outputs.get("success") is True
    assert outputs.get("active") is True
    assert outputs.get("id") == "mock_id"
    assert outputs.get("username") == "mock_user_name"
    assert outputs.get("details", {}).get("first_name") == "mock_first_name"
    assert outputs.get("details", {}).get("last_name") == "mock_last_name"


def test_update_user_command__command_is_disabled(mocker):
    """
    Given:
        - A ServiceNow IAM client object
        - A user-profile argument that contains user data
    When:
        - Update User command is disabled
        - Calling function update_user_command
    Then:
        - Ensure the command is considered successful and skipped
    """
    client = mock_client()
    args = {"user-profile": {"email": "testdemisto2@paloaltonetworks.com", "givenname": "mock_first_name"}}

    mocker.patch.object(client, "get_user", return_value=None)
    mocker.patch.object(IAMUserProfile, "map_object", return_value={})
    mocker.patch.object(client, "update_user", return_value=SERVICENOW_USER_OUTPUT)

    user_profile = update_user_command(
        client,
        args,
        "mapper_out",
        is_command_enabled=False,
        is_enable_enabled=False,
        is_create_user_enabled=False,
        create_if_not_exists=False,
    )
    outputs = get_outputs_from_user_profile(user_profile)

    assert outputs.get("action") == IAMActions.UPDATE_USER
    assert outputs.get("success") is True
    assert outputs.get("skipped") is True
    assert outputs.get("reason") == "Command is disabled."


def test_update_user_command__allow_enable(mocker):
    """
    Given:
        - An ServiceNow IAM client object
        - A user-profile argument that contains user data
    When:
        - The user is disabled in ServiceNow
        - allow-enable argument is true
        - Calling function update_user_command
    Then:
        - Ensure the user is enabled at the end of the command execution.
    """
    client = mock_client()
    args = {
        "user-profile": {"email": "testdemisto2@paloaltonetworks.com", "givenname": "mock_first_name"},
        "allow-enable": "true",
    }

    mocker.patch.object(client, "get_user", return_value=SERVICENOW_DISABLED_USER_OUTPUT)
    mocker.patch.object(client, "update_user", return_value=SERVICENOW_USER_OUTPUT)

    user_profile = update_user_command(
        client,
        args,
        "mapper_out",
        is_command_enabled=True,
        is_enable_enabled=True,
        is_create_user_enabled=False,
        create_if_not_exists=False,
    )
    outputs = get_outputs_from_user_profile(user_profile)

    assert outputs.get("action") == IAMActions.UPDATE_USER
    assert outputs.get("success") is True
    assert outputs.get("active") is True
    assert outputs.get("id") == "mock_id"
    assert outputs.get("username") == "mock_user_name"
    assert outputs.get("details", {}).get("first_name") == "mock_first_name"
    assert outputs.get("details", {}).get("last_name") == "mock_last_name"


def test_disable_user_command__non_existing_user(mocker):
    """
    Given:
        - A ServiceNow IAM client object
        - A user-profile argument that contains an email of a user
    When:
        - create-if-not-exists parameter is unchecked
        - The user does not exist in ServiceNow
        - Calling function disable_user_command
    Then:
        - Ensure the command is considered successful and skipped
    """
    client = mock_client()
    args = {"user-profile": {"email": "testdemisto2@paloaltonetworks.com"}}

    mocker.patch.object(client, "get_user", return_value=None)

    user_profile = disable_user_command(client, args, is_command_enabled=True, mapper_out="mapper_out")
    outputs = get_outputs_from_user_profile(user_profile)

    assert outputs.get("action") == IAMActions.DISABLE_USER
    assert outputs.get("success") is True
    assert outputs.get("skipped") is True
    assert outputs.get("reason") == IAMErrors.USER_DOES_NOT_EXIST[1]


def test_get_mapping_fields_command(mocker):
    """
    Given:
        - A ServiceNow IAM client object
    When:
        - ServiceNow user schema contains the fields 'field1' and 'field2'
        - Calling function get_mapping_fields_command
    Then:
        - Ensure a GetMappingFieldsResponse object that contains the ServiceNow fields is returned
    """
    client = mock_client()
    mocker.patch.object(client, "get_service_now_fields", return_value={"field1": "desc1", "field2": "desc2"})

    mapping_response = get_mapping_fields_command(client)
    mapping = mapping_response.extract_mapping()

    assert mapping.get(IAMUserProfile.DEFAULT_INCIDENT_TYPE, {}).get("field1") == "desc1"
    assert mapping.get(IAMUserProfile.DEFAULT_INCIDENT_TYPE, {}).get("field2") == "desc2"


""" CONNECTUS (UCP) """

IAM_UCP_PROFILES = [
    {"method_unique_id": "iam-plain", "type": "plain", "capability": "automation-and-remediation"},
    {
        "method_unique_id": "iam-grouped",
        "type": "plain",
        "capability": "automation-and-remediation",
        "metadata": {"xsoar": {"interpolation_mapping": "username:credentials.identifier"}},
    },
]


@pytest.fixture
def iam_ucp(mocker):
    """
    Run under UCP; the returned setter selects the profile and its credential envelope.
    """
    mocker.patch.object(demisto, "unifiedConnectorMetadata", return_value={"connectionProfiles": IAM_UCP_PROFILES})

    def select(method_unique_id: str, envelope: dict):
        method_mock = mocker.patch.object(ServiceNowIAMApiModule, "get_ucp_method_unique_id", return_value=method_unique_id)
        credentials_mock = mocker.patch.object(ServiceNowIAMApiModule, "get_ucp_credentials", return_value=envelope)
        return method_mock, credentials_mock

    return select


class TestGetUcpBasicCredentials:
    def test_returns_empty_without_ucp(self, mocker):
        mocker.patch.object(demisto, "unifiedConnectorMetadata", return_value={})
        assert get_ucp_basic_credentials() == ("", "")

    def test_returns_plain_credentials_of_iam_sub_capability(self, iam_ucp):
        method_mock, _ = iam_ucp("iam-plain", {"type": "plain", "plain": {"username": "u1", "password": "p1"}})
        assert get_ucp_basic_credentials() == ("u1", "p1")
        assert method_mock.call_args == call("automation-and-remediation", "automation-and-remediation_servicenow-iam")

    def test_skips_interpolated_profile(self, iam_ucp):
        _, credentials_mock = iam_ucp("iam-grouped", {"type": "plain", "plain": {"username": "u1"}})
        assert get_ucp_basic_credentials() == ("", "")
        assert credentials_mock.call_count == 0

    def test_ignores_non_plain_profile(self, iam_ucp):
        iam_ucp("iam-plain", {"type": "oauth2", "oauth2": {"access_token": "t"}})
        assert get_ucp_basic_credentials() == ("", "")

    def test_raises_on_empty_username(self, iam_ucp):
        iam_ucp("iam-plain", {"type": "plain", "plain": {"username": "", "password": "p1"}})
        with pytest.raises(UcpException):
            get_ucp_basic_credentials()


class TestRunIamIntegrationAuth:
    """
    The client authenticates with the connector's OAuth 2.0 token under UCP and with Basic
    credentials otherwise.
    """

    @pytest.fixture
    def run_test_module(self, mocker, requests_mock):
        def run(params: dict) -> object:
            mocker.patch.object(demisto, "params", return_value=params)
            mocker.patch.object(demisto, "command", return_value="test-module")
            mocker.patch.object(demisto, "results")
            return requests_mock.get("https://sn.example.com/api/now/table/sys_user?sysparm_limit=1", json={"result": []})

        return run

    def test_uses_bearer_token_under_ucp_oauth(self, mocker, run_test_module):
        oauth_profile = {
            "method_unique_id": "sn-oauth",
            "type": "oauth2_client_credentials",
            "capability": "automation-and-remediation",
        }
        mocker.patch.object(demisto, "unifiedConnectorMetadata", return_value={"connectionProfiles": [oauth_profile]})
        mocker.patch.object(
            demisto, "getUCPCredentials", create=True, return_value={"type": "oauth2", "oauth2": {"access_token": "tok"}}
        )
        mocker.patch.dict(CommonServerPython._ucp_creds_cache, clear=True)
        request_mock = run_test_module({"url": "https://sn.example.com"})

        ServiceNowIAMApiModule.run_servicenow_iam_integration()

        assert request_mock.call_count == 1
        assert request_mock.last_request.headers["Authorization"] == "Bearer tok"

    def test_uses_basic_auth_without_ucp(self, mocker, run_test_module):
        mocker.patch.object(demisto, "unifiedConnectorMetadata", return_value={})
        request_mock = run_test_module({"url": "https://sn.example.com", "credentials": {"identifier": "u1", "password": "p1"}})

        ServiceNowIAMApiModule.run_servicenow_iam_integration()

        assert request_mock.call_count == 1
        assert request_mock.last_request.headers["Authorization"].startswith("Basic ")
