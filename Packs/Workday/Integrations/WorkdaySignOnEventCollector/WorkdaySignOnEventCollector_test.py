import json
import unittest
from datetime import datetime, timedelta, timezone, UTC
from typing import Any
from unittest.mock import patch

import demistomock as demisto
import pytest
from CommonServerPython import DemistoException
from freezegun import freeze_time
from WorkdaySignOnEventCollector import (
    Client,
    convert_to_json,
    fetch_sign_on_events_command,
    fetch_sign_on_logs,
    fletcher16,
    generate_pseudo_id,
    get_from_time,
    get_sign_on_events_command,
    main,
    VENDOR,
    PRODUCT,
    get_api_version,
    get_command_time_range,
    get_fetch_window,
    MAX_WINDOW_ATTEMPTS,
    parse_event_time,
    process_and_filter_events,
)


def test_get_from_time() -> None:
    """
    Given:
        - A time duration in seconds (3600 seconds or 1 hour ago).

    When:
        - The function `get_from_time` is called to convert this duration to a UTC datetime string.

    Then:
        - Ensure that the returned value is a string.
        - Validate that the string ends with 'Z', indicating it's in UTC format.
    """
    # Given: A time duration of 3600 seconds (or 1 hour) ago.
    seconds_ago = 3600  # 1 hour ago

    # When: Calling the function to convert this to a UTC datetime string.
    result: Any = get_from_time(seconds_ago)

    # Then: Validate the type and format of the returned value.
    assert isinstance(result, str)
    assert result.endswith("Z")  # Check if it's in the right format


def test_fletcher16() -> None:
    """
    Given:
        - Two types of byte strings, one containing the word 'test' and another being empty.

    When:
        - The function `fletcher16` is called to calculate the checksum for these byte strings.

    Then:
        - Ensure that the checksum calculated for the byte string 'test' matches the expected value of 22976.
        - Validate that the checksum for an empty byte string is 0.
    """
    # Given: A byte string containing the word 'test'.
    data = b"test"

    # When: Calling `fletcher16` to calculate the checksum.
    result: Any = fletcher16(data)

    # Then: Validate that the checksum matches the expected value.
    expected = 22976
    assert result == expected

    # Given: An empty byte string.
    data = b""

    # When: Calling `fletcher16` to calculate the checksum.
    result = fletcher16(data)

    # Then: Validate that the checksum for an empty byte string is 0.
    expected = 0
    assert result == expected


def test_generate_pseudo_id() -> None:
    """
    Given:
        - Four different event dictionaries:
            1. A valid event dictionary with known values.
            2. An empty event dictionary.
            3. An event dictionary missing the "Signon_DateTime" key.
            4. A large event dictionary.

    When:
        - Calling `generate_pseudo_id` to calculate a unique ID based on the event dictionary.

    Then:
        - For the first case, ensure that the unique ID matches the expected value.
        - For the second and third cases, ensure that an exception is raised.
        - For the fourth case, ensure the function can handle large dictionaries without errors.
    """

    # Given: A valid event dictionary with known values.
    event1 = {
        "Short_Session_ID": "12345",
        "User_Name": "ABC123",
        "Successful": 1,
        "Signon_DateTime": "2023-09-04T07:47:57.460-07:00",
    }
    # When: Calling `generate_pseudo_id` to calculate the unique ID.
    event1_str: str = json.dumps(event1, sort_keys=True)
    expected_checksum1: Any = fletcher16(event1_str.encode())
    expected_unique_id1: str = f"{expected_checksum1}_{event1['Signon_DateTime']}"
    result1: str = generate_pseudo_id(event1)
    # Then: Validate that the unique ID matches the expected value.
    assert result1 == expected_unique_id1

    # Given: An empty event dictionary.
    event2 = {}
    # When & Then: Calling `generate_pseudo_id` and expecting an exception.
    try:
        generate_pseudo_id(event2)
    except DemistoException as e:
        assert (
            str(e) == "While calculating the pseudo ID for an event, an event without a Signon_DateTime was "
            "found.\nError: 'Signon_DateTime'"
        )
    else:
        raise AssertionError("Expected DemistoException but did not get one")

    # Given: An event dictionary missing the "Signon_DateTime" key.
    event3 = {
        "Short_Session_ID": "12345",
        "User_Name": "ABC123",
        "Successful": 1,
    }
    # When & Then: Calling `generate_pseudo_id` and expecting an exception.
    try:
        generate_pseudo_id(event3)
    except DemistoException:
        pass
    else:
        raise AssertionError("Expected DemistoException but did not get one")

    # Given: A large event dictionary.
    event4 = {str(i): i for i in range(10000)}  # Create a large dictionary
    event4["Signon_DateTime"] = "2023-09-04T07:47:57.460-07:00"  # Add a Signon_DateTime key
    # When & Then: Calling `generate_pseudo_id` to check if the function can handle it.
    assert generate_pseudo_id(event4)


def test_process_and_filter_events() -> None:
    """
    Given:
        - A list of two valid sign-on events that differ by 1 second in their "Signon_DateTime".
        - An initial time ("from_time") that matches the "Signon_DateTime" of one of the events.
        - An empty set of pseudo_ids from the previous run.

    When:
        - Calling the `process_and_filter_events` function to filter out duplicates and process events for the next
         iteration.

    Then:
        - The list of non-duplicate events should match the original list of events.
        - The set of pseudo_ids for the next iteration should contain two elements.
        - Each event in the list of non-duplicates should have an additional "_time" key that matches its
          "Signon_DateTime".
    """

    # Given: A list of two valid sign-on events and other initial conditions
    events = [
        {
            "Short_Session_ID": "12345",
            "User_Name": "ABC6789",
            "Successful": 1,
            "Signon_DateTime": "2023-09-04T07:47:57.460-07:00",
        },
        {
            "Short_Session_ID": "12346",
            "User_Name": "ABC6790",
            "Successful": 1,
            "Signon_DateTime": "2023-09-04T07:47:57.460-07:00",
        },
    ]
    checkpoint_time = parse_event_time("2023-09-04T07:47:57.460-07:00")
    previous_run_pseudo_ids: set[Any] = set()  # Assume no previous checksums for simplicity

    # When: Calling the function to test
    non_duplicates, pseudo_ids_for_next_iteration = process_and_filter_events(events, previous_run_pseudo_ids, checkpoint_time)

    # Then: Validate the function's output
    assert non_duplicates == events  # Check if the list of non-duplicates is as expected
    assert len(pseudo_ids_for_next_iteration) == 2  # Check if the set of pseudo_ids for next iteration is updated

    # Check if '_time' key is added to each event
    for event in non_duplicates:
        assert "_time" in event
        assert event["_time"] == event["Signon_DateTime"]


def test_convert_to_json() -> None:
    """
    Given:
        - A sample XML response string containing a single 'Workday_Account_Signon' entry with a 'Signon_DateTime'.

    When:
        - Calling the 'convert_to_json' function to convert the XML data to a Python dictionary.

    Then:
        - The function should return two Python dictionaries.
        - The first dictionary should represent the entire XML structure.
        - The second dictionary should contain just the 'Workday_Account_Signon' entries.
        - Both dictionaries should correctly reflect the 'Signon_DateTime' from the original XML.
    """

    # Given: Test with XML data (this is a simplified version for the sake of the test)
    xml_response = """
    <Envelope>
        <Body>
            <Get_Workday_Account_Signons_Response>
                <Response_Data>
                    <Workday_Account_Signon>
                        <Signon_DateTime>2023-09-04T07:47:57.460-07:00</Signon_DateTime>
                    </Workday_Account_Signon>
                </Response_Data>
            </Get_Workday_Account_Signons_Response>
        </Body>
    </Envelope>
    """

    # When: Calling the function to test
    raw_json_response, account_signon_data = convert_to_json(xml_response)

    # Then: Check if the converted data matches the expected structure
    assert (
        raw_json_response["Envelope"]["Body"]["Get_Workday_Account_Signons_Response"]["Response_Data"]["Workday_Account_Signon"][
            0
        ]["Signon_DateTime"]
        == "2023-09-04T07:47:57.460-07:00"
    )

    assert account_signon_data["Workday_Account_Signon"][0]["Signon_DateTime"] == "2023-09-04T07:47:57.460-07:00"


def test_generate_workday_account_signons_body() -> None:
    """
    Given:
        - A Client object initialized with a base URL, verification settings, a tenant name, and login credentials.
        - Parameters specifying the page, count, and time range for fetching Workday sign-on events.

    When:
        - Calling the 'generate_workday_account_signons_body' method on the Client object to generate the SOAP request body.

    Then:
        - The returned SOAP request body should contain all the specified parameters.
        - The body should also contain the username and password for authentication.
    """

    # Given: Initialize a Client object with sample data
    mock_params = {
        "tenant_name": "TestTenant",
        "max_fetch": "10000",
        "base_url": "https://testurl.com",
        "credentials": {"identifier": "test_user", "password": "test_pass"},
        "insecure": True,
    }
    client = Client(params=mock_params)

    # When: Generate the SOAP request body
    body = client.generate_workday_account_signons_body(
        page=1,
        count=10,
        to_time="2021-09-01T12:00:00Z",
        from_time="2021-09-01T11:00:00Z",
    )

    # Then: Verify that the SOAP request body contains all the specified parameters
    assert "<bsvc:Page>1</bsvc:Page>" in body
    assert "<bsvc:Count>10</bsvc:Count>" in body
    assert "<bsvc:From_DateTime>2021-09-01T11:00:00Z</bsvc:From_DateTime>" in body
    assert "<bsvc:To_DateTime>2021-09-01T12:00:00Z</bsvc:To_DateTime>" in body
    assert "<wsse:Username>test_user</wsse:Username>" in body
    assert (
        '<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText">test_pass</wsse:Password>'  # noqa:E501
        in body
    )


def test_generate_test_payload() -> None:
    """
    Given:
        - A Client object initialized with a base URL, verification settings, a tenant name, and login credentials.
        - Parameters specifying the time range for fetching Workday sign-on events for the test payload.

    When:
        - Calling the 'generate_test_payload' method on the Client object to generate a SOAP request payload for testing.

    Then:
        - The returned SOAP request payload should contain all the specified parameters.
        - The payload should also contain the username and password for authentication.
    """

    # Given: Initialize a Client object with sample data
    mock_params = {
        "tenant_name": "TestTenant",
        "max_fetch": "10000",
        "base_url": "https://testurl.com",
        "credentials": {"identifier": "test_user", "password": "test_pass"},
        "insecure": True,
    }
    client = Client(params=mock_params)

    # When: Generate the SOAP request payload for testing
    payload = client.generate_test_payload(from_time="2021-09-01T11:00:00Z", to_time="2021-09-01T12:00:00Z")

    # Then: Verify that the SOAP request payload contains all the specified parameters
    assert "<bsvc:Page>1</bsvc:Page>" in payload
    assert "<bsvc:Count>1</bsvc:Count>" in payload
    assert "<bsvc:From_DateTime>2021-09-01T11:00:00Z</bsvc:From_DateTime>" in payload
    assert "<bsvc:To_DateTime>2021-09-01T12:00:00Z</bsvc:To_DateTime>" in payload
    assert "<wsse:Username>test_user</wsse:Username>" in payload
    assert (
        '<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText">test_pass</wsse:Password>'  # noqa:E501
        in payload
    )


@pytest.mark.parametrize(
    "api_version, from_time, to_time, expected_version",
    [
        # Given valid api_version and time range
        ("v42.1", "2021-09-01T11:00:00Z", "2021-09-01T12:00:00Z", "v42.1"),
        # Given default api_version and time range
        ("v40.0", "2021-09-01T11:00:00Z", "2021-09-01T12:00:00Z", "v40.0"),
        # Given valid api_version and different time range
        ("v50.0", "2021-10-01T11:00:00Z", "2021-10-01T12:00:00Z", "v50.0"),
        # Given invalid api_version should fallback to default
        ("invalid", "2021-09-01T11:00:00Z", "2021-09-01T12:00:00Z", "v40.0"),
    ],
)
def test_generate_test_payload_with_version(api_version, from_time, to_time, expected_version) -> None:
    """
    Given:
        - A Client object initialized with a base URL, verification settings, a tenant name, login credentials, and an API version
        - Parameters specifying the time range for fetching Workday sign-on events for the test payload.

    When:
        - Calling the 'generate_test_payload' method on the Client object to generate a SOAP request payload for testing.

    Then:
        - The returned SOAP request payload should contain all the specified parameters, including the correct API version.
        - The payload should also contain the username and password for authentication.
    """

    # Given: Initialize a Client object with sample data
    mock_params = {
        "base_url": "https://something.test",  # disable-secrets-detection
        "verify_certificate": True,
        "proxy": False,
        "tenant_name": "test_tenant",
        "credentials": {
            "identifier": "test_user",
            "password": "test_pass",
        },
        "api_version": api_version,
    }
    client = Client(params=mock_params)

    # When: Generate the SOAP request payload for testing
    payload = client.generate_test_payload(from_time=from_time, to_time=to_time)

    # Then: Verify that the SOAP request payload contains all the specified parameters
    assert "<bsvc:Page>1</bsvc:Page>" in payload
    assert "<bsvc:Count>1</bsvc:Count>" in payload
    assert f"<bsvc:From_DateTime>{from_time}</bsvc:From_DateTime>" in payload
    assert f"<bsvc:To_DateTime>{to_time}</bsvc:To_DateTime>" in payload
    assert "<wsse:Username>test_user</wsse:Username>" in payload
    assert (
        '<wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText">test_pass</wsse:Password>'  # noqa:E501
        in payload
    )
    # Verify that the SOAP request payload contains the correct API version
    assert (
        f'<bsvc:Get_Workday_Account_Signons_Request xmlns:bsvc="urn:com.workday/bsvc" bsvc:version="{expected_version}">'
        in payload
    )


def test_convert_to_json_valid_input() -> None:
    """
    Given:
        - An XML-formatted response string from the Workday API, containing sign-on event data.

    When:
        - Calling the 'convert_to_json' function to convert the XML response to JSON format.

    Then:
        - The function should return two JSON objects: one containing the full JSON-converted data,
          and another containing only the sign-on event data.
        - Both JSON objects should be properly formatted and contain the expected data fields.
    """

    # Given: An XML-formatted response string from the Workday API
    response = """
    <Envelope>
        <Body>
            <Get_Workday_Account_Signons_Response>
                <Response_Data>
                    <Workday_Account_Signon>
                        <Signon_DateTime>2021-09-01T11:00:00Z</Signon_DateTime>
                    </Workday_Account_Signon>
                </Response_Data>
            </Get_Workday_Account_Signons_Response>
        </Body>
    </Envelope>
    """

    # When: Converting the XML to JSON
    full_json, account_signon_data = convert_to_json(response)

    # Then: Validate the full_json data structure
    envelope = full_json.get("Envelope", {})
    body = envelope.get("Body", {})
    response = body.get("Get_Workday_Account_Signons_Response", {})
    response_data = response.get("Response_Data", {})
    workday_account_signons = response_data.get("Workday_Account_Signon", [])

    # Assertions for full_json
    assert isinstance(workday_account_signons, list), "workday_account_signons is not a list"
    assert workday_account_signons, "workday_account_signons is empty"
    assert workday_account_signons[0].get("Signon_DateTime") == "2021-09-01T11:00:00Z"

    # Then: Validate the account_signon_data structure
    workday_account_signons_data = account_signon_data.get("Workday_Account_Signon", [])

    # Assertions for account_signon_data
    assert workday_account_signons_data
    assert workday_account_signons_data[0].get("Signon_DateTime") == "2021-09-01T11:00:00Z"


class TestFetchSignOnLogs(unittest.TestCase):
    def setUp(self) -> None:
        """
        Given:
            - A Client object with mock URL, tenant, username, and password.

        When:
            - Setting up each unit test case.

        Then:
            - The Client object should be initialized and ready for testing.
        """
        mock_params = {
            "tenant_name": "TestTenant",
            "max_fetch": "10000",
            "base_url": "https://testurl.com",
            "credentials": {"identifier": "mock_user", "password": "mock_pass"},
            "insecure": True,
        }
        self.client = Client(params=mock_params)

    @patch.object(Client, "retrieve_events")
    def test_fetch_sign_on_logs_single_page(self, mock_retrieve_events) -> None:
        """
        Given:
            - A mock Client object with a retrieve_events method that returns a sample response.
            - The sample response contains a single Workday sign-on event.

        When:
            - Calling the fetch_sign_on_logs function to fetch sign-on logs.

        Then:
            - The function should return a list of events.
            - The length of the list should be 1.
            - The event in the list should have the User_Name "John".
        """

        # Given: Sample data to be returned by the mock
        mock_response = (
            {
                "Workday_Account_Signon": [
                    {
                        "Signon_DateTime": "2021-09-01T11:00:00Z",
                        "User_Name": "John",
                        "Short_Session_ID": "123456",
                        "Successful": 1,
                    }
                ]
            },
            1,
        )

        # Setup: Configure the mock to return the sample data
        mock_retrieve_events.return_value = mock_response

        # When: Fetching sign-on logs
        events = fetch_sign_on_logs(self.client, 10, "2021-09-01T00:00:00Z", "2021-09-02T00:00:00Z")

        # Then: Validate the function's return value
        assert len(events) == 1
        assert events[0]["User_Name"] == "John"


class TestGetSignOnEventsCommand(unittest.TestCase):
    def test_get_sign_on_events_command(self) -> None:
        """
        Given:
            - A Client object with mock settings.
            - A patch for the fetch_sign_on_logs function to return a mock event.
            - The mock event has details such as Signon_DateTime, User_Name, Short_Session_ID, and Successful status.

        When:
            - Calling the get_sign_on_events_command function to get sign-on events between two date-time ranges.

        Then:
            - The function should return a list of events and results.
            - The length of the list should be 1.
            - The event in the list should have the User_Name "John" and _time "2021-09-01T11:00:00Z".
            - The readable_output of the results should start with "### Sign On Events List:".
        """

        # Given: Sample data to be returned by the mock
        mock_params = {
            "tenant_name": "TestTenant",
            "max_fetch": "10000",
            "base_url": "https://testurl.com",
            "credentials": {"identifier": "mock_user", "password": "mock_pass"},
            "insecure": True,
        }
        mock_events = [
            {
                "Signon_DateTime": "2023-09-04T07:47:57.460-07:00",
                "User_Name": "John",
                "Short_Session_ID": "123456",
                "Successful": 1,
                "_time": "2021-09-01T11:00:00Z",  # This is added by the process_events function
            }
        ]

        # Setup: Use patch to mock the fetch_sign_on_logs function
        with patch("WorkdaySignOnEventCollector.fetch_sign_on_logs", return_value=mock_events):
            client = Client(params=mock_params)

            # When: Calling the get_sign_on_events_command
            events, results = get_sign_on_events_command(client, "2021-09-01T00:00:00Z", "2021-09-02T00:00:00Z", 10)

            # Then: Validate the function's return value
            assert len(events) == 1
            assert events[0]["User_Name"] == "John"
            assert events[0]["_time"] == "2023-09-04T07:47:57.460-07:00"
            assert results.readable_output.startswith("### Sign On Events List:")


@freeze_time("2023-09-04T00:00:00.000-07:00")
def test_fetch_sign_on_events_command_single_page() -> None:
    """
    Given:
        - A Client object with mock settings.
        - A patch for the Client's retrieve_events method to return a mock event.
        - A patch for demisto.getLastRun function to return a mock last_run dictionary.
        - The mock event has details such as Signon_DateTime, User_Name, Short_Session_ID, and Successful status.
        - The mock last_run dictionary contains last_fetch_time and previous_run_pseudo_ids.

    When:
        - Calling the fetch_sign_on_events_command function to fetch sign-on events.

    Then:
        - The function should return a list of events and a new_last_run dictionary.
        - The length of the list should be 1.
        - The event in the list should have the User_Name "John" and _time "2021-09-01T11:00:00Z".
        - The new_last_run dictionary should have last_fetch_time updated to "2021-09-01T11:00:00Z".
    """

    # Given: Sample data to be returned by the mock
    mock_params = {
        "tenant_name": "TestTenant",
        "max_fetch": "10000",
        "base_url": "https://testurl.com",
        "credentials": {"identifier": "mock_user", "password": "mock_pass"},
        "insecure": True,
    }
    mock_events = [
        {
            "Signon_DateTime": "2023-09-04T07:47:57.460-07:00",
            "User_Name": "John",
            "Short_Session_ID": "123456",
            "Successful": 1,
            "_time": "2023-09-04T07:47:57.460-07:00",  # This is added by the process_events function
        }
    ]

    # Setup: Mock the client's retrieve_events method and demisto.getLastRun function
    mock_retrieve_response = ({"Workday_Account_Signon": mock_events}, 1)
    mock_last_run = {
        "last_fetch_time": "2023-09-04T07:47:57.460-07:00",
        "previous_run_pseudo_ids": set(),
    }

    # When: Calling the fetch_sign_on_events_command
    with (
        patch.object(Client, "retrieve_events", return_value=mock_retrieve_response),
        patch("demistomock.getLastRun", return_value=mock_last_run),
    ):
        client = Client(params=mock_params)
        events, new_last_run = fetch_sign_on_events_command(client, 10, mock_last_run)

    # Then: Validate the function's return value
    assert len(events) == 1
    assert events[0]["User_Name"] == "John"
    assert events[0]["_time"] == "2023-09-04T07:47:57.460-07:00"
    assert new_last_run["last_fetch_time"] == "2023-09-04T07:47:57.460-07:00"


def test_main_fetch_events() -> None:
    """
    Given:
        - A set of mock parameters for the client.
        - Mock functions for demisto's getLastRun, setLastRun, and params.
        - Mock for the fetch_sign_on_events_command function to return mock events and new last_run data.
        - Mock for the send_events_to_xsiam function.

    When:
        - The main function is called and the command is 'fetch-events'.

    Then:
        - Ensure that fetch_sign_on_events_command is called with the correct arguments.
        - Ensure that send_events_to_xsiam is called with the mock events.
        - Ensure that setLastRun is called to update the last_run data.
    """
    # Given: Mock parameters and last run data
    mock_params = {
        "tenant_name": "TestTenant",
        "max_fetch": "10000",
        "base_url": "https://testurl.com",
        "credentials": {"identifier": "TestUser", "password": "testpass"},
        "insecure": True,
    }

    # Mocking demisto.command to return 'fetch-events'
    with (
        patch("demistomock.command", return_value="fetch-events"),
        patch("demistomock.getLastRun", return_value={"some": "data"}),
        patch("demistomock.setLastRun") as mock_set_last_run,
        patch("demistomock.params", return_value=mock_params),
        patch("WorkdaySignOnEventCollector.Client") as mock_client,
        patch("WorkdaySignOnEventCollector.fetch_sign_on_events_command") as mock_fetch_sign_on_events_command,
        patch("WorkdaySignOnEventCollector.send_events_to_xsiam") as mock_send_events_to_xsiam,
    ):
        # Mocking the output of fetch_sign_on_events_command
        mock_events = [{"event": "data"}]
        mock_new_last_run = {"new": "data"}
        mock_fetch_sign_on_events_command.return_value = (
            mock_events,
            mock_new_last_run,
        )

        # When: Calling the main function
        main()

        # Then: Validate the function calls and arguments
        mock_fetch_sign_on_events_command.assert_called_with(
            client=mock_client.return_value,
            max_fetch=10000,
            last_run={"some": "data"},
        )

        mock_send_events_to_xsiam.assert_called_with(mock_events, vendor=VENDOR, product=PRODUCT)
        mock_set_last_run.assert_called_with(mock_new_last_run)


@pytest.mark.parametrize(
    "username, escaped_username, password, escaped_password",
    [
        ("username&", "username&amp;", "pass&", "pass&amp;"),
        ("username>", "username&gt;", "pass>", "pass&gt;"),
        ("username<", "username&lt;", "pass<", "pass&lt;"),
        ("username", "username", "pass", "pass"),
    ],
)
def test_escaping_user_name(username, escaped_username, password, escaped_password):
    """
    Given:
        A Client object initialized with a base URL, verification settings, a tenant name, and login credentials.
        In the first 3 cases the credentials contains a special character that needs to be escaped, and the last case checks
        that in a case of a credentials without special characters, they don't change.
    When:
        Creating a new Workday Sign Ons client.
    Then:
        Check that the credentials are escaped correctly.
    """
    mock_params = {
        "tenant_name": "TestTenant",
        "max_fetch": "10000",
        "base_url": "https://testurl.com",
        "credentials": {"identifier": username, "password": password},
        "insecure": True,
    }
    client = Client(params=mock_params)
    assert client.username == escaped_username
    assert client.password == escaped_password


@pytest.mark.parametrize(
    "params, default, expected",
    [
        # Given valid api_version, when get_api_version is called, then it returns the valid api_version
        ({"api_version": "v42.1"}, "v40.0", "v42.1"),
        # Given invalid api_version, when get_api_version is called, then it returns the default value
        ({"api_version": "42.1"}, "v40.0", "v40.0"),
        # Given missing api_version, when get_api_version is called, then it returns the default value
        ({}, "v40.0", "v40.0"),
        # Given invalid api_version with custom default, when get_api_version is called, then it returns the custom default value
        ({"api_version": "invalid_format"}, "v50.0", "v50.0"),
        # Given another valid api_version, when get_api_version is called, then it returns the valid api_version
        ({"api_version": "v50.0"}, "v40.0", "v50.0"),
    ],
)
def test_get_api_version(params, default, expected):
    """
    Test get_api_version with various inputs using parameterization.

    Given: Different sets of params and default values.
    When: get_api_version is called with these params.
    Then: It should return the expected result.
    """
    # When
    result = get_api_version(params, default)

    # Then
    assert result == expected


""" XSUP-81269: page size, unsorted results, checkpoint, dedup and timezone """

WORKDAY_TZ = timezone(timedelta(hours=-8))
CLIENT_PARAMS = {
    "tenant_name": "TestTenant",
    "base_url": "https://testurl.com",
    "credentials": {"identifier": "mock_user", "password": "mock_pass"},
}


def make_events(start: datetime, count: int, step_seconds: float) -> list:
    """Sign-ons with Signon_DateTime in the Workday tenant timezone (-08:00), like production."""
    return [
        {
            "Signon_DateTime": (start + timedelta(seconds=index * step_seconds))
            .astimezone(WORKDAY_TZ)
            .isoformat(timespec="milliseconds"),
            "User_Name": f"user{index}",
            "Short_Session_ID": str(index),
        }
        for index in range(count)
    ]


class FakeWorkday:
    """Filters by From/To (inclusive), returns results unsorted, pages by page number, and rejects Count >= 1000."""

    def __init__(self, events: list):
        self.events = events[1::2][::-1] + events[0::2]  # unsorted
        self.counts: list = []

    def retrieve_events(self, page: int, count: int, to_time: str, from_time: str) -> tuple:
        self.counts.append(count)
        if count >= 1000:
            raise DemistoException(f"WWS Count, {count}, must be less than 1000")
        start, end = parse_event_time(from_time), parse_event_time(to_time)
        if end - start >= timedelta(hours=24):
            raise DemistoException("Validation error occurred. The range for Signon request criteria must be 0-24 hours.")
        matching = [event for event in self.events if start <= parse_event_time(event["Signon_DateTime"]) <= end]
        page_events = [dict(event) for event in matching[(page - 1) * count : page * count]]
        return {"Workday_Account_Signon": page_events}, max(1, -(-len(matching) // count))


def test_parse_event_time_keeps_the_real_offset() -> None:
    """
    Given: A Workday timestamp with a -08:00 offset.
    When: Parsing it.
    Then: The offset is kept (the old code replaced it with UTC, shifting the time by 8 hours).
    """
    assert parse_event_time("2026-11-17T21:07:26.366-08:00") == datetime(2026, 11, 18, 5, 7, 26, 366000, tzinfo=UTC)
    assert parse_event_time("2026-11-18T05:07:26Z") == datetime(2026, 11, 18, 5, 7, 26, tzinfo=UTC)


@pytest.mark.parametrize("limit", [500, 999, 1500, 2500, 10000])
def test_fetch_sign_on_logs_uses_the_same_page_size_below_1000(limit: int) -> None:
    """
    Given: A window holding 3000 sign-ons, and limits below and above 999 (including the default 10000).
    When: Calling fetch_sign_on_logs.
    Then: Every page uses the same Count (below 1000), and no event is returned twice.
    """
    fake_workday = FakeWorkday(make_events(datetime(2026, 11, 18, 10, 0, tzinfo=UTC), 3000, 1))

    with patch.object(Client, "retrieve_events", side_effect=fake_workday.retrieve_events):
        events = fetch_sign_on_logs(Client(CLIENT_PARAMS), limit, "2026-11-18T10:00:00Z", "2026-11-18T11:00:00Z")

    assert len(set(fake_workday.counts)) == 1
    assert max(fake_workday.counts) < 1000
    assert len(events) == len({event["Short_Session_ID"] for event in events}) == min(limit, 3000)


@pytest.mark.parametrize("max_fetch", [999, 2500, 10000])
@freeze_time("2026-11-18T10:30:00Z")
def test_fetch_sends_every_event_once_when_results_are_unsorted(max_fetch: int) -> None:
    """
    Given: A 30-minute backlog of 3000 sign-ons that Workday returns unsorted, and different max_fetch values.
    When: Running fetch until it catches up.
    Then: Every event is sent exactly once, each run sends at most max_fetch events, and once caught up (no new events)
          the checkpoint moves to the window end, the current time.
    """
    all_events = make_events(datetime(2026, 11, 18, 10, 0, tzinfo=UTC), 3000, 0.6)
    fake_workday = FakeWorkday(all_events)
    last_run: dict = {"last_fetch_time": "2026-11-18T10:00:00Z"}
    sent: list = []

    with patch.object(Client, "retrieve_events", side_effect=fake_workday.retrieve_events):
        for _ in range(10):
            events, last_run = fetch_sign_on_events_command(Client(CLIENT_PARAMS), max_fetch, last_run)
            assert len(events) <= max_fetch
            sent.extend(event["Short_Session_ID"] for event in events)

    assert sorted(sent, key=int) == [event["Short_Session_ID"] for event in all_events]
    assert last_run["last_fetch_time"] == "2026-11-18T10:30:00Z"
    assert max(fake_workday.counts) < 1000


@freeze_time("2026-11-18T10:10:00Z")
def test_fetch_does_not_resend_events_saved_by_the_previous_version() -> None:
    """
    Given: A last run saved by the previous version (checkpoint in -08:00 and the pseudo ID of the event at it).
    When: Running fetch.
    Then: The event at the checkpoint is not sent again, and the newer event is.
    """
    old_event, new_event = make_events(datetime(2026, 11, 18, 10, 0, 0, 500000, tzinfo=UTC), 2, 300)
    previous_pseudo_id = generate_pseudo_id({**old_event, "_time": old_event["Signon_DateTime"]})
    last_run = {"last_fetch_time": old_event["Signon_DateTime"], "previous_run_pseudo_ids": [previous_pseudo_id]}
    fake_workday = FakeWorkday([old_event, new_event])

    with patch.object(Client, "retrieve_events", side_effect=fake_workday.retrieve_events):
        events, next_last_run = fetch_sign_on_events_command(Client(CLIENT_PARAMS), 999, last_run)

    assert [event["Short_Session_ID"] for event in events] == [new_event["Short_Session_ID"]]
    assert next_last_run["last_fetch_time"] == new_event["Signon_DateTime"]


""" XSUP-80992: Workday rejects Sign On requests with a range of 24 hours or more """


@freeze_time("2026-11-25T13:52:00Z")
def test_fetch_moves_a_checkpoint_older_than_24_hours_forward() -> None:
    """
    Given: A checkpoint 5 days old (the state that made every fetch fail with the 0-24 hours error), sign-ons from
           before and inside the last 23h55m, and a Workday mock that rejects ranges of 24 hours or more.
    When: Running fetch.
    Then: The fetch succeeds from now - 23h55m, logs at info level which range is skipped, sends only the sign-ons
          inside the allowed range, and saves the newest of them as the checkpoint.
    """
    skipped_events = make_events(datetime(2026, 11, 21, 12, 0, tzinfo=UTC), 3, 60)
    fetched_events = make_events(datetime(2026, 11, 25, 12, 0, tzinfo=UTC), 3, 60)
    for index, event in enumerate(fetched_events):
        event["Short_Session_ID"] = f"new{index}"
    fake_workday = FakeWorkday(skipped_events + fetched_events)
    last_run = {
        "last_fetch_time": "2026-11-20T09:07:14.119-08:00",
        "previous_run_pseudo_ids": ["39818_2026-11-20T09:07:35.171-08:00"],
    }

    with (
        patch.object(Client, "retrieve_events", side_effect=fake_workday.retrieve_events),
        patch.object(demisto, "info") as mock_info,
    ):
        events, next_last_run = fetch_sign_on_events_command(Client(CLIENT_PARAMS), 1000, last_run)

    assert sorted(event["Short_Session_ID"] for event in events) == ["new0", "new1", "new2"]
    assert next_last_run["last_fetch_time"] == fetched_events[-1]["Signon_DateTime"]
    skip_logs = [call.args[0] for call in mock_info.call_args_list if "24 hours or more apart" in call.args[0]]
    assert len(skip_logs) == 1
    assert "2026-11-20T09:07:14.119-08:00" in skip_logs[0]
    assert "2026-11-24T13:57:00Z" in skip_logs[0]


@freeze_time("2026-11-25T13:52:00Z")
def test_fetch_keeps_a_checkpoint_less_than_23h55m_old() -> None:
    """
    Given: A checkpoint 23 hours old.
    When: Running fetch.
    Then: The start is not moved, so no sign-ons are skipped and nothing is logged about the 24-hour limit.
    """
    all_events = make_events(datetime(2026, 11, 24, 15, 0, tzinfo=UTC), 5, 3600)
    fake_workday = FakeWorkday(all_events)
    last_run = {"last_fetch_time": "2026-11-24T14:52:00Z"}

    with (
        patch.object(Client, "retrieve_events", side_effect=fake_workday.retrieve_events),
        patch.object(demisto, "info") as mock_info,
    ):
        events, _ = fetch_sign_on_events_command(Client(CLIENT_PARAMS), 1000, last_run)

    assert len(events) == 5
    assert not [call for call in mock_info.call_args_list if "24 hours or more apart" in call.args[0]]


@freeze_time("2026-11-25T13:52:00Z")
@pytest.mark.parametrize(
    "args, expected",
    [
        ({}, ("2026-11-25T12:52:00Z", "2026-11-25T13:52:00Z")),
        ({"relative_from_date": "2 hours"}, ("2026-11-25T11:52:00Z", "2026-11-25T13:52:00Z")),
        (
            {"from_date": "2026-02-05T00:00:00Z", "to_date": "2026-02-05T23:00:00Z"},
            ("2026-02-05T00:00:00Z", "2026-02-05T23:00:00Z"),
        ),
        ({"from_date": "2026-11-25T10:00:00Z"}, ("2026-11-25T10:00:00Z", "2026-11-25T13:52:00Z")),
        ({"to_date": "2026-02-05T10:00:00Z"}, ("2026-02-05T09:00:00Z", "2026-02-05T10:00:00Z")),
        (
            {"from_date": "2026-11-25T01:00:00-08:00", "to_date": "2026-11-25T02:00:00-08:00"},
            ("2026-11-25T09:00:00Z", "2026-11-25T10:00:00Z"),
        ),
    ],
)
def test_get_command_time_range(args: dict, expected: tuple) -> None:
    """
    Given: workday-get-sign-on-events arguments: none, relative, absolute, from only, and with a UTC offset.
    When: Building the request range.
    Then: The range defaults to the last hour, to_date defaults to now, and the times are sent in UTC (never "None").
    """
    assert get_command_time_range(args) == expected


@freeze_time("2026-11-25T13:52:00Z")
@pytest.mark.parametrize(
    "args, error",
    [
        ({"from_date": "2026-02-05T00:00:00Z", "to_date": "2026-02-06T00:00:00Z"}, "24 hours or more"),
        ({"relative_from_date": "3 days"}, "24 hours or more"),
        ({"from_date": "2026-02-05T10:00:00Z", "to_date": "2026-02-05T09:00:00Z"}, "must be earlier"),
    ],
)
def test_get_command_time_range_rejects_invalid_ranges(args: dict, error: str) -> None:
    """
    Given: A range of exactly 24 hours (rejected by Workday in XSUP-80992), a relative range of 3 days, and a reversed range.
    When: Building the request range.
    Then: A clear error is raised before calling Workday.
    """
    with pytest.raises(DemistoException, match=error):
        get_command_time_range(args)


""" PR review: relative 24-hour range, checkpoint in quiet periods, bounded window loop """


@freeze_time("2026-11-25T13:52:00.750000Z")
def test_get_command_time_range_rejects_a_relative_24_hour_range() -> None:
    """
    Given: relative_from_date="24 hours" while the current time has microseconds.
    When: Building the request range.
    Then: The range is rejected. Microseconds are dropped from both ends, so the check sees the exact 24 hours that
          would be sent to Workday (instead of 23:59:59.x, which passed before and was then rejected by Workday).
    """
    with pytest.raises(DemistoException, match="24 hours or more"):
        get_command_time_range({"relative_from_date": "24 hours"})


@freeze_time("2026-11-25T13:52:00Z")
def test_fetch_moves_the_checkpoint_when_only_the_previous_event_comes_back() -> None:
    """
    Given: A quiet period: Workday returns only the event at the checkpoint (the window start is inclusive), which the
           previous run already sent.
    When: Running fetch.
    Then: Nothing is sent, and the checkpoint moves to the window end instead of staying on the already-sent event.
    """
    (previous_event,) = make_events(datetime(2026, 11, 25, 13, 40, 0, 500000, tzinfo=UTC), 1, 0)
    previous_pseudo_id = generate_pseudo_id({**previous_event, "_time": previous_event["Signon_DateTime"]})
    last_run = {"last_fetch_time": previous_event["Signon_DateTime"], "previous_run_pseudo_ids": [previous_pseudo_id]}
    fake_workday = FakeWorkday([previous_event])

    with patch.object(Client, "retrieve_events", side_effect=fake_workday.retrieve_events):
        events, next_last_run = fetch_sign_on_events_command(Client(CLIENT_PARAMS), 1000, last_run)

    assert events == []
    assert next_last_run["last_fetch_time"] == "2026-11-25T13:52:00Z"


def test_get_fetch_window_stops_after_max_attempts() -> None:
    """
    Given: A Workday mock that always reports more pages than max_fetch allows.
    When: Getting the fetch window.
    Then: The window is shrunk at most MAX_WINDOW_ATTEMPTS times (one request each), and the last window is returned.
    """
    client = Client(CLIENT_PARAMS)
    from_time = datetime(2026, 11, 25, 0, 0, tzinfo=UTC)
    with patch.object(Client, "retrieve_events", return_value=({"Workday_Account_Signon": []}, 10**9)) as mock_retrieve:
        to_time, _ = get_fetch_window(
            client, 1000, from_time.strftime("%Y-%m-%dT%H:%M:%SZ"), from_time, from_time + timedelta(hours=20)
        )

    assert mock_retrieve.call_count <= MAX_WINDOW_ATTEMPTS
    assert from_time < to_time < from_time + timedelta(hours=20)
