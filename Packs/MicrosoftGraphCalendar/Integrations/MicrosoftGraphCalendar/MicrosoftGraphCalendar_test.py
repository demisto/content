import copy

import pytest
from MicrosoftGraphCalendar import *


def test_snakecase_to_camelcase():
    assert snakecase_to_camelcase("snake_case_snake_case") == "SnakeCaseSnakeCase"


def test_camel_case_to_readable():
    assert camel_case_to_readable("id") == "ID"
    assert camel_case_to_readable("createdDateTime") == "Created Date Time"


def test_parse_calendar():
    parsed_readable, parsed_outputs = parse_calendar(MOCK_CALENDAR_JSON)

    expected_readable = [{"Name": None, "Owner Name": None, "Owner Address": None, "ID": "some_id"}]
    expected_outputs = [
        {
            "@Odata.Etag": "",
            "Attendees": [
                {
                    "emailAddress": {"address": "someemail@test.com", "name": "someemail@test.com"},
                    "status": {"response": "none", "time": "0001-01-01T00:00:00Z"},
                    "type": "required",
                }
            ],
            "Body": {"content": "<html>", "contentType": "html"},
            "BodyPreview": "",
            "Categories": [],
            "ChangeKey": "",
            "CreatedDateTime": "2019-11-25T14:20:50.7017675Z",
            "End": {"dateTime": "2019-11-25T15:30:00.0000000", "timeZone": "UTC"},
            "HasAttachments": False,
            "ICalUId": "",
            "ID": "some_id",
            "Importance": "normal",
            "IsAllDay": False,
            "IsCancelled": False,
            "IsOrganizer": True,
            "IsReminderOn": True,
            "LastModifiedDateTime": "2019-11-25T19:17:12.9656678Z",
            "Location": {
                "address": {},
                "coordinates": {},
                "displayName": "",
                "locationType": "default",
                "uniqueIdType": "unknown",
            },
            "Locations": [],
            "OnlineMeetingUrl": None,
            "Organizer": {"emailAddress": {"address": "someemail@test.com", "name": "Some Name"}},
            "OriginalEndTimeZone": "Israel Standard Time",
            "OriginalStartTimeZone": "Israel Standard Time",
            "Recurrence": None,
            "ReminderMinutesBeforeStart": 15,
            "ResponseRequested": True,
            "ResponseStatus": {"response": "organizer", "time": "0001-01-01T00:00:00Z"},
            "Sensitivity": "normal",
            "SeriesMasterId": None,
            "ShowAs": "busy",
            "Start": {"dateTime": "2019-11-25T15:00:00.0000000", "timeZone": "UTC"},
            "Subject": "Some Subject ",
            "Type": "singleInstance",
            "WebLink": "",
        }
    ]
    assert parsed_readable == expected_readable
    assert parsed_outputs == expected_outputs


def test_parse_event():
    parsed_readable, parsed_outputs = parse_events(MOCK_EVENT_JSON)

    expected_readable = [
        {
            "Subject": "Some Subject ",
            "ID": "some_id",
            "Organizer": "Some Name",
            "Attendees": ["somemail@test.com"],
            "Start": "2019-11-25T15:00:00.0000000",
            "End": "2019-11-25T15:30:00.0000000",
        }
    ]
    expected_outputs = [
        {
            "Attendees": [
                {
                    "emailAddress": {"address": "somemail@test.com", "name": "somemail@test.com"},
                    "status": {"response": "none", "time": "0001-01-01T00:00:00Z"},
                    "type": "required",
                }
            ],
            "Body": {"content": "<html>", "contentType": "html"},
            "BodyPreview": "",
            "Categories": [],
            "ChangeKey": "",
            "CreatedDateTime": "2019-11-25T14:20:50.7017675Z",
            "End": {"dateTime": "2019-11-25T15:30:00.0000000", "timeZone": "UTC"},
            "HasAttachments": False,
            "ICalUId": "",
            "ID": "some_id",
            "Importance": "normal",
            "IsAllDay": False,
            "IsCancelled": False,
            "IsOrganizer": True,
            "IsReminderOn": True,
            "LastModifiedDateTime": "2019-11-25T19:17:12.9656678Z",
            "Location": {
                "address": {},
                "coordinates": {},
                "displayName": "",
                "locationType": "default",
                "uniqueIdType": "unknown",
            },
            "Locations": [],
            "OnlineMeetingUrl": None,
            "Organizer": {"emailAddress": {"address": "somemail@test.com", "name": "Some Name"}},
            "OriginalEndTimeZone": "Israel Standard Time",
            "OriginalStartTimeZone": "Israel Standard Time",
            "Recurrence": None,
            "ReminderMinutesBeforeStart": 15,
            "ResponseRequested": True,
            "ResponseStatus": {"response": "organizer", "time": "0001-01-01T00:00:00Z"},
            "Sensitivity": "normal",
            "SeriesMasterId": None,
            "ShowAs": "busy",
            "Start": {"dateTime": "2019-11-25T15:00:00.0000000", "timeZone": "UTC"},
            "Subject": "Some Subject ",
            "Type": "singleInstance",
            "WebLink": "",
        }
    ]
    assert parsed_readable == expected_readable
    assert parsed_outputs == expected_outputs


@pytest.mark.parametrize(argnames="client_id", argvalues=["test_client_id", None])
def test_test_module_command_with_managed_identities(mocker, requests_mock, client_id):
    """
    Given:
        - Managed Identities client id for authentication.
    When:
        - Calling test_module.
    Then:
        - Ensure the output are as expected.
    """

    import re

    import demistomock as demisto
    from MicrosoftGraphCalendar import MANAGED_IDENTITIES_TOKEN_URL, Resources, main

    mock_token = {"access_token": "test_token", "expires_in": "86400"}
    get_mock = requests_mock.get(MANAGED_IDENTITIES_TOKEN_URL, json=mock_token)
    requests_mock.get(re.compile(f"^{Resources.graph}.*"), json={})

    params = {"managed_identities_client_id": {"password": client_id}, "use_managed_identities": "True", "url": Resources.graph}
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch.object(demisto, "results", return_value=params)
    mocker.patch("MicrosoftApiModule.get_integration_context", return_value={})

    main()

    assert "ok" in demisto.results.call_args[0][0]["Contents"]
    qs = get_mock.last_request.qs
    assert qs["resource"] == [Resources.graph]
    assert (client_id and qs["client_id"] == [client_id]) or "client_id" not in qs


MOCK_CALENDAR_JSON = [
    {
        "@odata.context": "",
        "@odata.etag": "",
        "attendees": [
            {
                "emailAddress": {"address": "someemail@test.com", "name": "someemail@test.com"},
                "status": {"response": "none", "time": "0001-01-01T00:00:00Z"},
                "type": "required",
            }
        ],
        "body": {"content": "<html>", "contentType": "html"},
        "bodyPreview": "",
        "categories": [],
        "changeKey": "",
        "createdDateTime": "2019-11-25T14:20:50.7017675Z",
        "end": {"dateTime": "2019-11-25T15:30:00.0000000", "timeZone": "UTC"},
        "hasAttachments": False,
        "iCalUId": "",
        "id": "some_id",
        "importance": "normal",
        "isAllDay": False,
        "isCancelled": False,
        "isOrganizer": True,
        "isReminderOn": True,
        "lastModifiedDateTime": "2019-11-25T19:17:12.9656678Z",
        "location": {"address": {}, "coordinates": {}, "displayName": "", "locationType": "default", "uniqueIdType": "unknown"},
        "locations": [],
        "onlineMeetingUrl": None,
        "organizer": {"emailAddress": {"address": "someemail@test.com", "name": "Some Name"}},
        "originalEndTimeZone": "Israel Standard Time",
        "originalStartTimeZone": "Israel Standard Time",
        "recurrence": None,
        "reminderMinutesBeforeStart": 15,
        "responseRequested": True,
        "responseStatus": {"response": "organizer", "time": "0001-01-01T00:00:00Z"},
        "sensitivity": "normal",
        "seriesMasterId": None,
        "showAs": "busy",
        "start": {"dateTime": "2019-11-25T15:00:00.0000000", "timeZone": "UTC"},
        "subject": "Some Subject ",
        "type": "singleInstance",
        "webLink": "",
    }
]

MOCK_EVENT_JSON = {
    "@odata.etag": "",
    "attendees": [
        {
            "emailAddress": {"address": "somemail@test.com", "name": "somemail@test.com"},
            "status": {"response": "none", "time": "0001-01-01T00:00:00Z"},
            "type": "required",
        }
    ],
    "body": {"content": "<html>", "contentType": "html"},
    "bodyPreview": "",
    "categories": [],
    "changeKey": "",
    "createdDateTime": "2019-11-25T14:20:50.7017675Z",
    "end": {"dateTime": "2019-11-25T15:30:00.0000000", "timeZone": "UTC"},
    "hasAttachments": False,
    "iCalUId": "",
    "id": "some_id",
    "importance": "normal",
    "isAllDay": False,
    "isCancelled": False,
    "isOrganizer": True,
    "isReminderOn": True,
    "lastModifiedDateTime": "2019-11-25T19:17:12.9656678Z",
    "location": {"address": {}, "coordinates": {}, "displayName": "", "locationType": "default", "uniqueIdType": "unknown"},
    "locations": [],
    "onlineMeetingUrl": None,
    "organizer": {"emailAddress": {"address": "somemail@test.com", "name": "Some Name"}},
    "originalEndTimeZone": "Israel Standard Time",
    "originalStartTimeZone": "Israel Standard Time",
    "recurrence": None,
    "reminderMinutesBeforeStart": 15,
    "responseRequested": True,
    "responseStatus": {"response": "organizer", "time": "0001-01-01T00:00:00Z"},
    "sensitivity": "normal",
    "seriesMasterId": None,
    "showAs": "busy",
    "start": {"dateTime": "2019-11-25T15:00:00.0000000", "timeZone": "UTC"},
    "subject": "Some Subject ",
    "type": "singleInstance",
    "webLink": "",
}


@pytest.mark.parametrize("method_name", ["list_calendars", "list_events"])
def test_pagination_rejects_next_link_on_other_host(mocker, method_name):
    """
    Given:
        - A next_link pointing at a host other than the configured Graph host.
    When:
        - Calling list_calendars or list_events.
    Then:
        - A DemistoException is raised and no request is sent.
    """
    client = MsGraphClient(
        tenant_id="tenant-id",
        auth_id="auth_id",
        enc_key="enc_key",
        app_name="ms-graph-calendar",
        base_url="https://graph.microsoft.com/v1.0/",
        verify=False,
        proxy=False,
        default_user="user",
        self_deployed=True,
        certificate_thumbprint=None,
        private_key=None,
        managed_identities_client_id=None,
    )
    http_request = mocker.patch.object(client.ms_client, "http_request")
    with pytest.raises(DemistoException, match="Invalid next link"):
        getattr(client, method_name)(user="user", next_link="https://other.example/x")
    http_request.assert_not_called()


@pytest.mark.parametrize(
    "id_params, expected_auth_id",
    [
        ({"credentials_auth_id": {"identifier": "visible-id"}}, "visible-id"),
        ({"credentials_auth_id": {"identifier": "visible-id", "password": "masked-id"}}, "visible-id"),
        ({"credentials_auth_id": {"identifier": "", "password": "masked-id"}}, "masked-id"),
        ({"credentials_auth_id": {"password": "masked-id"}, "auth_id": "legacy-id"}, "masked-id"),
        ({"auth_id": "legacy-id"}, "legacy-id"),
    ],
)
def test_main_auth_id_precedence(mocker, id_params, expected_auth_id):
    """
    Given:
        - Different combinations of the 'credentials_auth_id' credentials param (identifier and/or password)
          and the legacy param(s).
    When:
        - main() is called with the test-module command.
    Then:
        - MsGraphClient is instantiated with auth_id by precedence:
          'credentials_auth_id.identifier' > 'credentials_auth_id.password' > 'auth_id'.
    """
    import demistomock as demisto

    params = {"tenant_id": "tenant-id", "enc_key": "enc-key", **id_params}
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch.object(demisto, "command", return_value="test-module")
    mock_client_cls = mocker.patch("MicrosoftGraphCalendar.MsGraphClient")
    mocker.patch("MicrosoftGraphCalendar.module_test_function_command", return_value=("ok", None, None))
    mocker.patch("MicrosoftGraphCalendar.return_outputs")

    main()

    assert mock_client_cls.call_args[1]["auth_id"] == expected_auth_id


CONTEXT_EVENTS = [
    {"ID": "event-1", "Subject": "first"},
    {"ID": "event-2", "Subject": "second"},
    {"ID": 'event-3") || ("1" == "1', "Subject": "third"},
]


def test_delete_event_command_matching_event(mocker):
    """
    Given:
        - Several events in the context.
    When:
        - Calling delete_event_command with an event_id that matches one of them.
    Then:
        - Ensure only the matching event is returned and marked as deleted.
    """
    client = mocker.MagicMock()
    mocker.patch.object(demisto, "context", return_value={"MSGraphCalendar": {"Event": copy.deepcopy(CONTEXT_EVENTS)}})
    args = {"user": "user@example.com", "event_id": "event-2"}
    _, entry_context, _ = delete_event_command(client, args)
    client.delete_event.assert_called_once_with(**args)
    assert entry_context == {"MSGraphCalendar.Event(val.ID === obj.ID)": {"ID": "event-2", "Subject": "second", "Deleted": True}}


@pytest.mark.parametrize(
    "event_id",
    ['" || "1" == "1', 'event-1") || (val.ID === "event-2', "event-1' || 'a' == 'a", "val.ID", 'event-3") || ("1" == "1'],
)
def test_delete_event_command_special_characters(mocker, event_id):
    """
    Given:
        - Several events in the context.
    When:
        - Calling delete_event_command with an event_id containing quotes, parentheses or operators.
    Then:
        - Ensure only an event with exactly the same ID is matched, and no other event is marked as deleted.
    """
    client = mocker.MagicMock()
    mocker.patch.object(demisto, "context", return_value={"MSGraphCalendar": {"Event": copy.deepcopy(CONTEXT_EVENTS)}})
    _, entry_context, _ = delete_event_command(client, {"user": "user@example.com", "event_id": event_id})
    expected_matches = [event for event in CONTEXT_EVENTS if event["ID"] == event_id]
    expected_context = (
        {"MSGraphCalendar.Event(val.ID === obj.ID)": {**expected_matches[0], "Deleted": True}} if expected_matches else {}
    )
    assert entry_context == expected_context


@pytest.mark.parametrize(
    "demisto_context",
    [
        {},
        {"MSGraphCalendar": {}},
        {"MSGraphCalendar": {"Event": {"ID": "other"}}},
        {"MSGraphCalendar": {"Event": [{"ID": "other"}]}},
    ],
)
def test_delete_event_command_no_matching_event(mocker, demisto_context):
    """
    Given:
        - A context without the MSGraphCalendar.Event key, or without an event matching the event_id.
    When:
        - Calling delete_event_command.
    Then:
        - Ensure no context is returned.
    """
    client = mocker.MagicMock()
    mocker.patch.object(demisto, "context", return_value=demisto_context)
    human_readable, entry_context, _ = delete_event_command(client, {"user": "user@example.com", "event_id": "event-1"})
    assert human_readable == "Event was deleted successfully."
    assert entry_context == {}
