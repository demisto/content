import re

import demistomock as demisto
import FireEyeHXEventCollectorStandardConnector
from FireEyeHXEventCollectorStandardConnector import INTEGRATION_ORIGIN, LAST_RUN_INDEX_KEY, fetch_events, get_events_command

# Same RFC 3339 pattern used by the FireEyeHX Parsing Rule to set _time from event_at.
PARSING_RULE_TIME_REGEX = (
    r"\d{4}\-\d{2}\-\d{2}T\d{2}:\d{2}:\d{2}[\.]?\d{0,6}[Zz]|\d{4}\-\d{2}\-\d{2}T\d{2}:\d{2}:\d{2}[\.]?\d{0,6}[\+\-]{1}\d{2}:\d{2}"
)


def test_fetch_events_first_run():
    """
    Given:
        - An empty lastRun.
    When:
        - Running fetch_events.
    Then:
        - Exactly 2 events of the first 2 types are returned, carrying the managed marker fields,
          without cefVersion, with an RFC 3339 event_at, and the next index is 2.
    """
    events, next_run = fetch_events({})

    assert [event["event_type"] for event in events] == ["addressNotificationEvent", "dnsLookupEvent"]
    assert [event["id"] for event in events] == [1, 2]
    for event in events:
        assert event["source"] == INTEGRATION_ORIGIN == "managed"
        assert event["integration_origin"] == "managed"
        assert event["subtype"] == "synthetic"
        assert "cefVersion" not in event
        assert "_id" not in event
        assert re.fullmatch(PARSING_RULE_TIME_REGEX, event["event_at"])
    assert next_run == {LAST_RUN_INDEX_KEY: 2}


def test_fetch_events_cycle_wraps_around():
    """
    Given:
        - A lastRun whose index points to the last event type (9).
    When:
        - Running fetch_events.
    Then:
        - The types wrap around to the start of the cycle and the next index is 11.
    """
    events, next_run = fetch_events({LAST_RUN_INDEX_KEY: 9})

    assert [event["event_type"] for event in events] == ["ipv4NetworkEvent", "addressNotificationEvent"]
    assert [event["event_id"] for event in events] == [10, 11]
    assert next_run == {LAST_RUN_INDEX_KEY: 11}


def test_test_module_no_http(mocker):
    """
    Given:
        - The synthetic collector.
    When:
        - Running test_module.
    Then:
        - "ok" is returned without any HTTP call.
    """
    http_mock = mocker.patch("CommonServerPython.BaseClient._http_request")

    assert FireEyeHXEventCollectorStandardConnector.test_module() == "ok"
    http_mock.assert_not_called()


def test_get_events_command_does_not_modify_last_run(mocker):
    """
    Given:
        - A lastRun with an existing index.
    When:
        - Running get_events_command with should_push_events=True.
    Then:
        - The requested number of events is returned and pushed, and lastRun is not modified.
    """
    mocker.patch.object(demisto, "getLastRun", return_value={LAST_RUN_INDEX_KEY: 4})
    set_last_run_mock = mocker.patch.object(demisto, "setLastRun")
    send_events_mock = mocker.patch("FireEyeHXEventCollectorStandardConnector.send_events_to_xsiam")

    result = get_events_command(limit=3, should_push_events=True)

    events = result.raw_response
    assert isinstance(events, list)
    assert [event["event_type"] for event in events] == ["networkEvent", "urlMonitorEvent", "processEvent"]
    send_events_mock.assert_called_once()
    set_last_run_mock.assert_not_called()
