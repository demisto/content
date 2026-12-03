import json
import os
from datetime import UTC, datetime, timedelta, timezone

import pytest
from freezegun import freeze_time
from pytest_mock import MockerFixture

import demistomock as demisto
from CommonServerPython import CommandResults, DemistoException
from ContentClientApiModule import ContentClient, ContentClientAuthenticationError, ContentClientError

import FastlyLogExplorer
from FastlyLogExplorer import (
    FastlyLogExplorerClient,
    FastlyLogExplorerExecutionConfig,
    FastlyLogExplorerLastRun,
    FastlyLogExplorerParams,
    GetEventsArgs,
    fetch_events_command,
    as_utc,
    format_as_events,
    get_events_command,
    main,
    paginate_window,
)
from FastlyLogExplorer import test_module as run_test_module

SERVICE_ID = "example-service-id"
START = "2026-01-01T10:04:00Z"
END = "2026-01-01T10:05:00Z"
PARAMS = {
    "url": "https://api.example.com/",
    "credentials": {"password": "example-token"},
    "service_id": SERVICE_ID,
    "max_events_fetch": "1000",
    "isFetchEvents": True,
}


def util_load_json(name: str) -> dict:
    with open(os.path.join(os.path.dirname(__file__), "test_data", f"{name}.json")) as f:
        return json.load(f)


@pytest.fixture(autouse=True)
def mock_logging(mocker: MockerFixture) -> None:
    """The repository's conftest fails any test that writes to stdout, so silence the demisto loggers."""
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(demisto, "info")
    mocker.patch.object(demisto, "error")


@pytest.fixture
def client(mocker: MockerFixture):
    return mocker.create_autospec(FastlyLogExplorerClient, instance=True)


@pytest.fixture
def send_events(mocker: MockerFixture):
    return mocker.patch.object(FastlyLogExplorer, "send_events_to_xsiam")


@pytest.fixture
def set_last_run(mocker: MockerFixture):
    return mocker.patch.object(demisto, "setLastRun")


def make_params(**overrides) -> FastlyLogExplorerParams:
    return FastlyLogExplorerParams(**{**PARAMS, **overrides})


# region params


def test_params_remove_trailing_slash_from_url():
    # Given the Server URL parameter with a trailing slash
    # When the parameters are validated
    params = make_params()
    # Then the slash is removed
    assert params.url == "https://api.example.com"


@pytest.mark.parametrize(
    "configured, expected",
    [("", 1000), (None, 1000), ("250", 250), ("1000", 1000), ("5000", 1000)],
)
def test_params_max_fetch_default_and_cap(configured, expected):
    # Given a configured maximum number of events per fetch
    # When the validated maximum is read
    params = make_params(max_events_fetch=configured)
    # Then an empty value gives the default of 1000 and a larger value is lowered to the cap of 1000
    assert params.max_fetch == expected


@pytest.mark.parametrize("configured", ["0", "-5"])
def test_params_max_fetch_rejects_non_positive(configured):
    # Given a non-positive maximum number of events per fetch
    params = make_params(max_events_fetch=configured)
    # When the validated maximum is read, Then it is rejected with a clear error
    with pytest.raises(ValueError, match="at least 1"):
        _ = params.max_fetch


# endregion

# region client


def test_client_init_sets_auth_header_and_connection_settings(mocker: MockerFixture):
    # Given the validated parameters
    init = mocker.patch.object(ContentClient, "__init__", return_value=None)
    # When the client is created
    FastlyLogExplorerClient(make_params(insecure=True))
    # Then the API token is sent in the Fastly-Key header, JSON is requested, and the connection settings are used
    kwargs = init.call_args.kwargs
    assert kwargs["base_url"] == "https://api.example.com"
    assert kwargs["verify"] is False
    assert kwargs["headers"] == {"Accept": "application/json"}
    assert kwargs["auth_handler"].header_name == "Fastly-Key"
    assert kwargs["auth_handler"].key == "example-token"


def test_client_get_log_records_sends_the_query(mocker: MockerFixture):
    # Given a client whose HTTP call is mocked
    response = util_load_json("log_records_page_with_cursor")
    http_get = mocker.patch.object(FastlyLogExplorerClient, "get", return_value=response)
    api_client = FastlyLogExplorerClient.__new__(FastlyLogExplorerClient)
    # When a page is requested with and without a cursor
    first = api_client.get_log_records(SERVICE_ID, START, END, 100)
    api_client.get_log_records(SERVICE_ID, START, END, 100, "example-cursor-page-2")
    # Then the same parameters are sent, and the cursor only when given
    query = {"service_id": SERVICE_ID, "start": START, "end": END, "limit": 100}
    assert first == response
    assert http_get.call_args_list[0].kwargs == {
        "url_suffix": "/observability/log-explorer",
        "params": query,
        "resp_type": "json",
    }
    assert http_get.call_args_list[1].kwargs["params"] == {**query, "next_cursor": "example-cursor-page-2"}


# endregion

# region paginate_window


def test_paginate_window_follows_the_cursor_until_the_last_page(client):
    # Given a full page with a cursor, then a last page without one
    client.get_log_records.side_effect = [util_load_json("log_records_page_with_cursor"), util_load_json("log_records_page_last")]
    # When the window is paged
    records, cursor, skip, done = paginate_window(client, SERVICE_ID, START, END, max_events=1000)
    # Then all records are collected, the second request carries the cursor with the same window, and the window is done
    assert len(records) == 5
    assert (cursor, skip, done) == (None, 0, True)
    assert client.get_log_records.call_args_list[0].args == (SERVICE_ID, START, END, 100, None)
    assert client.get_log_records.call_args_list[1].args == (SERVICE_ID, START, END, 100, "example-cursor-page-2")


def test_paginate_window_stops_on_an_empty_page(client):
    # Given an empty page
    client.get_log_records.return_value = util_load_json("log_records_empty")
    # When the window is paged
    records, cursor, skip, done = paginate_window(client, SERVICE_ID, START, END, max_events=1000)
    # Then nothing is collected and the window is done
    assert (records, cursor, skip, done) == ([], None, 0, True)


def test_paginate_window_stops_mid_page_at_the_cap(client):
    # Given a page of 3 records and a cap of 2
    client.get_log_records.return_value = util_load_json("log_records_page_with_cursor")
    # When the window is paged
    records, cursor, skip, done = paginate_window(client, SERVICE_ID, START, END, max_events=2)
    # Then only 2 records are collected, and the state points at the same page with 2 records to skip
    assert [r["timestamp"] for r in records] == ["2026-01-01T10:00:01Z", "2026-01-01T10:00:02Z"]
    assert (cursor, skip, done) == (None, 2, False)
    assert client.get_log_records.call_count == 1


def test_paginate_window_stops_at_the_cap_on_a_page_end(client):
    # Given a page of 3 records with a next cursor and a cap of 3
    client.get_log_records.return_value = util_load_json("log_records_page_with_cursor")
    # When the window is paged
    records, cursor, skip, done = paginate_window(client, SERVICE_ID, START, END, max_events=3)
    # Then the next page is not requested and the state points at its cursor
    assert len(records) == 3
    assert (cursor, skip, done) == ("example-cursor-page-2", 0, False)
    assert client.get_log_records.call_count == 1


def test_paginate_window_resumes_and_skips_records_already_collected(client):
    # Given a window resumed on a page whose first 2 records were already collected
    client.get_log_records.side_effect = [util_load_json("log_records_page_with_cursor"), util_load_json("log_records_page_last")]
    # When the window is paged
    records, _, _, done = paginate_window(client, SERVICE_ID, START, END, max_events=1000, cursor="example-cursor-1", skip=2)
    # Then the third record of the first page and the whole last page are collected, with no repeats
    assert [r["timestamp"] for r in records] == [
        "2026-01-01T10:00:03Z",
        "2026-01-01T10:00:04Z",
        "2026-01-01T10:00:05Z",
    ]
    assert done is True
    assert client.get_log_records.call_args_list[0].args[4] == "example-cursor-1"


# endregion

# region format_as_events


def test_format_as_events_adds_time_and_source_log_type_and_keeps_fields():
    # Given raw records
    records = util_load_json("log_records_page_last")["data"]
    # When they are formatted as events
    events = format_as_events(records)
    # Then _time comes from the timestamp, source_log_type is set, every original field is kept, and the input is untouched
    assert events[0]["_time"] == "2026-01-01T10:00:04.000000Z"
    assert events[0]["source_log_type"] == "log_explorer"
    assert {key: events[0][key] for key in records[0]} == records[0]
    assert "_time" not in records[0]


def test_format_as_events_record_without_timestamp_has_no_time():
    # Given a record with no timestamp
    # When it is formatted
    events = format_as_events([{"request_path": "/index.html"}])
    # Then it is kept, without _time, and with source_log_type
    assert events == [{"request_path": "/index.html", "source_log_type": "log_explorer"}]


# endregion


def test_as_utc_treats_a_naive_datetime_as_utc_and_converts_an_aware_one():
    # Given a naive datetime (what arg_to_datetime returns for relative input) and an aware one in another zone
    naive = datetime(2026, 1, 1, 10, 0, 0)
    aware = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone(timedelta(hours=2)))
    # When they are converted
    # Then the naive one keeps its clock time as UTC, and the aware one is converted to UTC
    assert as_utc(naive) == datetime(2026, 1, 1, 10, 0, 0, tzinfo=UTC)
    assert as_utc(aware) == datetime(2026, 1, 1, 10, 0, 0, tzinfo=UTC)


# region fetch-events


@freeze_time("2026-01-01 10:05:00")
def test_fetch_events_first_run_starts_one_minute_back(client, send_events, set_last_run):
    # Given no saved state and two pages of records
    client.get_log_records.side_effect = [util_load_json("log_records_page_with_cursor"), util_load_json("log_records_page_last")]
    # When the fetch runs
    fetch_events_command(client, make_params(), FastlyLogExplorerLastRun())
    # Then the window is [now - 1 minute, now), 5 events are sent to the dataset, and the next run starts at this window's end
    assert client.get_log_records.call_args_list[0].args[1:3] == (START, END)
    send_events.assert_called_once()
    assert len(send_events.call_args.kwargs["events"]) == 5
    assert send_events.call_args.kwargs["vendor"] == "fastly"
    assert send_events.call_args.kwargs["product"] == "log_explorer"
    set_last_run.assert_called_once_with({"window_start": END, "window_end": None, "next_cursor": None, "skip": 0})


@freeze_time("2026-01-01 10:06:30")
def test_fetch_events_next_run_starts_at_the_previous_end(client, send_events, set_last_run):
    # Given the state saved by the previous run
    client.get_log_records.return_value = util_load_json("log_records_page_last")
    # When the fetch runs
    fetch_events_command(client, make_params(), FastlyLogExplorerLastRun(window_start=END))
    # Then the window starts exactly where the previous one ended (start inclusive, end exclusive: no overlap)
    assert client.get_log_records.call_args.args[1:3] == (END, "2026-01-01T10:06:30Z")
    set_last_run.assert_called_once_with(
        {"window_start": "2026-01-01T10:06:30Z", "window_end": None, "next_cursor": None, "skip": 0}
    )


@freeze_time("2026-01-01 10:05:00")
def test_fetch_events_cap_keeps_the_window_open(client, send_events, set_last_run):
    # Given a cap of 2 events per fetch and a page of 3 records
    client.get_log_records.return_value = util_load_json("log_records_page_with_cursor")
    # When the fetch runs
    fetch_events_command(client, make_params(max_events_fetch="2"), FastlyLogExplorerLastRun())
    # Then 2 events are sent and the state keeps the window, the page cursor and the number of records to skip
    assert len(send_events.call_args.kwargs["events"]) == 2
    set_last_run.assert_called_once_with({"window_start": START, "window_end": END, "next_cursor": None, "skip": 2})


@freeze_time("2026-01-01 10:09:00")
def test_fetch_events_resumes_the_saved_window(client, send_events, set_last_run):
    # Given a saved window that is still open
    client.get_log_records.side_effect = [util_load_json("log_records_page_with_cursor"), util_load_json("log_records_page_last")]
    saved = FastlyLogExplorerLastRun(window_start=START, window_end=END, next_cursor=None, skip=2)
    # When the fetch runs later
    fetch_events_command(client, make_params(), saved)
    # Then the saved window is requested again (not a new one), the collected records are skipped, and the window closes
    assert client.get_log_records.call_args_list[0].args[1:3] == (START, END)
    assert len(send_events.call_args.kwargs["events"]) == 3
    set_last_run.assert_called_once_with({"window_start": END, "window_end": None, "next_cursor": None, "skip": 0})


@freeze_time("2026-01-01 10:05:00")
def test_fetch_events_empty_window_calls_nothing(client, send_events, set_last_run):
    # Given a saved start equal to the current time
    # When the fetch runs
    fetch_events_command(client, make_params(), FastlyLogExplorerLastRun(window_start=END))
    # Then no request is made, nothing is sent and the state is not changed
    client.get_log_records.assert_not_called()
    send_events.assert_not_called()
    set_last_run.assert_not_called()


@freeze_time("2026-01-01 10:05:00")
def test_fetch_events_no_records_sends_nothing_but_moves_the_window(client, send_events, set_last_run):
    # Given an empty page
    client.get_log_records.return_value = util_load_json("log_records_empty")
    # When the fetch runs
    fetch_events_command(client, make_params(), FastlyLogExplorerLastRun())
    # Then nothing is sent and the next run starts at this window's end
    send_events.assert_not_called()
    set_last_run.assert_called_once_with({"window_start": END, "window_end": None, "next_cursor": None, "skip": 0})


@freeze_time("2026-01-01 10:05:00")
def test_fetch_events_failure_sends_and_saves_nothing(client, send_events, set_last_run):
    # Given an API failure while paging
    client.get_log_records.side_effect = [
        util_load_json("log_records_page_with_cursor"),
        ContentClientError("service unavailable"),
    ]
    # When the fetch runs
    # Then the error is raised, and nothing is sent or saved, so the same window is requested again
    with pytest.raises(ContentClientError):
        fetch_events_command(client, make_params(), FastlyLogExplorerLastRun())
    send_events.assert_not_called()
    set_last_run.assert_not_called()


def test_last_run_set_saves_json_metadata(set_last_run):
    # Given a state
    # When it is saved
    FastlyLogExplorerLastRun(window_start=START, next_cursor="example-cursor", skip=1).set()
    # Then a plain JSON dict is stored
    set_last_run.assert_called_once_with({"window_start": START, "window_end": None, "next_cursor": "example-cursor", "skip": 1})


def test_fetch_events_receives_the_saved_state(mocker: MockerFixture):
    # Given a last run saved by the previous fetch-events run
    saved = {"window_start": START, "window_end": END, "next_cursor": "example-cursor", "skip": 1}
    mocker.patch.object(demisto, "command", return_value="fetch-events")
    mocker.patch.object(demisto, "params", return_value=PARAMS)
    mocker.patch.object(demisto, "args", return_value={})
    get_last_run = mocker.patch.object(demisto, "getLastRun", return_value=saved)
    mocker.patch.object(FastlyLogExplorerClient, "__init__", return_value=None)
    fetch = mocker.patch.object(FastlyLogExplorer, "fetch_events_command")
    # When the integration runs
    main()
    # Then the last run given to the fetch is the saved one (the base class does not load it for fetch-events)
    get_last_run.assert_called_once()
    given_last_run = fetch.call_args.args[2]
    assert given_last_run.dict() == saved


def test_execution_config_does_not_load_last_run_for_other_commands(mocker: MockerFixture):
    # Given a command that is not a fetch
    mocker.patch.object(demisto, "command", return_value="test-module")
    mocker.patch.object(demisto, "params", return_value=PARAMS)
    mocker.patch.object(demisto, "args", return_value={})
    get_last_run = mocker.patch.object(demisto, "getLastRun")
    # When the execution configuration is created
    execution = FastlyLogExplorerExecutionConfig()
    # Then the last run is not read, and the state is empty
    get_last_run.assert_not_called()
    assert execution.last_run == FastlyLogExplorerLastRun()


# endregion

# region test-module


def test_test_module_ok_requests_one_record_and_sends_nothing(client, send_events):
    # Given a working connection
    client.get_log_records.return_value = util_load_json("log_records_empty")
    # When the test runs
    result = run_test_module(client, make_params())
    # Then it succeeds after a real request, without sending events
    assert result == "ok"
    client.get_log_records.assert_called_once()
    send_events.assert_not_called()


def test_test_module_authentication_error_names_the_token(client):
    # Given an authentication failure
    client.get_log_records.side_effect = ContentClientAuthenticationError("401")
    # When the test runs
    result = run_test_module(client, make_params())
    # Then the message points at the API Token and its permissions
    assert result.startswith("Authorization Error: make sure the API Token is correct")


def test_test_module_other_error_names_the_url_and_service(client):
    # Given a connection failure
    client.get_log_records.side_effect = ContentClientError("not found")
    # When the test runs
    result = run_test_module(client, make_params())
    # Then the message points at the Server URL and the Service ID
    assert result.startswith("Could not connect: make sure the Server URL and the Service ID are correct")


# endregion

# region fastly-log-explorer-get-events


@freeze_time("2026-01-01 10:05:00")
def test_get_events_command_returns_events_without_pushing_or_saving(client, send_events, set_last_run):
    # Given a start time only, and no push
    client.get_log_records.return_value = util_load_json("log_records_page_with_cursor") | {"next_cursor": None}
    args = GetEventsArgs(start_time="2026-01-01T10:00:00Z", limit="10", should_push_events="false")
    # When the command runs
    result = get_events_command(client, make_params(), args)
    # Then the window ends now, the parsed events are returned, nothing is sent, and the saved state is untouched
    assert isinstance(result, CommandResults)
    assert client.get_log_records.call_args.args[1:3] == ("2026-01-01T10:00:00Z", END)
    assert len(result.raw_response) == 3
    assert result.raw_response[0]["source_log_type"] == "log_explorer"
    assert "/index.html" in result.readable_output
    send_events.assert_not_called()
    set_last_run.assert_not_called()


def test_get_events_command_respects_the_limit(client):
    # Given a page of 3 records and a limit of 2
    client.get_log_records.return_value = util_load_json("log_records_page_with_cursor")
    args = GetEventsArgs(start_time="2026-01-01T10:00:00Z", end_time=END, limit="2")
    # When the command runs
    result = get_events_command(client, make_params(), args)
    # Then 2 events are returned
    assert len(result.raw_response) == 2


def test_get_events_command_pushes_when_asked(mocker: MockerFixture, client, send_events):
    # Given a tenant that can ingest events and should_push_events set to true
    mocker.patch.object(FastlyLogExplorer, "can_send_events", return_value=True)
    client.get_log_records.return_value = util_load_json("log_records_page_last")
    args = GetEventsArgs(start_time="2026-01-01T10:00:00Z", end_time=END, should_push_events="true")
    # When the command runs
    get_events_command(client, make_params(), args)
    # Then the events are sent
    assert len(send_events.call_args.kwargs["events"]) == 2


def test_get_events_command_rejects_a_start_after_the_end(client):
    # Given a start time after the end time
    args = GetEventsArgs(start_time=END, end_time=START)
    # When the command runs, Then it is rejected and no request is made
    with pytest.raises(ValueError, match="must be before end_time"):
        get_events_command(client, make_params(), args)
    client.get_log_records.assert_not_called()


@freeze_time("2026-01-01 10:05:00")
def test_get_events_args_accept_relative_times():
    # Given a relative start time
    # When the arguments are validated
    args = GetEventsArgs(start_time="5 minutes ago")
    # Then it is converted to the RFC3339 UTC format
    assert args.start_time == "2026-01-01T10:00:00Z"


@pytest.mark.parametrize(
    "raw_args",
    [{"start_time": "not a time"}, {"start_time": START, "limit": "0"}, {}],
)
def test_get_events_args_reject_invalid_values(raw_args):
    # Given an invalid or missing argument
    # When the arguments are validated, Then they are rejected with a clear error
    with pytest.raises(DemistoException, match="Invalid Inputs"):
        GetEventsArgs(**raw_args)


def test_get_events_args_reject_push_on_a_tenant_that_cannot_ingest(mocker: MockerFixture):
    # Given a tenant that cannot ingest events
    mocker.patch.object(FastlyLogExplorer, "can_send_events", return_value=False)
    # When should_push_events is true, Then the arguments are rejected
    with pytest.raises(DemistoException, match="should_push_events is not supported"):
        GetEventsArgs(start_time=START, should_push_events="true")


# endregion

# region main routing


@pytest.mark.parametrize(
    "command, target",
    [("test-module", "test_module"), ("fastly-log-explorer-get-events", "get_events_command")],
)
def test_main_routes_commands_and_returns_results(mocker: MockerFixture, command: str, target: str):
    # Given a command and the mocked platform inputs
    mocker.patch.object(demisto, "command", return_value=command)
    mocker.patch.object(demisto, "params", return_value=PARAMS)
    mocker.patch.object(demisto, "args", return_value={"start_time": START})
    mocker.patch.object(FastlyLogExplorerClient, "__init__", return_value=None)
    run = mocker.patch.object(FastlyLogExplorer, target, return_value="result")
    return_results = mocker.patch.object(FastlyLogExplorer, "return_results")
    # When the integration runs
    main()
    # Then the command function runs and its result is returned
    run.assert_called_once()
    return_results.assert_called_once_with("result")


def test_main_unknown_command_returns_an_error(mocker: MockerFixture):
    # Given a command the integration does not implement
    mocker.patch.object(demisto, "command", return_value="unknown-command")
    mocker.patch.object(demisto, "params", return_value=PARAMS)
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch.object(FastlyLogExplorerClient, "__init__", return_value=None)
    return_error = mocker.patch.object(FastlyLogExplorer, "return_error")
    # When the integration runs
    main()
    # Then an error that names the command is returned
    assert "unknown-command" in return_error.call_args.args[0]


# endregion
