import json
from datetime import UTC, datetime
from pathlib import Path

import demistomock as demisto
import pytest
from CommonServerPython import DemistoException
from ContentClientApiModule import ContentClientAuthenticationError
from FastlyLogExplorer import (
    API_PATH,
    FastlyLogExplorerClient,
    FastlyLogExplorerExecutionConfig,
    FastlyLogExplorerGetEventsArgs,
    FastlyLogExplorerLastRun,
    FastlyLogExplorerParams,
    collect_log_records,
    fetch_events,
    format_as_events,
    get_events_command,
    main,
    parse_records_page,
    parse_utc_datetime,
)
from FastlyLogExplorer import test_module as run_test_module

START = "2026-01-01T00:00:00Z"
END = "2026-01-01T00:01:00Z"
NOW = datetime(2026, 1, 1, 0, 5, tzinfo=UTC)
RAW_PARAMS = {
    "url": "https://api.fastly.com/",
    "credentials": {"password": "example-token"},
    "service_id": "example-service-id",
    "isFetchEvents": True,
    "max_events_fetch": "1000",
}


def util_load_json(name: str) -> dict:
    return json.loads((Path(__file__).parent / "test_data" / name).read_text())


@pytest.fixture
def params() -> FastlyLogExplorerParams:
    return FastlyLogExplorerParams(**RAW_PARAMS)


@pytest.fixture
def client(params) -> FastlyLogExplorerClient:
    return FastlyLogExplorerClient(params)


def test_params_defaults_and_url(params):
    """
    Given: the instance parameters with a trailing slash in the URL.
    When: the parameters are validated.
    Then: the slash is removed and the maximum per fetch keeps its documented default.
    """
    assert params.url == "https://api.fastly.com"
    assert params.max_fetch == 1000


@pytest.mark.parametrize("configured, expected", [(50, 50), (5000, 1000)])
def test_params_max_fetch_is_capped(configured, expected):
    """
    Given: a configured maximum number of events per fetch.
    When: the validated value is read.
    Then: it is kept, or lowered to the cap of 1000.
    """
    assert FastlyLogExplorerParams(**{**RAW_PARAMS, "max_events_fetch": configured}).max_fetch == expected


@pytest.mark.parametrize("configured", [0, -5])
def test_params_max_fetch_must_be_positive(configured):
    """
    Given: a zero or negative maximum number of events per fetch.
    When: the validated value is read.
    Then: a clear error is raised.
    """
    with pytest.raises(ValueError, match="positive number"):
        FastlyLogExplorerParams(**{**RAW_PARAMS, "max_events_fetch": configured}).max_fetch  # noqa: B018


def test_parse_utc_datetime_iso_and_relative():
    """
    Given: an ISO time and a relative time.
    When: both are parsed.
    Then: both are timezone-aware UTC and can be compared.
    """
    iso = parse_utc_datetime("2026-01-01T00:00:00Z")
    relative = parse_utc_datetime("1 minute ago")
    assert iso.tzinfo is not None
    assert relative.tzinfo is not None
    assert iso < relative


def test_get_log_records_request(client, mocker):
    """
    Given: a client.
    When: one page is requested without a cursor.
    Then: the single endpoint is called with the query parameters, and empty values are left out.
    """
    mock_get = mocker.patch.object(client, "get", return_value={"data": []})
    client.get_log_records("example-service-id", START, END, 100)
    mock_get.assert_called_once_with(
        API_PATH, params={"service_id": "example-service-id", "start": START, "end": END, "limit": 100}, resp_type="json"
    )


def test_parse_records_page():
    """
    Given: a page with a cursor, a last page, and a response without the records list.
    When: the pages are parsed.
    Then: the records and the cursor are returned, and a bad shape raises an error.
    """
    records, cursor = parse_records_page(util_load_json("log_records_page_1.json"))
    assert len(records) == 2
    assert cursor == "example-cursor-page-2"
    assert parse_records_page(util_load_json("log_records_last_page.json"))[1] is None
    with pytest.raises(DemistoException, match="expected a list"):
        parse_records_page({"unexpected": []})


def test_collect_log_records_follows_cursor_until_last_page(client, mocker):
    """
    Given: a full page with a cursor, then the last page.
    When: the window is collected.
    Then: the second request repeats the same query with the cursor, and the cursor is cleared at the end.
    """
    mock_request = mocker.patch.object(
        client,
        "get_log_records",
        side_effect=[util_load_json("log_records_page_1.json"), util_load_json("log_records_last_page.json")],
    )
    records, cursor = collect_log_records(client, "example-service-id", START, END, 100, max_pages=10)
    assert len(records) == 3
    assert cursor is None
    assert mock_request.call_args_list[0].args == ("example-service-id", START, END, 100, None)
    assert mock_request.call_args_list[1].args == ("example-service-id", START, END, 100, "example-cursor-page-2")


def test_collect_log_records_stops_at_max_pages(client, mocker):
    """
    Given: an API that always returns another page.
    When: the window is collected with a budget of 3 calls.
    Then: exactly 3 calls are made and the cursor to resume from is returned.
    """
    mock_request = mocker.patch.object(client, "get_log_records", return_value=util_load_json("log_records_page_1.json"))
    records, cursor = collect_log_records(client, "example-service-id", START, END, 100, max_pages=3)
    assert mock_request.call_count == 3
    assert len(records) == 6
    assert cursor == "example-cursor-page-2"


def test_collect_log_records_empty_page(client, mocker):
    """
    Given: an empty page.
    When: the window is collected.
    Then: no records and no cursor are returned.
    """
    mocker.patch.object(client, "get_log_records", return_value=util_load_json("log_records_empty.json"))
    assert collect_log_records(client, "example-service-id", START, END, 100, max_pages=10) == ([], None)


def test_collect_log_records_keeps_pages_after_partial_failure(client, mocker):
    """
    Given: a first page that succeeds and a second page that fails.
    When: the window is collected.
    Then: the first page and its cursor are kept, and the error is logged.
    """
    mock_error = mocker.patch.object(demisto, "error")
    mocker.patch.object(
        client, "get_log_records", side_effect=[util_load_json("log_records_page_1.json"), DemistoException("boom")]
    )
    records, cursor = collect_log_records(client, "example-service-id", START, END, 100, max_pages=10)
    assert len(records) == 2
    assert cursor == "example-cursor-page-2"
    mock_error.assert_called_once()


def test_collect_log_records_first_page_failure_raises(client, mocker):
    """
    Given: a first page that fails.
    When: the window is collected.
    Then: the error is raised.
    """
    mocker.patch.object(client, "get_log_records", side_effect=DemistoException("boom"))
    with pytest.raises(DemistoException, match="boom"):
        collect_log_records(client, "example-service-id", START, END, 100, max_pages=10)


def test_collect_log_records_authentication_error_halts(client, mocker):
    """
    Given: an authentication failure on the second page.
    When: the window is collected.
    Then: the error is raised and nothing is kept.
    """
    mocker.patch.object(
        client,
        "get_log_records",
        side_effect=[util_load_json("log_records_page_1.json"), ContentClientAuthenticationError("denied")],
    )
    with pytest.raises(ContentClientAuthenticationError):
        collect_log_records(client, "example-service-id", START, END, 100, max_pages=10)


def test_format_as_events():
    """
    Given: records with a timestamp, and one record without it.
    When: they are formatted as events.
    Then: valid records keep every field and get `_time` and `source_log_type`; the other is skipped.
    """
    records = util_load_json("log_records_page_1.json")["data"] + [{"request_path": "/no-timestamp"}]
    events = format_as_events(records)
    assert len(events) == 2
    assert events[0]["_time"] == "2026-01-01T00:00:10Z"
    assert events[0]["source_log_type"] == "log_explorer"
    assert events[0]["request_path"] == "/index.html"
    assert events[1]["response_status"] == 404


def test_fetch_events_first_fetch(client, params, mocker):
    """
    Given: an empty last run.
    When: events are fetched.
    Then: the window is [now - 1 minute, now), events are sent once, and the window is saved as complete.
    """
    mocker.patch("FastlyLogExplorer.get_now", return_value=NOW)
    mock_request = mocker.patch.object(client, "get_log_records", return_value=util_load_json("log_records_last_page.json"))
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    next_run = fetch_events(client, params, FastlyLogExplorerLastRun())
    assert mock_request.call_args.args == ("example-service-id", "2026-01-01T00:04:00Z", "2026-01-01T00:05:00Z", 100, None)
    assert mock_send.call_count == 1
    assert mock_send.call_args.kwargs["vendor"] == "fastly"
    assert mock_send.call_args.kwargs["product"] == "log_explorer"
    assert len(mock_send.call_args.kwargs["events"]) == 1
    assert next_run.dict() == {"window_start": "2026-01-01T00:04:00Z", "window_end": "2026-01-01T00:05:00Z", "next_cursor": None}


def test_fetch_events_next_window_starts_at_previous_end(client, params, mocker):
    """
    Given: a completed previous window.
    When: events are fetched again.
    Then: the new window starts at the previous end, so no window is queried twice.
    """
    mocker.patch("FastlyLogExplorer.get_now", return_value=NOW)
    mock_request = mocker.patch.object(client, "get_log_records", return_value=util_load_json("log_records_empty.json"))
    mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    last_run = FastlyLogExplorerLastRun(window_start=START, window_end=END)
    next_run = fetch_events(client, params, last_run)
    assert mock_request.call_args.args[1:3] == (END, "2026-01-01T00:05:00Z")
    assert next_run.window_start == END
    assert next_run.window_end == "2026-01-01T00:05:00Z"


def test_fetch_events_resumes_window_in_progress(client, params, mocker):
    """
    Given: a last run with a cursor, from a window that was not finished.
    When: events are fetched.
    Then: the same window and the cursor are used, whatever the current time is.
    """
    mocker.patch("FastlyLogExplorer.get_now", return_value=NOW)
    mock_request = mocker.patch.object(client, "get_log_records", return_value=util_load_json("log_records_last_page.json"))
    mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    last_run = FastlyLogExplorerLastRun(window_start=START, window_end=END, next_cursor="example-cursor-page-2")
    next_run = fetch_events(client, params, last_run)
    assert mock_request.call_args.args == ("example-service-id", START, END, 100, "example-cursor-page-2")
    assert next_run.dict() == {"window_start": START, "window_end": END, "next_cursor": None}


def test_fetch_events_saves_cursor_when_budget_is_used(client, mocker):
    """
    Given: a maximum of 200 events per fetch (2 calls) and an API with more pages.
    When: events are fetched.
    Then: 2 calls are made, the events are sent, and the cursor is saved with the window.
    """
    params = FastlyLogExplorerParams(**{**RAW_PARAMS, "max_events_fetch": 200})
    mocker.patch("FastlyLogExplorer.get_now", return_value=NOW)
    mock_request = mocker.patch.object(client, "get_log_records", return_value=util_load_json("log_records_page_1.json"))
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    next_run = fetch_events(client, params, FastlyLogExplorerLastRun())
    assert mock_request.call_count == 2
    assert len(mock_send.call_args.kwargs["events"]) == 4
    assert next_run.next_cursor == "example-cursor-page-2"
    assert next_run.window_start == "2026-01-01T00:04:00Z"


def test_fetch_events_without_push(client, params, mocker):
    """
    Given: should_push is false.
    When: events are fetched.
    Then: nothing is sent to XSIAM.
    """
    mocker.patch("FastlyLogExplorer.get_now", return_value=NOW)
    mocker.patch.object(client, "get_log_records", return_value=util_load_json("log_records_last_page.json"))
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    fetch_events(client, params, FastlyLogExplorerLastRun(), should_push=False)
    mock_send.assert_not_called()


def test_fetch_events_empty_window_keeps_last_run(client, params, mocker):
    """
    Given: a current time that is not after the end of the previous window.
    When: events are fetched.
    Then: no request is made and the last run is returned unchanged.
    """
    mocker.patch("FastlyLogExplorer.get_now", return_value=datetime(2026, 1, 1, 0, 0, 30, tzinfo=UTC))
    mock_request = mocker.patch.object(client, "get_log_records")
    last_run = FastlyLogExplorerLastRun(window_start=START, window_end=END)
    assert fetch_events(client, params, last_run) == last_run
    mock_request.assert_not_called()


def test_fetch_events_failure_sends_nothing(client, params, mocker):
    """
    Given: an API that fails on the first page.
    When: events are fetched.
    Then: the error is raised and no events are sent, so the window is retried.
    """
    mocker.patch("FastlyLogExplorer.get_now", return_value=NOW)
    mocker.patch.object(client, "get_log_records", side_effect=DemistoException("boom"))
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    with pytest.raises(DemistoException):
        fetch_events(client, params, FastlyLogExplorerLastRun())
    mock_send.assert_not_called()


def test_test_module(client, params, mocker):
    """
    Given: a working API, then an API that rejects the token.
    When: test-module runs.
    Then: it returns ok without sending events, then a message that names the API Token.
    """
    mocker.patch("FastlyLogExplorer.get_now", return_value=NOW)
    mocker.patch.object(demisto, "error")
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    mock_request = mocker.patch.object(client, "get_log_records", return_value=util_load_json("log_records_empty.json"))
    assert run_test_module(client, params) == "ok"
    mock_request.assert_called_once()
    mock_send.assert_not_called()
    mock_request.side_effect = ContentClientAuthenticationError("denied")
    assert "API Token" in run_test_module(client, params)


def test_get_events_args_defaults_and_validation(mocker):
    """
    Given: no arguments, bad arguments, and a push request on a tenant that cannot receive events.
    When: the arguments are validated.
    Then: defaults apply, and bad values raise a clear error.
    """
    mocker.patch("FastlyLogExplorer.is_xsiam", return_value=False)
    mocker.patch("FastlyLogExplorer.is_platform", return_value=False)
    args = FastlyLogExplorerGetEventsArgs()
    assert args.limit == 10
    assert args.should_push_events is False
    assert args.start_time < args.end_time
    with pytest.raises(DemistoException, match="limit"):
        FastlyLogExplorerGetEventsArgs(limit=0)
    with pytest.raises(DemistoException, match="should_push_events"):
        FastlyLogExplorerGetEventsArgs(should_push_events="true")
    with pytest.raises(DemistoException):
        FastlyLogExplorerGetEventsArgs(start_time="not a date")


def test_get_events_command(client, params, mocker):
    """
    Given: one page with 2 records and a limit of 1.
    When: the command runs without should_push_events.
    Then: only the limited events are returned as a table, nothing is sent, and the last run is untouched.
    """
    mock_request = mocker.patch.object(client, "get_log_records", return_value=util_load_json("log_records_page_1.json"))
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    mock_set_last_run = mocker.patch.object(demisto, "setLastRun")
    args = FastlyLogExplorerGetEventsArgs(start_time=START, end_time=END, limit=1)
    result = get_events_command(client, params, args)
    assert mock_request.call_args.args == ("example-service-id", START, END, 1, None)
    assert "/index.html" in result.readable_output
    assert "/missing.html" not in result.readable_output
    mock_send.assert_not_called()
    mock_set_last_run.assert_not_called()


def test_get_events_command_pushes_events(client, params, mocker):
    """
    Given: should_push_events is true on an XSIAM tenant.
    When: the command runs.
    Then: the events are sent.
    """
    mocker.patch("FastlyLogExplorer.is_xsiam", return_value=True)
    mocker.patch.object(client, "get_log_records", return_value=util_load_json("log_records_last_page.json"))
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    args = FastlyLogExplorerGetEventsArgs(start_time=START, end_time=END, should_push_events=True)
    get_events_command(client, params, args)
    mock_send.assert_called_once()


def test_get_events_command_start_must_be_before_end(client, params):
    """
    Given: a start time after the end time.
    When: the command runs.
    Then: a clear error is raised.
    """
    args = FastlyLogExplorerGetEventsArgs(start_time=END, end_time=START)
    with pytest.raises(DemistoException, match="must be before"):
        get_events_command(client, params, args)


def test_execution_config_loads_last_run_for_fetch_events(mocker):
    """
    Given: a saved last run.
    When: the execution config is built for fetch-events, and for another command.
    Then: only fetch-events receives the saved last run.
    """
    saved = {"window_start": START, "window_end": END, "next_cursor": None}
    mocker.patch.object(demisto, "params", return_value=RAW_PARAMS)
    mocker.patch.object(demisto, "args", return_value={})
    mock_get_last_run = mocker.patch.object(demisto, "getLastRun", return_value=saved)
    mocker.patch.object(demisto, "command", return_value="fetch-events")
    assert FastlyLogExplorerExecutionConfig().last_run.window_end == END
    mock_get_last_run.reset_mock()
    mocker.patch.object(demisto, "command", return_value="test-module")
    assert FastlyLogExplorerExecutionConfig().last_run.window_end is None
    mock_get_last_run.assert_not_called()


def test_main_fetch_events_receives_saved_last_run(mocker):
    """
    Given: a saved last run.
    When: main runs fetch-events.
    Then: the fetch receives the saved state and the next state is saved.
    """
    saved = {"window_start": START, "window_end": END, "next_cursor": None}
    next_run = FastlyLogExplorerLastRun(window_start=END, window_end="2026-01-01T00:02:00Z")
    mocker.patch.object(demisto, "command", return_value="fetch-events")
    mocker.patch.object(demisto, "params", return_value=RAW_PARAMS)
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch.object(demisto, "getLastRun", return_value=saved)
    mock_set_last_run = mocker.patch.object(demisto, "setLastRun")
    mocker.patch("FastlyLogExplorer.FastlyLogExplorerClient")
    mock_fetch = mocker.patch("FastlyLogExplorer.fetch_events", return_value=next_run)
    main()
    assert mock_fetch.call_args.args[2].dict() == saved
    mock_set_last_run.assert_called_once_with({"window_start": END, "window_end": "2026-01-01T00:02:00Z", "next_cursor": None})


def test_main_unknown_command_returns_error(mocker):
    """
    Given: a command the integration does not implement.
    When: main runs.
    Then: an error is returned.
    """
    mocker.patch.object(demisto, "command", return_value="unknown-command")
    mocker.patch.object(demisto, "params", return_value=RAW_PARAMS)
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch.object(demisto, "error")
    mocker.patch("FastlyLogExplorer.FastlyLogExplorerClient")
    mock_return_error = mocker.patch("FastlyLogExplorer.return_error")
    main()
    assert "not implemented" in mock_return_error.call_args.args[0]
