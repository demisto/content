import copy
import json
from types import SimpleNamespace
from typing import Any

import pytest
from freezegun import freeze_time
from pytest_mock import MockerFixture

from CommonServerPython import DemistoException
from ContentClientApiModule import ContentClient, ContentClientAuthenticationError
from FastlyLogExplorer import test_module as run_test_module  # not named test_*, so pytest does not collect it
from FastlyLogExplorer import (
    API_PATH,
    CONTEXT_PREFIX,
    DEFAULT_GET_EVENTS_LIMIT,
    MAX_FETCH_LIMIT,
    PAGE_SIZE,
    PRODUCT,
    VENDOR,
    Credentials,
    FastlyLogExplorerClient,
    FastlyLogExplorerExecutionConfig,
    FastlyLogExplorerLastRun,
    FastlyLogExplorerParams,
    fetch_events,
    format_as_events,
    get_events_command,
    main,
    parse_log_records_response,
    parse_time,
    send_events,
    to_api_time,
    validate_max_fetch,
)

TEST_TOKEN = "test-api-token"
TEST_SERVICE_ID = "test-service-id"
RAW_PARAMS: dict[str, Any] = {
    "url": "https://api.example.com",
    "credentials": {"identifier": "", "password": TEST_TOKEN},
    "service_id": TEST_SERVICE_ID,
    "isFetchEvents": True,
    "max_events_fetch": "1000",
}
START = "2026-01-01T00:00:00Z"
END = "2026-01-01T12:00:00Z"


@pytest.fixture(autouse=True)
def mock_support_multithreading(mocker: MockerFixture) -> None:
    """Mock support_multithreading, which ContentClient calls on init and demistomock does not support."""
    mocker.patch("ContentClientApiModule.support_multithreading")


@pytest.fixture
def client() -> FastlyLogExplorerClient:
    return FastlyLogExplorerClient(
        FastlyLogExplorerParams(
            url="https://api.example.com/", credentials=Credentials(password=TEST_TOKEN), service_id=TEST_SERVICE_ID
        )
    )


def util_load_json(path: str) -> dict[str, Any]:
    """Load a JSON fixture, with a path relative to the integration folder."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


FULL_PAGE = util_load_json("test_data/log_records_full_page.json")
LAST_PAGE = util_load_json("test_data/log_records_last_page.json")
EMPTY_PAGE = util_load_json("test_data/log_records_empty_page.json")
INVALID_TIMESTAMPS = util_load_json("test_data/log_records_invalid_timestamps.json")


# region Parameters and client


def test_params_defaults() -> None:
    """
    Given:
        - Only the required parameters.
    When:
        - Building the validated parameters.
    Then:
        - The maximum per fetch is 1000, proxy and insecure are off, and the token is readable.
    """
    params = FastlyLogExplorerParams(url="https://api.example.com", credentials=Credentials(password=TEST_TOKEN), service_id="s1")
    assert params.max_events_fetch == 1000
    assert params.proxy is False
    assert params.verify is True
    assert params.api_key == TEST_TOKEN


def test_params_from_raw_instance_parameters() -> None:
    """
    Given:
        - The raw instance parameters, as the platform passes them (strings, aliases).
    When:
        - Building the validated parameters.
    Then:
        - The aliases and the string number are converted.
    """
    params = FastlyLogExplorerParams(**{**RAW_PARAMS, "max_events_fetch": "250", "insecure": True})
    assert params.is_fetch_events is True
    assert params.max_events_fetch == 250
    assert params.verify is False


def test_params_missing_service_id() -> None:
    """
    Given:
        - Instance parameters without the Service ID.
    When:
        - Building the validated parameters.
    Then:
        - A DemistoException names the missing parameter.
    """
    raw = {key: value for key, value in RAW_PARAMS.items() if key != "service_id"}
    with pytest.raises(DemistoException, match="service_id"):
        FastlyLogExplorerParams(**raw)


def test_client_initialization(client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - Parameters with a trailing slash in the Server URL.
    When:
        - Creating the client.
    Then:
        - The trailing slash is removed and the token is sent in the Fastly-Key header.
    """
    assert client._base_url == "https://api.example.com"
    assert client._auth_handler.header_name == "Fastly-Key"  # type: ignore[union-attr]
    assert client._auth_handler.key == TEST_TOKEN  # type: ignore[union-attr]
    assert client.service_id == TEST_SERVICE_ID


@pytest.mark.parametrize(
    "next_cursor, expected_cursor_param",
    [
        pytest.param(None, {}, id="First page, no cursor"),
        pytest.param("cursor-page-2", {"next_cursor": "cursor-page-2"}, id="Next page, with cursor"),
    ],
)
def test_get_log_records_page_query(
    mocker: MockerFixture, client: FastlyLogExplorerClient, next_cursor: str | None, expected_cursor_param: dict[str, str]
) -> None:
    """
    Given:
        - A window and, optionally, a cursor.
    When:
        - Requesting one page.
    Then:
        - The endpoint is called with service_id, start, end, limit (and next_cursor only when given), as JSON.
    """
    mock_get = mocker.patch.object(client, "get", return_value=FULL_PAGE)
    response = client.get_log_records_page(START, END, 100, next_cursor)
    assert response == FULL_PAGE
    mock_get.assert_called_once_with(
        url_suffix=API_PATH,
        params={"service_id": TEST_SERVICE_ID, "start": START, "end": END, "limit": 100, **expected_cursor_param},
        resp_type="json",
    )


def test_get_log_records_follows_cursor_to_the_last_page(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - A window with two pages: the first returns a next_cursor, the second does not.
    When:
        - Retrieving the records of the window with a limit above both pages.
    Then:
        - Both pages are requested, the second with the same window and the first page's cursor.
        - All records are returned in order and no cursor remains.
    """
    mock_get = mocker.patch.object(client, "get", side_effect=[FULL_PAGE, LAST_PAGE])
    records, cursor = client.get_log_records(START, END, 1000)
    assert records == FULL_PAGE["data"] + LAST_PAGE["data"]
    assert cursor is None
    assert mock_get.call_count == 2
    second_params = mock_get.call_args_list[1].kwargs["params"]
    assert second_params["next_cursor"] == "cursor-page-2"
    assert (second_params["start"], second_params["end"]) == (START, END)
    assert second_params["limit"] == PAGE_SIZE


def test_get_log_records_stops_at_the_limit(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - A first page of 3 records with a next_cursor.
    When:
        - Retrieving the records with a limit of 3.
    Then:
        - Only one page is requested, with limit 3, and the unused cursor is returned to resume from.
    """
    mock_get = mocker.patch.object(client, "get", return_value=FULL_PAGE)
    records, cursor = client.get_log_records(START, END, 3)
    assert len(records) == 3
    assert cursor == "cursor-page-2"
    mock_get.assert_called_once()
    assert mock_get.call_args.kwargs["params"]["limit"] == 3


def test_get_log_records_empty_window(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - A window with no records.
    When:
        - Retrieving the records.
    Then:
        - One request is made and nothing is returned.
    """
    mock_get = mocker.patch.object(client, "get", return_value=EMPTY_PAGE)
    assert client.get_log_records(START, END, 100) == ([], None)
    mock_get.assert_called_once()


def test_get_log_records_pagination_loop_is_bounded(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - An API that returns a next_cursor on every page.
    When:
        - Retrieving the records with a limit of 250 (three pages of at most 100).
    Then:
        - No more than 3 requests are made, and the cursor is returned.
    """
    mock_get = mocker.patch.object(client, "get", return_value=FULL_PAGE)
    records, cursor = client.get_log_records(START, END, 250)
    assert mock_get.call_count == 3
    assert len(records) == 9
    assert cursor == "cursor-page-2"


def test_log_optional_diagnostic_report_disabled(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - A client with diagnostic mode disabled.
    When:
        - Logging the optional diagnostic report.
    Then:
        - No report is generated.
    """
    mock_report = mocker.patch.object(client, "get_diagnostic_report")
    client._diagnostic_mode = False
    client.log_optional_diagnostic_report()
    mock_report.assert_not_called()


def test_log_optional_diagnostic_report_enabled(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - A client with diagnostic mode enabled.
    When:
        - Logging the optional diagnostic report, once with a working report and once with a failing one.
    Then:
        - The report and the metrics summary are logged, and a failure is swallowed.
    """
    mock_report = mocker.patch.object(client, "get_diagnostic_report", return_value=SimpleNamespace(requests=1))
    mock_summary = mocker.patch.object(client.logger, "log_metrics_summary")
    client._diagnostic_mode = True
    client.log_optional_diagnostic_report()
    mock_report.assert_called_once()
    mock_summary.assert_called_once()

    mock_report.side_effect = RuntimeError("boom")
    client.log_optional_diagnostic_report()  # does not raise


@pytest.mark.parametrize(
    "response, expected",
    [
        pytest.param({"data": [{"a": 1}], "next_cursor": "c1"}, ([{"a": 1}], "c1"), id="Records and cursor"),
        pytest.param({"data": [{"a": 1}]}, ([{"a": 1}], None), id="No cursor"),
        pytest.param({"data": [], "next_cursor": ""}, ([], None), id="Empty cursor"),
    ],
)
def test_parse_log_records_response(response: dict[str, Any], expected: tuple[list[dict[str, Any]], str | None]) -> None:
    """
    Given:
        - A response with the records list and, optionally, a next_cursor.
    When:
        - Parsing it.
    Then:
        - The records and the cursor (None when absent or empty) are returned.
    """
    assert parse_log_records_response(response) == expected


@pytest.mark.parametrize(
    "response",
    [
        pytest.param([{"a": 1}], id="A list"),
        pytest.param({"records": []}, id="Wrong key"),
        pytest.param({"data": {"a": 1}}, id="Records are not a list"),
        pytest.param(None, id="Nothing"),
    ],
)
def test_parse_log_records_response_unexpected_shape(response: Any) -> None:
    """
    Given:
        - A response that does not have the records list in the expected place.
    When:
        - Parsing it.
    Then:
        - A DemistoException says what was expected instead of silently returning no events.
    """
    with pytest.raises(DemistoException, match="Unexpected response from the Fastly Log Explorer API"):
        parse_log_records_response(response)


# endregion

# region Events


@pytest.mark.parametrize(
    "value, expected",
    [
        pytest.param("2026-01-01T00:00:01Z", "2026-01-01T00:00:01Z", id="UTC"),
        pytest.param("2026-01-01T02:00:01+02:00", "2026-01-01T00:00:01Z", id="Offset converted to UTC"),
        pytest.param("2026-01-01T00:00:01", "2026-01-01T00:00:01Z", id="No timezone is taken as UTC"),
    ],
)
def test_parse_time(value: str, expected: str) -> None:
    """
    Given:
        - An ISO 8601 time with or without a timezone.
    When:
        - Parsing it.
    Then:
        - The result is a timezone-aware UTC time.
    """
    parsed = parse_time(value, "start_time")
    assert parsed.utcoffset().total_seconds() == 0  # type: ignore[union-attr]
    assert to_api_time(parsed) == expected


@freeze_time("2026-01-01 12:00:00")
@pytest.mark.parametrize(
    "value, expected",
    [
        pytest.param("now", "2026-01-01T12:00:00Z", id="Now"),
        pytest.param("3 hours ago", "2026-01-01T09:00:00Z", id="Relative time"),
    ],
)
def test_parse_time_relative(value: str, expected: str) -> None:
    """
    Given:
        - A relative time.
    When:
        - Parsing it.
    Then:
        - The result is timezone-aware and in UTC, so it can be compared with ISO 8601 times.
    """
    parsed = parse_time(value, "end_time")
    assert parsed.tzinfo is not None
    assert to_api_time(parsed) == expected


@pytest.mark.parametrize("value", [None, "not-a-date"])
def test_parse_time_invalid(value: str | None) -> None:
    """
    Given:
        - A missing or invalid time.
    When:
        - Parsing it.
    Then:
        - A ValueError names the argument.
    """
    with pytest.raises(ValueError, match="start_time"):
        parse_time(value, "start_time")


def test_format_as_events() -> None:
    """
    Given:
        - Raw records.
    When:
        - Formatting them as events.
    Then:
        - Each event keeps every original field and gets _time (ISO 8601 UTC) and source_log_type.
        - The input records are not changed.
    """
    records = copy.deepcopy(FULL_PAGE["data"])
    events = format_as_events(records)
    assert records == FULL_PAGE["data"]
    assert len(events) == 3
    for record, event in zip(records, events):
        assert {key: event[key] for key in record} == record
        assert event["_time"] == record["timestamp"]
        assert event["source_log_type"] == "log_explorer"


@pytest.mark.parametrize(
    "timestamp, expected_time",
    [
        pytest.param("2026-01-01T00:00:01Z", "2026-01-01T00:00:01Z", id="UTC"),
        pytest.param("2026-01-01T00:00:01.123Z", "2026-01-01T00:00:01Z", id="Fractional seconds"),
        pytest.param("2026-01-01T02:00:01+02:00", "2026-01-01T00:00:01Z", id="Offset converted to UTC"),
    ],
)
def test_format_as_events_time_formats(timestamp: str, expected_time: str) -> None:
    """
    Given:
        - A record whose timestamp is ISO 8601 in different forms.
    When:
        - Formatting it as an event.
    Then:
        - _time is the UTC time in whole seconds, and the original timestamp field is kept.
    """
    (event,) = format_as_events([{"timestamp": timestamp}])
    assert event["_time"] == expected_time
    assert event["timestamp"] == timestamp


def test_format_as_events_skips_records_without_a_valid_timestamp() -> None:
    """
    Given:
        - Records where one has no timestamp, one has an invalid timestamp, and one is valid.
    When:
        - Formatting them as events.
    Then:
        - Only the valid record becomes an event.
    """
    events = format_as_events(INVALID_TIMESTAMPS["data"])
    assert [event["request_path"] for event in events] == ["/valid"]


def test_format_as_events_empty() -> None:
    """
    Given:
        - No records.
    When:
        - Formatting them as events.
    Then:
        - No events are returned.
    """
    assert format_as_events([]) == []


def test_send_events(mocker: MockerFixture) -> None:
    """
    Given:
        - Events.
    When:
        - Sending them.
    Then:
        - They go to Cortex XSIAM with the vendor and product of the dataset.
    """
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    events = [{"_time": START}]
    send_events(events)
    mock_send.assert_called_once_with(events=events, vendor=VENDOR, product=PRODUCT, client_class=ContentClient)
    assert (VENDOR, PRODUCT) == ("fastly", "log_explorer")


# endregion

# region fetch-events


@pytest.mark.parametrize(
    "max_fetch, expected",
    [
        pytest.param(1, 1, id="Lowest"),
        pytest.param(500, 500, id="Within the cap"),
        pytest.param(MAX_FETCH_LIMIT, MAX_FETCH_LIMIT, id="At the cap"),
        pytest.param(MAX_FETCH_LIMIT + 1, MAX_FETCH_LIMIT, id="Above the cap is lowered"),
    ],
)
def test_validate_max_fetch(max_fetch: int, expected: int) -> None:
    """
    Given:
        - A configured maximum number of events per fetch.
    When:
        - Validating it.
    Then:
        - It is kept, or lowered to the cap of 1000.
    """
    assert validate_max_fetch(max_fetch) == expected


@pytest.mark.parametrize("max_fetch", [0, -5])
def test_validate_max_fetch_not_positive(max_fetch: int) -> None:
    """
    Given:
        - A maximum number of events per fetch that is zero or negative.
    When:
        - Validating it.
    Then:
        - A DemistoException is raised.
    """
    with pytest.raises(DemistoException, match="must be a positive number"):
        validate_max_fetch(max_fetch)


@freeze_time("2026-01-01 12:00:00")
def test_fetch_events_first_fetch(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - No saved last run.
    When:
        - Fetching events.
    Then:
        - The window starts one minute ago and ends now, and the cursor is empty.
        - The events are sent to Cortex XSIAM, and the next run starts at the window end, with no cursor.
    """
    mock_get = mocker.patch.object(client, "get_log_records", return_value=(FULL_PAGE["data"], None))
    mock_send = mocker.patch("FastlyLogExplorer.send_events")
    next_run = fetch_events(client, FastlyLogExplorerLastRun(), max_fetch=1000)
    mock_get.assert_called_once_with("2026-01-01T11:59:00Z", "2026-01-01T12:00:00Z", 1000, None)
    sent_events = mock_send.call_args.args[0]
    assert [event["request_path"] for event in sent_events] == ["/index.html", "/login", "/missing"]
    assert next_run == FastlyLogExplorerLastRun(last_fetch_time="2026-01-01T12:00:00Z")


@freeze_time("2026-01-01 12:00:00")
def test_fetch_events_starts_at_the_saved_time(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - A last run with the end of the previous window.
    When:
        - Fetching events.
    Then:
        - The new window starts exactly where the previous one ended (no gap, no overlap) and ends now.
    """
    mock_get = mocker.patch.object(client, "get_log_records", return_value=([], None))
    mocker.patch("FastlyLogExplorer.send_events")
    next_run = fetch_events(client, FastlyLogExplorerLastRun(last_fetch_time="2026-01-01T11:30:00Z"), max_fetch=1000)
    mock_get.assert_called_once_with("2026-01-01T11:30:00Z", "2026-01-01T12:00:00Z", 1000, None)
    assert next_run.last_fetch_time == "2026-01-01T12:00:00Z"


def test_fetch_events_keeps_the_window_and_cursor_when_more_pages_remain(
    mocker: MockerFixture, client: FastlyLogExplorerClient
) -> None:
    """
    Given:
        - A window with more records than the maximum per fetch (a cursor remains).
    When:
        - Fetching events.
    Then:
        - The next run keeps the same start, the window end and the cursor, so the same window is resumed.
    """
    mocker.patch.object(client, "get_log_records", return_value=(FULL_PAGE["data"], "cursor-page-2"))
    mocker.patch("FastlyLogExplorer.send_events")
    with freeze_time("2026-01-01 12:00:00"):
        next_run = fetch_events(client, FastlyLogExplorerLastRun(last_fetch_time=START), max_fetch=3)
    assert next_run == FastlyLogExplorerLastRun(
        last_fetch_time=START, window_end="2026-01-01T12:00:00Z", next_token="cursor-page-2"
    )


@freeze_time("2026-01-01 18:00:00")
def test_fetch_events_resumes_an_unfinished_window(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - A last run with an unfinished window: start, window end and cursor.
    When:
        - Fetching events, and the last page of the window is returned.
    Then:
        - The same window and cursor are requested (not "now").
        - The window is finished, so the next run starts at the window end.
    """
    mock_get = mocker.patch.object(client, "get_log_records", return_value=(LAST_PAGE["data"], None))
    mocker.patch("FastlyLogExplorer.send_events")
    last_run = FastlyLogExplorerLastRun(last_fetch_time=START, window_end=END, next_token="cursor-page-2")
    next_run = fetch_events(client, last_run, max_fetch=1000)
    mock_get.assert_called_once_with(START, END, 1000, "cursor-page-2")
    assert next_run == FastlyLogExplorerLastRun(last_fetch_time=END)


@freeze_time("2026-01-01 12:00:00")
def test_fetch_events_empty_window(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - A last run whose start is the current second (the window would be empty).
    When:
        - Fetching events.
    Then:
        - No request is made and the last run is returned unchanged.
    """
    mock_get = mocker.patch.object(client, "get_log_records")
    last_run = FastlyLogExplorerLastRun(last_fetch_time="2026-01-01T12:00:00Z")
    assert fetch_events(client, last_run, max_fetch=1000) == last_run
    mock_get.assert_not_called()


def test_fetch_events_caps_the_maximum(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - A maximum per fetch above the cap.
    When:
        - Fetching events.
    Then:
        - The API is asked for at most the cap.
    """
    mock_get = mocker.patch.object(client, "get_log_records", return_value=([], None))
    mocker.patch("FastlyLogExplorer.send_events")
    fetch_events(client, FastlyLogExplorerLastRun(), max_fetch=MAX_FETCH_LIMIT * 5)
    assert mock_get.call_args.args[2] == MAX_FETCH_LIMIT


def test_fetch_events_no_push(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - Records in the window, and should_push set to False.
    When:
        - Fetching events.
    Then:
        - No event is sent to Cortex XSIAM.
    """
    mocker.patch.object(client, "get_log_records", return_value=(FULL_PAGE["data"], None))
    mock_send = mocker.patch("FastlyLogExplorer.send_events")
    fetch_events(client, FastlyLogExplorerLastRun(), max_fetch=10, should_push=False)
    mock_send.assert_not_called()


def test_fetch_events_no_records_sends_nothing(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - A window with no records.
    When:
        - Fetching events.
    Then:
        - Nothing is sent, and the window still advances.
    """
    mocker.patch.object(client, "get_log_records", return_value=([], None))
    mock_send = mocker.patch("FastlyLogExplorer.send_events")
    with freeze_time("2026-01-01 12:00:00"):
        next_run = fetch_events(client, FastlyLogExplorerLastRun(last_fetch_time=START), max_fetch=10)
    mock_send.assert_not_called()
    assert next_run.last_fetch_time == "2026-01-01T12:00:00Z"


def test_fetch_events_api_error_sends_and_saves_nothing(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - An API error while fetching.
    When:
        - Fetching events.
    Then:
        - The error is raised, no event is sent and no state is returned, so the window is retried.
    """
    mocker.patch.object(client, "get_log_records", side_effect=DemistoException("API error"))
    mock_send = mocker.patch("FastlyLogExplorer.send_events")
    with pytest.raises(DemistoException, match="API error"):
        fetch_events(client, FastlyLogExplorerLastRun(last_fetch_time=START), max_fetch=10)
    mock_send.assert_not_called()


def test_last_run_set(mocker: MockerFixture) -> None:
    """
    Given:
        - A last run with a finished window.
    When:
        - Saving it.
    Then:
        - Only the set fields are saved, as JSON-safe values, and no event data.
    """
    mock_set = mocker.patch("FastlyLogExplorer.demisto.setLastRun")
    FastlyLogExplorerLastRun(last_fetch_time=END).set()
    mock_set.assert_called_once_with({"last_fetch_time": END})


# endregion

# region test-module


def test_test_module_ok(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - A working connection.
    When:
        - Running test-module.
    Then:
        - It makes a real fetch request for one record without sending events, and returns 'ok'.
    """
    mock_fetch = mocker.patch("FastlyLogExplorer.fetch_events")
    assert run_test_module(client) == "ok"
    mock_fetch.assert_called_once_with(client, FastlyLogExplorerLastRun(), max_fetch=1, should_push=False)


def test_test_module_authentication_error(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - An authentication failure from the API.
    When:
        - Running test-module.
    Then:
        - An actionable message names the API Token and the Service ID.
    """
    mocker.patch("FastlyLogExplorer.fetch_events", side_effect=ContentClientAuthenticationError("401 Unauthorized"))
    mocker.patch("FastlyLogExplorer.demisto.error")
    result = run_test_module(client)
    assert result.startswith("AuthenticationError: make sure the API Token and the Service ID are correct")
    assert "401 Unauthorized" in result


def test_test_module_other_error_is_raised(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - A non-authentication error from the API.
    When:
        - Running test-module.
    Then:
        - The error is raised, so the Test button shows it.
    """
    mocker.patch("FastlyLogExplorer.fetch_events", side_effect=DemistoException("Could not connect"))
    with pytest.raises(DemistoException, match="Could not connect"):
        run_test_module(client)


# endregion

# region fastly-log-explorer-get-events


def test_get_events_command(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - A start and end time and a limit.
    When:
        - Running the get-events command.
    Then:
        - The window is requested, the parsed events are returned as outputs, and the raw records as the raw response.
        - Nothing is sent and the last run is not changed.
    """
    mock_get = mocker.patch.object(client, "get_log_records", return_value=(FULL_PAGE["data"], "cursor-page-2"))
    mock_send = mocker.patch("FastlyLogExplorer.send_events")
    mock_set_last_run = mocker.patch("FastlyLogExplorer.demisto.setLastRun")
    args = {"start_time": START, "end_time": END, "limit": "3"}
    results = get_events_command(client, args)
    mock_get.assert_called_once_with(START, END, 3)
    assert results.outputs_prefix == CONTEXT_PREFIX
    assert results.outputs == format_as_events(FULL_PAGE["data"])
    assert results.raw_response == FULL_PAGE["data"]
    assert "Fastly Log Explorer Events" in results.readable_output
    mock_send.assert_not_called()
    mock_set_last_run.assert_not_called()


def test_get_events_command_defaults(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - Only the required start_time argument.
    When:
        - Running the get-events command.
    Then:
        - The limit is the default of 50, and the window ends now.
    """
    mock_get = mocker.patch.object(client, "get_log_records", return_value=([], None))
    get_events_command(client, {"start_time": "3 days ago"})
    start, end, limit = mock_get.call_args.args
    assert limit == DEFAULT_GET_EVENTS_LIMIT == 50
    assert start < end
    assert end.endswith("Z")


@freeze_time("2026-01-01 12:00:00")
def test_get_events_command_iso_start_with_default_end(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - An ISO 8601 start_time with a Z suffix, and no end_time (the default is "now").
    When:
        - Running the get-events command.
    Then:
        - The two time formats can be compared (no naive vs. aware error), and the window ends now, in UTC.
    """
    mock_get = mocker.patch.object(client, "get_log_records", return_value=([], None))
    get_events_command(client, {"start_time": START})
    mock_get.assert_called_once_with(START, "2026-01-01T12:00:00Z", DEFAULT_GET_EVENTS_LIMIT)


def test_get_events_command_no_events(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - A window with no records.
    When:
        - Running the get-events command.
    Then:
        - A readable message says no events were found.
    """
    mocker.patch.object(client, "get_log_records", return_value=([], None))
    results = get_events_command(client, {"start_time": START, "end_time": END})
    assert results.readable_output == "No events found."
    assert results.outputs is None


def test_get_events_command_push_events(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - should_push_events set to true on a Cortex XSIAM tenant.
    When:
        - Running the get-events command.
    Then:
        - The parsed events are sent to Cortex XSIAM.
    """
    mocker.patch.object(client, "get_log_records", return_value=(FULL_PAGE["data"], None))
    mocker.patch("FastlyLogExplorer.is_xsiam", return_value=True)
    mock_send = mocker.patch("FastlyLogExplorer.send_events")
    get_events_command(client, {"start_time": START, "end_time": END, "should_push_events": "true"})
    mock_send.assert_called_once_with(format_as_events(FULL_PAGE["data"]))


def test_get_events_command_push_events_not_supported(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given:
        - should_push_events set to true on a tenant that is not Cortex XSIAM or the Cortex Platform.
    When:
        - Running the get-events command.
    Then:
        - A DemistoException is raised before any request is made.
    """
    mock_get = mocker.patch.object(client, "get_log_records")
    mocker.patch("FastlyLogExplorer.is_xsiam", return_value=False)
    mocker.patch("FastlyLogExplorer.is_platform", return_value=False)
    with pytest.raises(DemistoException, match="supported only on Cortex XSIAM"):
        get_events_command(client, {"start_time": START, "end_time": END, "should_push_events": "true"})
    mock_get.assert_not_called()


@pytest.mark.parametrize(
    "args, error, match",
    [
        pytest.param({"end_time": END}, ValueError, "start_time", id="Missing start_time"),
        pytest.param({"start_time": START, "limit": "0"}, DemistoException, "Invalid limit", id="Zero limit"),
        pytest.param({"start_time": START, "limit": "-3"}, DemistoException, "Invalid limit", id="Negative limit"),
        pytest.param({"start_time": START, "limit": "many"}, ValueError, "limit", id="Limit is not a number"),
        pytest.param({"start_time": END, "end_time": START}, DemistoException, "Invalid time range", id="Start after end"),
        pytest.param({"start_time": START, "end_time": START}, DemistoException, "Invalid time range", id="Empty range"),
    ],
)
def test_get_events_command_invalid_args(
    mocker: MockerFixture, client: FastlyLogExplorerClient, args: dict[str, str], error: type[Exception], match: str
) -> None:
    """
    Given:
        - Invalid command arguments.
    When:
        - Running the get-events command.
    Then:
        - An error naming the argument is raised before any request is made.
    """
    mock_get = mocker.patch.object(client, "get_log_records")
    with pytest.raises(error, match=match):
        get_events_command(client, args)
    mock_get.assert_not_called()


# endregion

# region Main and execution config


def mock_platform(
    mocker: MockerFixture, command: str, args: dict[str, Any] | None = None, last_run: dict[str, Any] | None = None
) -> Any:
    """Mock the platform inputs (command, params, args, last run) and return the getLastRun mock."""
    mocker.patch("FastlyLogExplorer.demisto.command", return_value=command)
    mocker.patch("FastlyLogExplorer.demisto.params", return_value=RAW_PARAMS)
    mocker.patch("FastlyLogExplorer.demisto.args", return_value=args or {})
    return mocker.patch("FastlyLogExplorer.demisto.getLastRun", return_value=last_run or {})


def test_execution_config_loads_the_last_run_for_fetch_events(mocker: MockerFixture) -> None:
    """
    Given:
        - The fetch-events command and a saved last run.
    When:
        - Creating the execution config.
    Then:
        - The saved last run is loaded (the base class does not load it for fetch-events).
    """
    mock_get_last_run = mock_platform(mocker, "fetch-events", last_run={"last_fetch_time": START})
    config = FastlyLogExplorerExecutionConfig()
    mock_get_last_run.assert_called_once()
    assert config.last_run == FastlyLogExplorerLastRun(last_fetch_time=START)
    assert config.params.service_id == TEST_SERVICE_ID


@pytest.mark.parametrize("command", ["test-module", "fastly-log-explorer-get-events"])
def test_execution_config_does_not_load_the_last_run_for_other_commands(mocker: MockerFixture, command: str) -> None:
    """
    Given:
        - A command that is not fetch-events.
    When:
        - Creating the execution config.
    Then:
        - The last run is not loaded and is empty.
    """
    mock_get_last_run = mock_platform(mocker, command)
    config = FastlyLogExplorerExecutionConfig()
    mock_get_last_run.assert_not_called()
    assert config.last_run == FastlyLogExplorerLastRun()


def test_main_fetch_events_receives_and_saves_the_state(mocker: MockerFixture) -> None:
    """
    Given:
        - The fetch-events command and a saved last run.
    When:
        - Running main.
    Then:
        - The fetch receives the saved last run and the maximum per fetch from the parameters.
        - The returned state is saved.
    """
    mock_platform(mocker, "fetch-events", last_run={"last_fetch_time": START})
    mocker.patch("FastlyLogExplorer.FastlyLogExplorerClient")
    mock_fetch = mocker.patch("FastlyLogExplorer.fetch_events", return_value=FastlyLogExplorerLastRun(last_fetch_time=END))
    mock_set_last_run = mocker.patch("FastlyLogExplorer.demisto.setLastRun")
    main()
    assert mock_fetch.call_args.args[1] == FastlyLogExplorerLastRun(last_fetch_time=START)
    assert mock_fetch.call_args.args[2] == 1000
    mock_set_last_run.assert_called_once_with({"last_fetch_time": END})


def test_main_fetch_events_failure_saves_nothing(mocker: MockerFixture) -> None:
    """
    Given:
        - A failure while fetching events.
    When:
        - Running main.
    Then:
        - The error is reported with its exception, and the last run is not saved.
    """
    mock_platform(mocker, "fetch-events", last_run={"last_fetch_time": START})
    mocker.patch("FastlyLogExplorer.FastlyLogExplorerClient")
    mocker.patch("FastlyLogExplorer.fetch_events", side_effect=DemistoException("API error"))
    mocker.patch("FastlyLogExplorer.demisto.error")
    mock_set_last_run = mocker.patch("FastlyLogExplorer.demisto.setLastRun")
    mock_return_error = mocker.patch("FastlyLogExplorer.return_error")
    main()
    mock_set_last_run.assert_not_called()
    mock_return_error.assert_called_once()
    assert "API error" in mock_return_error.call_args.args[0]
    assert isinstance(mock_return_error.call_args.kwargs["error"], DemistoException)


def test_main_test_module(mocker: MockerFixture) -> None:
    """
    Given:
        - The test-module command.
    When:
        - Running main.
    Then:
        - The result of test-module is returned.
    """
    mock_platform(mocker, "test-module")
    mocker.patch("FastlyLogExplorer.FastlyLogExplorerClient")
    mocker.patch("FastlyLogExplorer.test_module", return_value="ok")
    mock_return_results = mocker.patch("FastlyLogExplorer.return_results")
    main()
    mock_return_results.assert_called_once_with("ok")


def test_main_get_events(mocker: MockerFixture) -> None:
    """
    Given:
        - The get-events command with arguments.
    When:
        - Running main.
    Then:
        - The command receives the raw arguments and its results are returned.
    """
    args = {"start_time": START, "limit": "5"}
    mock_platform(mocker, "fastly-log-explorer-get-events", args=args)
    mocker.patch("FastlyLogExplorer.FastlyLogExplorerClient")
    mock_command = mocker.patch("FastlyLogExplorer.get_events_command", return_value="results")
    mock_return_results = mocker.patch("FastlyLogExplorer.return_results")
    main()
    assert mock_command.call_args.args[1] == args
    mock_return_results.assert_called_once_with("results")


def test_main_unknown_command(mocker: MockerFixture) -> None:
    """
    Given:
        - A command the integration does not implement.
    When:
        - Running main.
    Then:
        - An error says the command is not implemented.
    """
    mock_platform(mocker, "fastly-unknown")
    mocker.patch("FastlyLogExplorer.FastlyLogExplorerClient")
    mocker.patch("FastlyLogExplorer.demisto.error")
    mock_return_error = mocker.patch("FastlyLogExplorer.return_error")
    main()
    assert "not implemented" in mock_return_error.call_args.args[0]


# endregion
