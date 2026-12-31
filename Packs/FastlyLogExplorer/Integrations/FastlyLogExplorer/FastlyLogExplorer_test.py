import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from freezegun import freeze_time
from pytest_mock import MockerFixture

import demistomock as demisto
from CommonServerPython import DemistoException
from ContentClientApiModule import ContentClientAuthenticationError
from FastlyLogExplorer import (
    CONTEXT_OUTPUT_PREFIX,
    DEFAULT_GET_EVENTS_LIMIT,
    DEFAULT_MAX_FETCH,
    MAX_FETCH_LIMIT,
    PRODUCT,
    SOURCE_LOG_TYPE,
    VENDOR,
    FastlyLogExplorerClient,
    FastlyLogExplorerExecutionConfig,
    FastlyLogExplorerLastRun,
    FastlyLogExplorerParams,
    GetEventsArgs,
    deduplicate_events,
    extract_next_cursor,
    extract_records,
    fetch_events,
    fetch_log_pages,
    format_request_time,
    get_events_command,
    main,
    normalize_events,
    parse_state_time,
    to_utc,
)
from FastlyLogExplorer import test_module as run_test_module

TEST_DATA_DIR = Path(__file__).parent / "test_data"
NOW = "2026-09-14 12:38:00"
WINDOW_START = datetime(2026, 9, 14, 12, 37, 0, tzinfo=UTC)
WINDOW_END = datetime(2026, 9, 14, 12, 38, 0, tzinfo=UTC)
RAW_PARAMS: dict[str, Any] = {
    "url": "https://api.fastly.com/",
    "credentials": {"password": "dummy-token"},
    "service_id": "service-example-1",
    "insecure": False,
    "proxy": False,
    "max_events_fetch": "1000",
}


def util_load_json(file_name: str) -> dict[str, Any]:
    """Load a mocked API response from the test_data folder."""
    return json.loads((TEST_DATA_DIR / file_name).read_text())


@pytest.fixture(autouse=True)
def mock_demisto_logging(mocker: MockerFixture) -> None:
    """Keep the logging calls from writing to stdout."""
    mocker.patch.object(demisto, "debug")
    mocker.patch.object(demisto, "info")
    mocker.patch.object(demisto, "error")


@pytest.fixture
def client() -> FastlyLogExplorerClient:
    return FastlyLogExplorerClient(FastlyLogExplorerParams(**RAW_PARAMS))


# region Parameters and arguments


def test_params_clean_url_and_defaults() -> None:
    """
    Given: Instance parameters with a trailing slash in the Server URL and an empty max events value.
    When: The parameters are validated.
    Then: The slash is removed, the token is readable and the default max fetch is used.
    """
    params = FastlyLogExplorerParams(**{**RAW_PARAMS, "max_events_fetch": ""})

    assert str(params.url) == "https://api.fastly.com"
    assert params.api_token == "dummy-token"
    assert params.max_fetch == DEFAULT_MAX_FETCH


def test_params_max_fetch_is_capped() -> None:
    """
    Given: A configured maximum above the cap.
    When: The max fetch is read.
    Then: It is lowered to the cap.
    """
    params = FastlyLogExplorerParams(**{**RAW_PARAMS, "max_events_fetch": "5000"})

    assert params.max_fetch == MAX_FETCH_LIMIT


def test_params_reject_non_positive_max_fetch() -> None:
    """
    Given: A zero maximum number of events per fetch.
    When: The parameters are validated.
    Then: A clear error that names the parameter is raised.
    """
    with pytest.raises(DemistoException, match="max_events_fetch"):
        FastlyLogExplorerParams(**{**RAW_PARAMS, "max_events_fetch": "0"})


@freeze_time(NOW)
def test_get_events_args_mix_iso_and_relative_time() -> None:
    """
    Given: An ISO start time and a relative end time.
    When: The arguments are validated.
    Then: Both are timezone-aware UTC datetimes and the defaults apply.
    """
    args = GetEventsArgs(start_time="2026-09-14T12:00:00Z", end_time="1 minute ago")

    assert args.start_time == datetime(2026, 9, 14, 12, 0, 0, tzinfo=UTC)
    assert args.end_time == datetime(2026, 9, 14, 12, 37, 0, tzinfo=UTC)
    assert args.limit == DEFAULT_GET_EVENTS_LIMIT
    assert args.should_push_events is False


def test_get_events_args_reject_push_when_tenant_cannot_receive_events(mocker: MockerFixture) -> None:
    """
    Given: A tenant that cannot receive events.
    When: should_push_events is true.
    Then: The arguments are rejected with a clear message.
    """
    mocker.patch("FastlyLogExplorer.can_send_events", return_value=False)

    with pytest.raises(DemistoException, match="should_push_events"):
        GetEventsArgs(start_time="2026-09-14T12:00:00Z", end_time="2026-09-14T12:10:00Z", should_push_events="true")


def test_get_events_args_reject_invalid_time() -> None:
    """
    Given: A start time that is not a time.
    When: The arguments are validated.
    Then: A clear error is raised.
    """
    with pytest.raises(DemistoException, match="start_time"):
        GetEventsArgs(start_time="not a time", end_time="2026-09-14T12:10:00Z")


# endregion

# region Date helpers


def test_to_utc_handles_naive_and_aware_datetimes() -> None:
    """
    Given: A naive datetime and a datetime in another timezone.
    When: Both are converted.
    Then: Both are timezone-aware UTC.
    """
    naive = datetime(2026, 9, 14, 12, 0, 0)
    aware = datetime.fromisoformat("2026-09-14T14:00:00+02:00")

    assert to_utc(naive) == datetime(2026, 9, 14, 12, 0, 0, tzinfo=UTC)
    assert to_utc(aware) == datetime(2026, 9, 14, 12, 0, 0, tzinfo=UTC)


def test_format_and_parse_state_time_round_trip() -> None:
    """
    Given: A UTC datetime.
    When: It is formatted for the API and parsed back from the saved state.
    Then: The RFC 3339 string is as the API expects and the parsed value is the same time.
    """
    formatted = format_request_time(WINDOW_START)

    assert formatted == "2026-09-14T12:37:00Z"
    assert parse_state_time(formatted) == WINDOW_START


def test_parse_state_time_rejects_empty_value() -> None:
    """
    Given: An empty saved time.
    When: It is parsed.
    Then: A clear error is raised.
    """
    with pytest.raises(DemistoException, match="Could not parse"):
        parse_state_time("")


# endregion

# region Client and response parsing


def test_client_requests_one_page(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: A window and a cursor.
    When: A page is requested.
    Then: One GET request to the Log Explorer endpoint carries the service, the window, the limit and the cursor.
    """
    http_request = mocker.patch.object(client, "_http_request", return_value={"data": []})

    client.get_log_records_page("service-example-1", WINDOW_START, WINDOW_END, 100, "cursor-page-2")

    http_request.assert_called_once_with(
        method="GET",
        url_suffix="/observability/log-explorer",
        params={
            "service_id": "service-example-1",
            "start": "2026-09-14T12:37:00Z",
            "end": "2026-09-14T12:38:00Z",
            "limit": 100,
            "next_cursor": "cursor-page-2",
        },
    )


def test_client_omits_cursor_on_first_page(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: A first-page request.
    When: The page is requested without a cursor.
    Then: The query has no next_cursor.
    """
    http_request = mocker.patch.object(client, "_http_request", return_value={"data": []})

    client.get_log_records_page("service-example-1", WINDOW_START, WINDOW_END, 100)

    assert "next_cursor" not in http_request.call_args.kwargs["params"]


def test_client_sends_the_api_token_in_the_fastly_key_header(client: FastlyLogExplorerClient) -> None:
    """
    Given: A client built from the instance parameters.
    When: Its authentication handler is inspected.
    Then: The token is sent in the Fastly-Key header.
    """
    handler = client._auth_handler

    assert handler.header_name == "Fastly-Key"
    assert handler.key == "dummy-token"


@pytest.mark.parametrize(
    "response, expected_count",
    [
        (util_load_json("log_records_first_page.json"), 2),
        (util_load_json("log_records_empty_page.json"), 0),
        ([{"timestamp": "2026-09-14T12:37:05Z"}], 1),
    ],
)
def test_extract_records(response: Any, expected_count: int) -> None:
    """
    Given: A page with records, an empty page and a bare list.
    When: The records are extracted.
    Then: The records of each page are returned.
    """
    assert len(extract_records(response)) == expected_count


def test_extract_records_rejects_unexpected_shape() -> None:
    """
    Given: A response without a records list.
    When: The records are extracted.
    Then: An error states the expected and the actual shape.
    """
    with pytest.raises(DemistoException, match="expected a list of records under 'data', got dict"):
        extract_records({"error": "nope"})


@pytest.mark.parametrize(
    "response, expected",
    [
        (util_load_json("log_records_first_page.json"), "cursor-page-2"),
        ({"data": [], "next_cursor": "top-level-cursor"}, "top-level-cursor"),
        (util_load_json("log_records_last_page.json"), None),
        ([], None),
    ],
)
def test_extract_next_cursor(response: Any, expected: str | None) -> None:
    """
    Given: Responses with the cursor in meta, at the top level, and without a cursor.
    When: The next cursor is extracted.
    Then: The cursor, or None, is returned.
    """
    assert extract_next_cursor(response) == expected


# endregion

# region Events


def test_normalize_events_adds_mandatory_fields_and_keeps_the_record() -> None:
    """
    Given: Raw records with a timestamp.
    When: They are normalized.
    Then: Every original field is kept, `_time` is the record timestamp and `source_log_type` is set.
    """
    records = util_load_json("log_records_first_page.json")["data"]

    events = normalize_events(records, fallback_time=WINDOW_END)

    assert events[0]["_time"] == "2026-09-14T12:37:05Z"
    assert events[0]["source_log_type"] == SOURCE_LOG_TYPE
    assert {key: value for key, value in events[0].items() if key in records[0]} == records[0]
    assert "_time" not in records[0]


@pytest.mark.parametrize("record", [{"request_path": "/a"}, {"request_path": "/a", "timestamp": "not a time"}])
def test_normalize_events_uses_the_window_end_without_a_usable_timestamp(record: dict[str, str]) -> None:
    """
    Given: A record without a timestamp, and a record with an unreadable one.
    When: They are normalized.
    Then: `_time` is the end of the queried window.
    """
    events = normalize_events([record], fallback_time=WINDOW_END)

    assert events[0]["_time"] == "2026-09-14T12:38:00Z"


def test_deduplicate_events_keeps_the_first_of_identical_events() -> None:
    """
    Given: Events where one is repeated.
    When: They are deduplicated.
    Then: The repeat is removed and the order is kept.
    """
    first = {"request_path": "/a", "_time": "2026-09-14T12:37:05Z"}
    second = {"request_path": "/b", "_time": "2026-09-14T12:37:06Z"}

    assert deduplicate_events([first, second, dict(first)]) == [first, second]


# endregion

# region Pagination loop


def test_fetch_log_pages_follows_the_cursor_until_the_last_page(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: A full first page with a cursor, then a last page without one.
    When: The pages are fetched.
    Then: The second request carries the cursor of the first, all records are returned and there is no next cursor.
    """
    get_page = mocker.patch.object(
        client,
        "get_log_records_page",
        side_effect=[util_load_json("log_records_first_page.json"), util_load_json("log_records_last_page.json")],
    )

    records, next_cursor = fetch_log_pages(client, "service-example-1", WINDOW_START, WINDOW_END, 100, 10)

    assert len(records) == 3
    assert next_cursor is None
    assert get_page.call_args_list[0].args == ("service-example-1", WINDOW_START, WINDOW_END, 100, None)
    assert get_page.call_args_list[1].args == ("service-example-1", WINDOW_START, WINDOW_END, 100, "cursor-page-2")


def test_fetch_log_pages_stops_at_the_call_budget(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: A cursor on every page and a budget of one call.
    When: The pages are fetched.
    Then: Only one call is made and the cursor to resume from is returned.
    """
    get_page = mocker.patch.object(client, "get_log_records_page", return_value=util_load_json("log_records_first_page.json"))

    records, next_cursor = fetch_log_pages(client, "service-example-1", WINDOW_START, WINDOW_END, 100, 1)

    assert get_page.call_count == 1
    assert len(records) == 2
    assert next_cursor == "cursor-page-2"


def test_fetch_log_pages_stops_on_an_empty_page(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: An empty page.
    When: The pages are fetched.
    Then: No records and no cursor are returned after one call.
    """
    get_page = mocker.patch.object(client, "get_log_records_page", return_value=util_load_json("log_records_empty_page.json"))

    records, next_cursor = fetch_log_pages(client, "service-example-1", WINDOW_START, WINDOW_END, 100, 10)

    assert (records, next_cursor) == ([], None)
    assert get_page.call_count == 1


# endregion

# region fetch-events


@freeze_time(NOW)
def test_fetch_events_first_run(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: No saved state and two pages of records.
    When: Events are fetched.
    Then: The window is the last minute, the events are sent to XSIAM and the next run starts at the window end.
    """
    get_page = mocker.patch.object(
        client,
        "get_log_records_page",
        side_effect=[util_load_json("log_records_first_page.json"), util_load_json("log_records_last_page.json")],
    )
    send_events = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    next_run = fetch_events(client, "service-example-1", FastlyLogExplorerLastRun(), max_fetch=1000)

    assert get_page.call_args_list[0].args[1:3] == (WINDOW_START, WINDOW_END)
    sent = send_events.call_args.kwargs
    assert (sent["vendor"], sent["product"]) == (VENDOR, PRODUCT)
    assert len(sent["events"]) == 3
    assert all(event["_time"] and event["source_log_type"] == SOURCE_LOG_TYPE for event in sent["events"])
    assert next_run.dict() == {"last_end": "2026-09-14T12:38:00Z", "window_start": None, "window_end": None, "next_cursor": None}


@freeze_time(NOW)
def test_fetch_events_starts_where_the_last_window_ended(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: A saved end of the last window.
    When: Events are fetched.
    Then: The new window starts exactly at that end, so no window is queried twice.
    """
    get_page = mocker.patch.object(client, "get_log_records_page", return_value=util_load_json("log_records_empty_page.json"))
    mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    next_run = fetch_events(
        client, "service-example-1", FastlyLogExplorerLastRun(last_end="2026-09-14T12:30:00Z"), max_fetch=1000
    )

    assert get_page.call_args.args[1:3] == (datetime(2026, 9, 14, 12, 30, 0, tzinfo=UTC), WINDOW_END)
    assert next_run.last_end == "2026-09-14T12:38:00Z"


@freeze_time(NOW)
def test_fetch_events_saves_the_cursor_when_the_call_budget_runs_out(
    mocker: MockerFixture, client: FastlyLogExplorerClient
) -> None:
    """
    Given: A max fetch of one page and a page that has a next cursor.
    When: Events are fetched.
    Then: The events are sent, the window end is not advanced and the window and cursor are saved.
    """
    get_page = mocker.patch.object(client, "get_log_records_page", return_value=util_load_json("log_records_first_page.json"))
    send_events = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    next_run = fetch_events(client, "service-example-1", FastlyLogExplorerLastRun(), max_fetch=100)

    assert get_page.call_count == 1
    assert len(send_events.call_args.kwargs["events"]) == 2
    assert next_run.dict() == {
        "last_end": None,
        "window_start": "2026-09-14T12:37:00Z",
        "window_end": "2026-09-14T12:38:00Z",
        "next_cursor": "cursor-page-2",
    }


@freeze_time("2026-09-14 12:50:00")
def test_fetch_events_resumes_the_saved_window_with_the_cursor(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: A saved window and cursor from an unfinished run.
    When: Events are fetched later.
    Then: The same window is requested with the saved cursor and, once complete, the window end is saved.
    """
    get_page = mocker.patch.object(client, "get_log_records_page", return_value=util_load_json("log_records_last_page.json"))
    mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    last_run = FastlyLogExplorerLastRun(
        window_start="2026-09-14T12:37:00Z", window_end="2026-09-14T12:38:00Z", next_cursor="cursor-page-2"
    )

    next_run = fetch_events(client, "service-example-1", last_run, max_fetch=1000)

    assert get_page.call_args.args == ("service-example-1", WINDOW_START, WINDOW_END, 100, "cursor-page-2")
    assert next_run.dict() == {"last_end": "2026-09-14T12:38:00Z", "window_start": None, "window_end": None, "next_cursor": None}


@freeze_time(NOW)
def test_fetch_events_without_new_records_sends_nothing(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: A window with no records.
    When: Events are fetched.
    Then: Nothing is sent and the window end is still saved.
    """
    mocker.patch.object(client, "get_log_records_page", return_value=util_load_json("log_records_empty_page.json"))
    send_events = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    next_run = fetch_events(client, "service-example-1", FastlyLogExplorerLastRun(), max_fetch=1000)

    send_events.assert_not_called()
    assert next_run.last_end == "2026-09-14T12:38:00Z"


@freeze_time(NOW)
def test_fetch_events_with_an_empty_window_keeps_the_state(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: A saved window end equal to the current time.
    When: Events are fetched.
    Then: No request is made and the saved state is returned.
    """
    get_page = mocker.patch.object(client, "get_log_records_page")
    last_run = FastlyLogExplorerLastRun(last_end="2026-09-14T12:38:00Z")

    assert fetch_events(client, "service-example-1", last_run, max_fetch=1000) == last_run
    get_page.assert_not_called()


@freeze_time(NOW)
def test_fetch_events_failure_sends_nothing(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: A first page and then an API failure.
    When: Events are fetched.
    Then: The error propagates and no events are sent, so the whole window is retried.
    """
    mocker.patch.object(
        client,
        "get_log_records_page",
        side_effect=[util_load_json("log_records_first_page.json"), DemistoException("API failure")],
    )
    send_events = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    with pytest.raises(DemistoException, match="API failure"):
        fetch_events(client, "service-example-1", FastlyLogExplorerLastRun(), max_fetch=1000)

    send_events.assert_not_called()


def test_last_run_set_saves_the_state(mocker: MockerFixture) -> None:
    """
    Given: A state to save.
    When: It is set.
    Then: It is saved as a JSON-safe dict.
    """
    set_last_run = mocker.patch.object(demisto, "setLastRun")

    FastlyLogExplorerLastRun(last_end="2026-09-14T12:38:00Z").set()

    set_last_run.assert_called_once_with(
        {"last_end": "2026-09-14T12:38:00Z", "window_start": None, "window_end": None, "next_cursor": None}
    )


def test_execution_config_loads_the_last_run_for_fetch_events(mocker: MockerFixture) -> None:
    """
    Given: The fetch-events command and a saved state.
    When: The execution config is created.
    Then: The saved state is loaded (the base class does not load it for this command).
    """
    mocker.patch.object(demisto, "command", return_value="fetch-events")
    mocker.patch.object(demisto, "params", return_value=RAW_PARAMS)
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch.object(demisto, "getLastRun", return_value={"last_end": "2026-09-14T12:00:00Z"})

    execution = FastlyLogExplorerExecutionConfig()

    assert execution.last_run.last_end == "2026-09-14T12:00:00Z"


# endregion

# region get-events


def test_get_events_command_returns_the_parsed_events(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: Two pages of records and a limit that needs both.
    When: The get-events command runs without should_push_events.
    Then: The parsed events are returned under the context prefix, with the raw records, and nothing is sent.
    """
    mocker.patch.object(
        client,
        "get_log_records_page",
        side_effect=[util_load_json("log_records_first_page.json"), util_load_json("log_records_last_page.json")],
    )
    send_events = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    args = GetEventsArgs(start_time="2026-09-14T12:37:00Z", end_time="2026-09-14T12:38:00Z", limit=250)

    result = get_events_command(client, args, FastlyLogExplorerParams(**RAW_PARAMS))

    assert result.outputs_prefix == CONTEXT_OUTPUT_PREFIX
    assert isinstance(result.outputs, list)
    assert len(result.outputs) == 3
    assert result.outputs[0]["_time"] == "2026-09-14T12:37:05Z"
    assert result.outputs[0]["source_log_type"] == SOURCE_LOG_TYPE
    assert len(result.raw_response) == 3  # type: ignore[arg-type]
    send_events.assert_not_called()


def test_get_events_command_respects_the_limit(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: A page with two records and a limit of one.
    When: The get-events command runs.
    Then: Only one event is returned.
    """
    mocker.patch.object(client, "get_log_records_page", return_value=util_load_json("log_records_first_page.json"))
    args = GetEventsArgs(start_time="2026-09-14T12:37:00Z", end_time="2026-09-14T12:38:00Z", limit=1)

    result = get_events_command(client, args, FastlyLogExplorerParams(**RAW_PARAMS))

    assert isinstance(result.outputs, list)
    assert len(result.outputs) == 1


def test_get_events_command_pushes_events_when_asked(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: should_push_events is true on a tenant that can receive events.
    When: The get-events command runs.
    Then: The events are sent to XSIAM with the vendor and product.
    """
    mocker.patch("FastlyLogExplorer.can_send_events", return_value=True)
    mocker.patch.object(client, "get_log_records_page", return_value=util_load_json("log_records_last_page.json"))
    send_events = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    args = GetEventsArgs(start_time="2026-09-14T12:37:00Z", end_time="2026-09-14T12:38:00Z", should_push_events="true")

    get_events_command(client, args, FastlyLogExplorerParams(**RAW_PARAMS))

    assert (send_events.call_args.kwargs["vendor"], send_events.call_args.kwargs["product"]) == (VENDOR, PRODUCT)
    assert len(send_events.call_args.kwargs["events"]) == 1


def test_get_events_command_without_records(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: A window with no records.
    When: The get-events command runs.
    Then: A readable message is returned.
    """
    mocker.patch.object(client, "get_log_records_page", return_value=util_load_json("log_records_empty_page.json"))
    args = GetEventsArgs(start_time="2026-09-14T12:37:00Z", end_time="2026-09-14T12:38:00Z")

    result = get_events_command(client, args, FastlyLogExplorerParams(**RAW_PARAMS))

    assert result.readable_output == "No events found."


# endregion

# region test-module


@freeze_time(NOW)
def test_test_module_ok(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: A working connection.
    When: The test module runs.
    Then: It makes one real request for one record and never sends events.
    """
    get_page = mocker.patch.object(client, "get_log_records_page", return_value=util_load_json("log_records_empty_page.json"))
    send_events = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    assert run_test_module(client, FastlyLogExplorerParams(**RAW_PARAMS)) == "ok"
    assert get_page.call_args.args == ("service-example-1", WINDOW_START, WINDOW_END, 1, None)
    send_events.assert_not_called()


def test_test_module_authentication_error(mocker: MockerFixture, client: FastlyLogExplorerClient) -> None:
    """
    Given: A rejected API token.
    When: The test module runs.
    Then: The message names the API Token and the required permissions.
    """
    mocker.patch.object(client, "get_log_records_page", side_effect=ContentClientAuthenticationError("401"))

    result = run_test_module(client, FastlyLogExplorerParams(**RAW_PARAMS))

    assert "API Token" in result
    assert "Engineer" in result


# endregion

# region main


def test_main_fetch_events_uses_the_saved_state(mocker: MockerFixture) -> None:
    """
    Given: The fetch-events command and a saved state.
    When: main runs.
    Then: The fetch receives the saved state and the new state is saved.
    """
    saved_state = {"last_end": "2026-09-14T12:00:00Z"}
    mocker.patch.object(demisto, "command", return_value="fetch-events")
    mocker.patch.object(demisto, "params", return_value=RAW_PARAMS)
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch.object(demisto, "getLastRun", return_value=saved_state)
    mocker.patch("FastlyLogExplorer.FastlyLogExplorerClient")
    fetch = mocker.patch("FastlyLogExplorer.fetch_events", return_value=FastlyLogExplorerLastRun(last_end="2026-09-14T12:10:00Z"))
    set_last_run = mocker.patch.object(demisto, "setLastRun")

    main()

    assert fetch.call_args.args[1] == "service-example-1"
    assert fetch.call_args.args[2].last_end == saved_state["last_end"]
    assert fetch.call_args.args[3] == DEFAULT_MAX_FETCH
    set_last_run.assert_called_once_with(
        {"last_end": "2026-09-14T12:10:00Z", "window_start": None, "window_end": None, "next_cursor": None}
    )


def test_main_routes_get_events(mocker: MockerFixture) -> None:
    """
    Given: The get-events command.
    When: main runs.
    Then: The command function gets the validated arguments and its results are returned.
    """
    mocker.patch.object(demisto, "command", return_value="fastly-log-explorer-get-events")
    mocker.patch.object(demisto, "params", return_value=RAW_PARAMS)
    mocker.patch.object(
        demisto, "args", return_value={"start_time": "2026-09-14T12:37:00Z", "end_time": "2026-09-14T12:38:00Z", "limit": "5"}
    )
    mocker.patch("FastlyLogExplorer.FastlyLogExplorerClient")
    command = mocker.patch("FastlyLogExplorer.get_events_command", return_value="results")
    return_results = mocker.patch("FastlyLogExplorer.return_results")

    main()

    assert command.call_args.args[1].limit == 5
    return_results.assert_called_once_with("results")


def test_main_reports_an_unknown_command(mocker: MockerFixture) -> None:
    """
    Given: A command that the integration does not implement.
    When: main runs.
    Then: An error that names the command is returned.
    """
    mocker.patch.object(demisto, "command", return_value="unknown-command")
    mocker.patch.object(demisto, "params", return_value=RAW_PARAMS)
    mocker.patch.object(demisto, "args", return_value={})
    mocker.patch("FastlyLogExplorer.FastlyLogExplorerClient")
    return_error = mocker.patch("FastlyLogExplorer.return_error")

    main()

    assert "unknown-command" in return_error.call_args.args[0]


# endregion
