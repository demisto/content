"""FastlyLogExplorer Integration - Unit Tests file.

The Fastly Log Explorer API is mocked with the files in the `test_data` directory. The location of the
records (`data`) and of the next cursor (`next_cursor`) in those files is an unverified assumption, see the
constants in the integration code.
"""

import json

import pytest
from freezegun import freeze_time
from pytest_mock import MockerFixture

from CommonServerPython import DemistoException
from FastlyLogExplorer import (
    ContentClient,
    ContentClientAuthenticationError,
    FastlyLogExplorerClient,
    FastlyLogExplorerExecutionConfig,
    FastlyLogExplorerGetEventsArgs,
    FastlyLogExplorerLastRun,
    FastlyLogExplorerParams,
)

SERVICE_ID = "test-service-id"
SAVED_LAST_RUN = {
    "last_fetch_time": "2026-09-14T12:37:00Z",
    "window_end": "2026-09-14T12:38:00Z",
    "next_token": "cursor-page-2",
}
RAW_PARAMS = {
    "url": "https://api.example.com/",
    "credentials": {"password": "placeholder-token"},
    "service_id": SERVICE_ID,
    "max_events_fetch": "1000",
    "isFetchEvents": True,
}


@pytest.fixture(autouse=True)
def mock_support_multithreading(mocker: MockerFixture) -> None:
    """Mock support_multithreading, which ContentClient calls when it is created and demistomock does not support."""
    mocker.patch("ContentClientApiModule.support_multithreading")


def util_load_json(path: str):
    """Load a JSON test data file.

    Args:
        path (str): The path of the file, relative to the integration directory.

    Returns:
        dict | list: The parsed JSON.
    """
    with open(path, encoding="utf-8") as f:
        return json.loads(f.read())


def make_params(**overrides) -> FastlyLogExplorerParams:
    """Create valid integration parameters, with optional overrides."""
    values = {
        "url": "https://api.example.com",
        "credentials": {"password": "placeholder-token"},
        "service_id": SERVICE_ID,
        **overrides,
    }
    return FastlyLogExplorerParams(**values)


def make_client(mocker: MockerFixture):
    """Create a client whose API method is a mock."""
    return mocker.create_autospec(FastlyLogExplorerClient, instance=True)


# region Params


@pytest.mark.parametrize(
    "url, expected",
    [
        pytest.param("https://api.example.com", "https://api.example.com", id="No trailing slash"),
        pytest.param("https://api.example.com/", "https://api.example.com", id="Trailing slash"),
        pytest.param("https://api.example.com///", "https://api.example.com", id="Several trailing slashes"),
    ],
)
def test_params_url_is_cleaned(url: str, expected: str) -> None:
    """
    Given:
        - A Server URL with or without trailing slashes.
    When:
        - Creating the integration parameters.
    Then:
        - Assert the trailing slashes are removed.
    """
    assert str(make_params(url=url).url) == expected


@pytest.mark.parametrize(
    "max_events_fetch, expected",
    [
        pytest.param("", 1000, id="Empty uses the default of the YML"),
        pytest.param(None, 1000, id="None uses the default of the YML"),
        pytest.param("250", 250, id="Within the cap"),
        pytest.param("1000", 1000, id="At the cap"),
        pytest.param("5000", 1000, id="Above the cap is lowered to the cap"),
    ],
)
def test_params_max_fetch(max_events_fetch: str | None, expected: int) -> None:
    """
    Given:
        - A "maximum number of events per fetch" value: empty, within the cap, at the cap or above it.
    When:
        - Reading `max_fetch` from the parameters.
    Then:
        - Assert the default is 1000 and the value never exceeds 1000.
    """
    assert make_params(max_events_fetch=max_events_fetch).max_fetch == expected


@pytest.mark.parametrize("max_events_fetch", ["0", "-5", "abc"])
def test_params_max_fetch_invalid(max_events_fetch: str) -> None:
    """
    Given:
        - A "maximum number of events per fetch" value that is not a positive number.
    When:
        - Creating the integration parameters.
    Then:
        - Assert a DemistoException that names the parameter is raised.
    """
    with pytest.raises(DemistoException, match="max_events_fetch"):
        make_params(max_events_fetch=max_events_fetch)


@pytest.mark.parametrize("overrides", [{"service_id": ""}, {"credentials": {}}])
def test_params_required_values(overrides: dict) -> None:
    """
    Given:
        - An empty Service ID, or credentials with no API token.
    When:
        - Creating the integration parameters.
    Then:
        - Assert a DemistoException is raised.
    """
    with pytest.raises(DemistoException):
        make_params(**overrides)


def test_params_missing_service_id() -> None:
    """
    Given:
        - Parameters with no Service ID.
    When:
        - Creating the integration parameters.
    Then:
        - Assert a DemistoException that names `service_id` is raised.
    """
    with pytest.raises(DemistoException, match="service_id"):
        FastlyLogExplorerParams(url="https://api.example.com", credentials={"password": "placeholder-token"})


# endregion

# region Client


def test_client_sends_the_token_in_the_fastly_key_header(mocker: MockerFixture) -> None:
    """
    Given:
        - Integration parameters with an API token.
    When:
        - Creating the client.
    Then:
        - Assert the token is sent in the `Fastly-Key` header (exact casing) and `Accept` is `application/json`.
    """
    client = FastlyLogExplorerClient(make_params())

    assert client._auth_handler.header_name == "Fastly-Key"  # type: ignore[union-attr]
    assert client._auth_handler.key == "placeholder-token"  # type: ignore[union-attr]
    assert client._headers == {"Accept": "application/json"}


@pytest.mark.parametrize(
    "next_cursor, expected_query",
    [
        pytest.param(
            None,
            {"service_id": SERVICE_ID, "start": "S", "end": "E", "limit": 100},
            id="First page has no cursor",
        ),
        pytest.param(
            "cursor-page-2",
            {"service_id": SERVICE_ID, "start": "S", "end": "E", "limit": 100, "next_cursor": "cursor-page-2"},
            id="Next page has the cursor",
        ),
    ],
)
def test_get_log_records(mocker: MockerFixture, next_cursor: str | None, expected_query: dict) -> None:
    """
    Given:
        - A window, a page size, and optionally a cursor.
    When:
        - Running client.get_log_records.
    Then:
        - Assert one GET request to /observability/log-explorer with exactly the documented query params.
        - Assert the raw response is returned.
    """
    client = FastlyLogExplorerClient(make_params())
    response = util_load_json("test_data/log_records_first_page.json")
    http_request = mocker.patch.object(client, "_http_request", return_value=response)

    result = client.get_log_records(SERVICE_ID, "S", "E", 100, next_cursor)

    assert result == response
    http_request.assert_called_once_with("GET", url_suffix="/observability/log-explorer", params=expected_query, resp_type="json")


# endregion

# region Pagination and events


@pytest.mark.parametrize(
    "response, expected_count, expected_cursor",
    [
        pytest.param(util_load_json("test_data/log_records_first_page.json"), 3, "cursor-page-2", id="Full page"),
        pytest.param(util_load_json("test_data/log_records_last_page.json"), 2, None, id="Last page"),
        pytest.param(util_load_json("test_data/log_records_empty_page.json"), 0, None, id="Empty page"),
        pytest.param({}, 0, None, id="No data key"),
        pytest.param({"data": [{"timestamp": "2026-09-14T12:37:01Z"}], "next_cursor": ""}, 1, None, id="Empty cursor"),
    ],
)
def test_parse_page(response: dict, expected_count: int, expected_cursor: str | None) -> None:
    """
    Given:
        - An API response: a full page, the last page, an empty page, no records key, or an empty cursor.
    When:
        - Running parse_page.
    Then:
        - Assert the records and the next cursor are read, and an empty cursor means no next page.
    """
    from FastlyLogExplorer import parse_page

    records, next_cursor = parse_page(response)

    assert len(records) == expected_count
    assert next_cursor == expected_cursor


def test_collect_records_follows_the_cursor_until_the_last_page(mocker: MockerFixture) -> None:
    """
    Given:
        - A first page with a cursor, then a last page with none.
    When:
        - Running collect_records with a budget of 10 calls.
    Then:
        - Assert both pages are read, the second call carries the cursor of the first page and the same window
          and page size, and there is no next cursor.
    """
    from FastlyLogExplorer import collect_records

    client = make_client(mocker)
    client.get_log_records.side_effect = [
        util_load_json("test_data/log_records_first_page.json"),
        util_load_json("test_data/log_records_last_page.json"),
    ]

    records, next_cursor = collect_records(client, SERVICE_ID, "S", "E", page_limit=100, max_calls=10)

    assert len(records) == 5
    assert next_cursor is None
    assert [call.args for call in client.get_log_records.call_args_list] == [
        (SERVICE_ID, "S", "E", 100, None),
        (SERVICE_ID, "S", "E", 100, "cursor-page-2"),
    ]


def test_collect_records_stops_when_the_call_budget_ends(mocker: MockerFixture) -> None:
    """
    Given:
        - An API that always has a next page.
    When:
        - Running collect_records with a budget of 2 calls.
    Then:
        - Assert exactly 2 calls are made and the cursor of the unread page is returned.
    """
    from FastlyLogExplorer import collect_records

    client = make_client(mocker)
    client.get_log_records.return_value = util_load_json("test_data/log_records_first_page.json")

    records, next_cursor = collect_records(client, SERVICE_ID, "S", "E", page_limit=100, max_calls=2)

    assert client.get_log_records.call_count == 2
    assert len(records) == 6
    assert next_cursor == "cursor-page-2"


def test_collect_records_stops_on_an_empty_page(mocker: MockerFixture) -> None:
    """
    Given:
        - An empty page.
    When:
        - Running collect_records.
    Then:
        - Assert one call is made, no records are returned and there is no next cursor.
    """
    from FastlyLogExplorer import collect_records

    client = make_client(mocker)
    client.get_log_records.return_value = util_load_json("test_data/log_records_empty_page.json")

    records, next_cursor = collect_records(client, SERVICE_ID, "S", "E", page_limit=100, max_calls=10)

    assert client.get_log_records.call_count == 1
    assert (records, next_cursor) == ([], None)


def test_collect_records_resumes_from_a_cursor(mocker: MockerFixture) -> None:
    """
    Given:
        - A cursor saved by a previous fetch.
    When:
        - Running collect_records with that cursor.
    Then:
        - Assert the first call already carries the cursor.
    """
    from FastlyLogExplorer import collect_records

    client = make_client(mocker)
    client.get_log_records.return_value = util_load_json("test_data/log_records_last_page.json")

    collect_records(client, SERVICE_ID, "S", "E", page_limit=100, max_calls=10, next_cursor="cursor-page-2")

    assert client.get_log_records.call_args.args == (SERVICE_ID, "S", "E", 100, "cursor-page-2")


def test_format_as_events() -> None:
    """
    Given:
        - Log records with a `timestamp`, one of them with a UTC offset.
    When:
        - Running format_as_events.
    Then:
        - Assert every event keeps all original fields, has `_time` as an RFC3339 UTC time derived from
          `timestamp`, and has `source_log_type` set to `log_explorer`.
        - Assert the input records are not changed.
    """
    from FastlyLogExplorer import format_as_events

    records = [
        {"timestamp": "2026-09-14T12:37:01Z", "extra": "kept"},
        {"timestamp": "2026-09-14T14:37:02+02:00"},
    ]

    events = format_as_events(records, fetch_time="2026-09-14T12:40:00Z")

    assert events == [
        {
            "timestamp": "2026-09-14T12:37:01Z",
            "extra": "kept",
            "_time": "2026-09-14T12:37:01Z",
            "source_log_type": "log_explorer",
        },
        {
            "timestamp": "2026-09-14T14:37:02+02:00",
            "_time": "2026-09-14T12:37:02Z",
            "source_log_type": "log_explorer",
        },
    ]
    assert "_time" not in records[0]


def test_format_as_events_with_unusable_timestamps() -> None:
    """
    Given:
        - A valid record, a record with an unparsable `timestamp` and a record with no `timestamp`.
    When:
        - Running format_as_events.
    Then:
        - Assert no record is dropped, and the two unusable ones get the fetch time as `_time`.
    """
    from FastlyLogExplorer import format_as_events

    records = util_load_json("test_data/log_records_unusable_timestamps.json")["data"]

    events = format_as_events(records, fetch_time="2026-09-14T12:40:00Z")

    assert [event["_time"] for event in events] == [
        "2026-09-14T12:37:06Z",
        "2026-09-14T12:40:00Z",
        "2026-09-14T12:40:00Z",
    ]
    assert all(event["source_log_type"] == "log_explorer" for event in events)


def test_send_events(mocker: MockerFixture) -> None:
    """
    Given:
        - A list of events.
    When:
        - Running send_events.
    Then:
        - Assert send_events_to_xsiam is called once with the vendor `fastly` and the product `log_explorer`.
    """
    from FastlyLogExplorer import send_events

    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    events = [{"_time": "2026-09-14T12:37:01Z"}]

    send_events(events)

    mock_send.assert_called_once_with(events=events, vendor="fastly", product="log_explorer", client_class=ContentClient)


# endregion

# region Last run


def test_last_run_set(mocker: MockerFixture) -> None:
    """
    Given:
        - A last run with a window and a cursor.
    When:
        - Running set.
    Then:
        - Assert demisto.setLastRun is called once with the JSON-safe state.
    """
    mock_set = mocker.patch("FastlyLogExplorer.demisto.setLastRun")

    FastlyLogExplorerLastRun(**SAVED_LAST_RUN).set()

    mock_set.assert_called_once_with(SAVED_LAST_RUN)


# endregion

# region fetch-events


@freeze_time("2026-09-14 12:38:00")
def test_fetch_first_run(mocker: MockerFixture) -> None:
    """
    Given:
        - No saved last run, and an API whose only page is the last page.
    When:
        - Running fetch_events_command.
    Then:
        - Assert the window is [one minute ago, now) and the page size is 100 (the API maximum).
        - Assert the events are sent with `_time` and `source_log_type`.
        - Assert the next last run starts at the end of the window and has no cursor.
    """
    from FastlyLogExplorer import fetch_events_command

    client = make_client(mocker)
    client.get_log_records.return_value = util_load_json("test_data/log_records_last_page.json")
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    next_run = fetch_events_command(client, SERVICE_ID, FastlyLogExplorerLastRun(), max_fetch=1000)

    assert client.get_log_records.call_args.args == (
        SERVICE_ID,
        "2026-09-14T12:37:00Z",
        "2026-09-14T12:38:00Z",
        100,
        None,
    )
    assert mock_send.call_args.kwargs["events"] == [
        {"timestamp": "2026-09-14T12:37:04Z", "_time": "2026-09-14T12:37:04Z", "source_log_type": "log_explorer"},
        {"timestamp": "2026-09-14T12:37:05Z", "_time": "2026-09-14T12:37:05Z", "source_log_type": "log_explorer"},
    ]
    assert next_run.dict() == {"last_fetch_time": "2026-09-14T12:38:00Z", "window_end": None, "next_token": None}


@freeze_time("2026-09-14 12:39:00")
def test_fetch_next_window_starts_where_the_previous_ended(mocker: MockerFixture) -> None:
    """
    Given:
        - A last run whose window ended at 12:38:00.
    When:
        - Running fetch_events_command at 12:39:00.
    Then:
        - Assert the new window is [12:38:00, 12:39:00), so no window is queried twice and no record is collected
          twice between fetch cycles.
        - Assert the next last run starts at 12:39:00.
    """
    from FastlyLogExplorer import fetch_events_command

    client = make_client(mocker)
    client.get_log_records.return_value = util_load_json("test_data/log_records_empty_page.json")
    last_run = FastlyLogExplorerLastRun(last_fetch_time="2026-09-14T12:38:00Z")

    next_run = fetch_events_command(client, SERVICE_ID, last_run, max_fetch=1000)

    assert client.get_log_records.call_args.args[1:3] == ("2026-09-14T12:38:00Z", "2026-09-14T12:39:00Z")
    assert next_run.last_fetch_time == "2026-09-14T12:39:00Z"


@freeze_time("2026-09-14 12:38:00")
def test_fetch_never_exceeds_the_cap(mocker: MockerFixture) -> None:
    """
    Given:
        - A maximum of 1000 events per fetch, and an API that always has a next page.
    When:
        - Running fetch_events_command.
    Then:
        - Assert at most 10 calls of 100 rows are made (10 x 100 = 1000).
        - Assert the window and the cursor are saved, so the next fetch resumes where this one stopped.
    """
    from FastlyLogExplorer import fetch_events_command

    client = make_client(mocker)
    client.get_log_records.return_value = util_load_json("test_data/log_records_first_page.json")
    mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    next_run = fetch_events_command(client, SERVICE_ID, FastlyLogExplorerLastRun(), max_fetch=1000)

    assert client.get_log_records.call_count == 10
    assert next_run.dict() == {
        "last_fetch_time": "2026-09-14T12:37:00Z",
        "window_end": "2026-09-14T12:38:00Z",
        "next_token": "cursor-page-2",
    }


@pytest.mark.parametrize(
    "max_fetch, expected_calls, expected_page_limit",
    [
        pytest.param(250, 2, 100, id="Not a multiple of the page size: whole pages only"),
        pytest.param(100, 1, 100, id="One page"),
        pytest.param(1, 1, 1, id="Smaller than a page"),
    ],
)
@freeze_time("2026-09-14 12:38:00")
def test_fetch_call_budget(mocker: MockerFixture, max_fetch: int, expected_calls: int, expected_page_limit: int) -> None:
    """
    Given:
        - A maximum events per fetch that is not a multiple of the page size, one page, or less than a page,
          and an API that always has a next page.
    When:
        - Running fetch_events_command.
    Then:
        - Assert the number of calls and the page size, so a page is never cut and the cap is never exceeded.
    """
    from FastlyLogExplorer import fetch_events_command

    client = make_client(mocker)
    client.get_log_records.return_value = util_load_json("test_data/log_records_first_page.json")
    mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    fetch_events_command(client, SERVICE_ID, FastlyLogExplorerLastRun(), max_fetch=max_fetch)

    assert client.get_log_records.call_count == expected_calls
    assert all(call.args[3] == expected_page_limit for call in client.get_log_records.call_args_list)


@freeze_time("2026-09-14 12:45:00")
def test_fetch_resumes_a_partly_read_window(mocker: MockerFixture) -> None:
    """
    Given:
        - A last run with a window and a cursor, and an API whose next page is the last page.
    When:
        - Running fetch_events_command.
    Then:
        - Assert the saved window and cursor are used, not a new window.
        - Assert the next last run starts at the end of the saved window and has no cursor.
    """
    from FastlyLogExplorer import fetch_events_command

    client = make_client(mocker)
    client.get_log_records.return_value = util_load_json("test_data/log_records_last_page.json")
    mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    next_run = fetch_events_command(client, SERVICE_ID, FastlyLogExplorerLastRun(**SAVED_LAST_RUN), max_fetch=1000)

    assert client.get_log_records.call_args.args == (
        SERVICE_ID,
        "2026-09-14T12:37:00Z",
        "2026-09-14T12:38:00Z",
        100,
        "cursor-page-2",
    )
    assert next_run.dict() == {"last_fetch_time": "2026-09-14T12:38:00Z", "window_end": None, "next_token": None}


@freeze_time("2026-09-14 12:38:00")
def test_fetch_empty_window(mocker: MockerFixture) -> None:
    """
    Given:
        - A last run that already ends at the current time.
    When:
        - Running fetch_events_command.
    Then:
        - Assert no API call is made, no event is sent and the last run is unchanged.
    """
    from FastlyLogExplorer import fetch_events_command

    client = make_client(mocker)
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    last_run = FastlyLogExplorerLastRun(last_fetch_time="2026-09-14T12:38:00Z")

    next_run = fetch_events_command(client, SERVICE_ID, last_run, max_fetch=1000)

    client.get_log_records.assert_not_called()
    mock_send.assert_not_called()
    assert next_run == last_run


@freeze_time("2026-09-14 12:38:00")
def test_fetch_without_events_still_advances_the_window(mocker: MockerFixture) -> None:
    """
    Given:
        - An empty window.
    When:
        - Running fetch_events_command.
    Then:
        - Assert nothing is sent and the next last run starts at the end of the window.
    """
    from FastlyLogExplorer import fetch_events_command

    client = make_client(mocker)
    client.get_log_records.return_value = util_load_json("test_data/log_records_empty_page.json")
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    next_run = fetch_events_command(client, SERVICE_ID, FastlyLogExplorerLastRun(), max_fetch=1000)

    mock_send.assert_not_called()
    assert next_run.last_fetch_time == "2026-09-14T12:38:00Z"


@freeze_time("2026-09-14 12:38:00")
def test_fetch_does_not_send_when_should_push_is_false(mocker: MockerFixture) -> None:
    """
    Given:
        - A page of records and should_push set to False.
    When:
        - Running fetch_events_command.
    Then:
        - Assert no event is sent.
    """
    from FastlyLogExplorer import fetch_events_command

    client = make_client(mocker)
    client.get_log_records.return_value = util_load_json("test_data/log_records_last_page.json")
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    fetch_events_command(client, SERVICE_ID, FastlyLogExplorerLastRun(), max_fetch=1000, should_push=False)

    mock_send.assert_not_called()


@freeze_time("2026-09-14 12:38:00")
def test_fetch_api_failure_sends_nothing(mocker: MockerFixture) -> None:
    """
    Given:
        - An API that fails on the second page.
    When:
        - Running fetch_events_command.
    Then:
        - Assert the error is raised, so the caller does not save the last run and the same window is read again.
        - Assert no event was sent.
    """
    from FastlyLogExplorer import fetch_events_command

    client = make_client(mocker)
    client.get_log_records.side_effect = [
        util_load_json("test_data/log_records_first_page.json"),
        DemistoException("API error"),
    ]
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    with pytest.raises(DemistoException, match="API error"):
        fetch_events_command(client, SERVICE_ID, FastlyLogExplorerLastRun(), max_fetch=1000)

    mock_send.assert_not_called()


# endregion

# region test-module


@freeze_time("2026-09-14 12:38:00")
def test_test_module_ok(mocker: MockerFixture) -> None:
    """
    Given:
        - An API that answers.
    When:
        - Running test_module.
    Then:
        - Assert 'ok' is returned after one authenticated request for one row.
        - Assert no event is sent.
    """
    from FastlyLogExplorer import test_module

    client = make_client(mocker)
    client.get_log_records.return_value = util_load_json("test_data/log_records_empty_page.json")
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    assert test_module(client, make_params()) == "ok"

    assert client.get_log_records.call_count == 1
    assert client.get_log_records.call_args.args[3] == 1
    mock_send.assert_not_called()


@freeze_time("2026-09-14 12:38:00")
def test_test_module_authentication_error(mocker: MockerFixture) -> None:
    """
    Given:
        - An API that rejects the credentials.
    When:
        - Running test_module.
    Then:
        - Assert the message names the API Token, the Engineer permissions and the Service ID.
    """
    from FastlyLogExplorer import test_module

    client = make_client(mocker)
    client.get_log_records.side_effect = ContentClientAuthenticationError("401")
    mocker.patch("FastlyLogExplorer.demisto.error")

    result = test_module(client, make_params())

    assert result.startswith("AuthenticationError")
    assert "API Token" in result
    assert "Engineer" in result
    assert "Service ID" in result


# endregion

# region fastly-log-explorer-get-events


@pytest.mark.parametrize(
    "start_time, expected",
    [
        pytest.param("2026-09-14T12:37:00Z", "2026-09-14T12:37:00Z", id="UTC"),
        pytest.param("2026-09-14T14:37:00+02:00", "2026-09-14T12:37:00Z", id="Offset converted to UTC"),
        pytest.param(None, None, id="Not set"),
    ],
)
def test_get_events_args_time(start_time: str | None, expected: str | None) -> None:
    """
    Given:
        - A start_time as ISO 8601 with or without an offset, or no start_time.
    When:
        - Creating the command arguments.
    Then:
        - Assert start_time is an RFC3339 UTC string, or None.
    """
    assert FastlyLogExplorerGetEventsArgs(start_time=start_time).start_time == expected


def test_get_events_args_relative_time(mocker: MockerFixture) -> None:
    """
    Given:
        - A relative end_time, which arg_to_datetime resolves to 09:38 UTC. (arg_to_datetime is mocked because its
          relative parsing depends on the local timezone of the machine that runs the test.)
    When:
        - Creating the command arguments.
    Then:
        - Assert the argument is parsed with arg_to_datetime and converted to an RFC3339 UTC string.
    """
    from datetime import UTC, datetime

    mock_parse = mocker.patch("FastlyLogExplorer.arg_to_datetime", return_value=datetime(2026, 9, 14, 9, 38, tzinfo=UTC))

    args = FastlyLogExplorerGetEventsArgs(end_time="3 hours ago")

    mock_parse.assert_called_once_with("3 hours ago")
    assert args.end_time == "2026-09-14T09:38:00Z"


@pytest.mark.parametrize(
    "args, match",
    [
        pytest.param({"start_time": "not a time"}, "start_time", id="Invalid start_time"),
        pytest.param({"end_time": "not a time"}, "end_time", id="Invalid end_time"),
        pytest.param({"limit": 0}, "limit", id="Limit is zero"),
        pytest.param({"limit": -3}, "limit", id="Limit is negative"),
    ],
)
def test_get_events_args_invalid(args: dict, match: str) -> None:
    """
    Given:
        - An invalid time or a limit that is not positive.
    When:
        - Creating the command arguments.
    Then:
        - Assert a DemistoException that names the argument is raised.
    """
    with pytest.raises(DemistoException, match=match):
        FastlyLogExplorerGetEventsArgs(**args)


@pytest.mark.parametrize(
    "tenant_can_send_events, should_push_events, error",
    [
        pytest.param(False, "true", True, id="Push on a tenant that cannot receive events"),
        pytest.param(True, "true", False, id="Push on a tenant that can"),
        pytest.param(False, "false", False, id="No push"),
    ],
)
def test_get_events_args_should_push_events(
    mocker: MockerFixture, tenant_can_send_events: bool, should_push_events: str, error: bool
) -> None:
    """
    Given:
        - should_push_events, on a tenant that can or cannot receive events.
    When:
        - Creating the command arguments.
    Then:
        - Assert pushing is rejected only where the tenant cannot receive events.
    """
    mocker.patch("FastlyLogExplorer.can_send_events", return_value=tenant_can_send_events)

    if error:
        with pytest.raises(DemistoException, match="should_push_events"):
            FastlyLogExplorerGetEventsArgs(should_push_events=should_push_events)
    else:
        assert FastlyLogExplorerGetEventsArgs(should_push_events=should_push_events).should_push_events == (
            should_push_events == "true"
        )


@freeze_time("2026-09-14 12:38:00")
def test_get_events_command_default_window(mocker: MockerFixture) -> None:
    """
    Given:
        - No start_time and no end_time, and a single last page.
    When:
        - Running get_events_command.
    Then:
        - Assert the window is the last minute and the default limit of 10 is the page size.
        - Assert the table holds the parsed events and the last run is not changed.
        - Assert nothing is sent to Cortex XSIAM.
    """
    from FastlyLogExplorer import get_events_command

    client = make_client(mocker)
    client.get_log_records.return_value = util_load_json("test_data/log_records_last_page.json")
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")
    mock_set_last_run = mocker.patch("FastlyLogExplorer.demisto.setLastRun")

    result = get_events_command(client, SERVICE_ID, FastlyLogExplorerGetEventsArgs())

    assert client.get_log_records.call_args.args == (
        SERVICE_ID,
        "2026-09-14T12:37:00Z",
        "2026-09-14T12:38:00Z",
        10,
        None,
    )
    assert "Fastly Log Explorer Events" in result.readable_output
    assert "2026-09-14T12:37:04Z" in result.readable_output
    assert "log_explorer" in result.readable_output
    assert len(result.raw_response) == 2
    mock_send.assert_not_called()
    mock_set_last_run.assert_not_called()


@freeze_time("2026-09-14 12:38:00")
def test_get_events_command_limit_cuts_the_result(mocker: MockerFixture) -> None:
    """
    Given:
        - A limit of 2 and an API that returns a page of 3 records.
    When:
        - Running get_events_command.
    Then:
        - Assert at most 2 events are returned, and the page size requested is 2.
    """
    from FastlyLogExplorer import get_events_command

    client = make_client(mocker)
    client.get_log_records.return_value = util_load_json("test_data/log_records_first_page.json")

    result = get_events_command(client, SERVICE_ID, FastlyLogExplorerGetEventsArgs(limit=2))

    assert client.get_log_records.call_count == 1
    assert client.get_log_records.call_args.args[3] == 2
    assert len(result.raw_response) == 2


@freeze_time("2026-09-14 12:38:00")
def test_get_events_command_limit_above_page_size(mocker: MockerFixture) -> None:
    """
    Given:
        - A limit of 150, which is more than one page of 100, and two pages in the API.
    When:
        - Running get_events_command.
    Then:
        - Assert two calls of 100 rows are made and the second carries the cursor of the first.
    """
    from FastlyLogExplorer import get_events_command

    client = make_client(mocker)
    client.get_log_records.side_effect = [
        util_load_json("test_data/log_records_first_page.json"),
        util_load_json("test_data/log_records_last_page.json"),
    ]

    result = get_events_command(client, SERVICE_ID, FastlyLogExplorerGetEventsArgs(limit=150))

    assert [call.args[3:] for call in client.get_log_records.call_args_list] == [(100, None), (100, "cursor-page-2")]
    assert len(result.raw_response) == 5


@freeze_time("2026-09-14 12:38:00")
def test_get_events_command_pushes_only_when_asked(mocker: MockerFixture) -> None:
    """
    Given:
        - should_push_events set to true on a tenant that can receive events.
    When:
        - Running get_events_command.
    Then:
        - Assert the parsed events are sent once.
    """
    from FastlyLogExplorer import get_events_command

    mocker.patch("FastlyLogExplorer.can_send_events", return_value=True)
    client = make_client(mocker)
    client.get_log_records.return_value = util_load_json("test_data/log_records_last_page.json")
    mock_send = mocker.patch("FastlyLogExplorer.send_events_to_xsiam")

    get_events_command(client, SERVICE_ID, FastlyLogExplorerGetEventsArgs(should_push_events=True))

    assert mock_send.call_count == 1
    assert [event["_time"] for event in mock_send.call_args.kwargs["events"]] == [
        "2026-09-14T12:37:04Z",
        "2026-09-14T12:37:05Z",
    ]


@freeze_time("2026-09-14 12:38:00")
def test_get_events_command_invalid_window(mocker: MockerFixture) -> None:
    """
    Given:
        - A start_time that is after the end_time.
    When:
        - Running get_events_command.
    Then:
        - Assert a DemistoException is raised and the API is not called.
    """
    from FastlyLogExplorer import get_events_command

    client = make_client(mocker)
    args = FastlyLogExplorerGetEventsArgs(start_time="2026-09-14T12:40:00Z", end_time="2026-09-14T12:39:00Z")

    with pytest.raises(DemistoException, match="Invalid time window"):
        get_events_command(client, SERVICE_ID, args)

    client.get_log_records.assert_not_called()


# endregion

# region ExecutionConfig and main


def test_fetch_events_receives_the_saved_last_run(mocker: MockerFixture) -> None:
    """
    Given:
        - The command fetch-events and a last run saved by the previous fetch.
    When:
        - Running main.
    Then:
        - Assert demisto.getLastRun is read and the last run given to the fetch is the saved one (the base
          class does not load it for fetch-events).
        - Assert the state the fetch returns is saved.
    """
    from FastlyLogExplorer import main

    mocker.patch("FastlyLogExplorer.demisto.command", return_value="fetch-events")
    mocker.patch("FastlyLogExplorer.demisto.params", return_value=RAW_PARAMS)
    mocker.patch("FastlyLogExplorer.demisto.args", return_value={})
    mocker.patch("FastlyLogExplorer.demisto.getLastRun", return_value=SAVED_LAST_RUN)
    mock_set_last_run = mocker.patch("FastlyLogExplorer.demisto.setLastRun")
    mock_fetch = mocker.patch(
        "FastlyLogExplorer.fetch_events_command",
        return_value=FastlyLogExplorerLastRun(last_fetch_time="2026-09-14T12:38:00Z"),
    )

    main()

    given_last_run = mock_fetch.call_args.args[2]
    assert given_last_run.dict() == SAVED_LAST_RUN
    assert mock_fetch.call_args.args[1] == SERVICE_ID
    assert mock_fetch.call_args.args[3] == 1000
    mock_set_last_run.assert_called_once_with({"last_fetch_time": "2026-09-14T12:38:00Z", "window_end": None, "next_token": None})


def test_main_fetch_failure_does_not_save_the_last_run(mocker: MockerFixture) -> None:
    """
    Given:
        - The command fetch-events and a fetch that fails.
    When:
        - Running main.
    Then:
        - Assert an error is returned and the last run is not saved, so the same window is read again.
    """
    from FastlyLogExplorer import main

    mocker.patch("FastlyLogExplorer.demisto.command", return_value="fetch-events")
    mocker.patch("FastlyLogExplorer.demisto.params", return_value=RAW_PARAMS)
    mocker.patch("FastlyLogExplorer.demisto.args", return_value={})
    mocker.patch("FastlyLogExplorer.demisto.getLastRun", return_value={})
    mocker.patch("FastlyLogExplorer.demisto.error")
    mock_set_last_run = mocker.patch("FastlyLogExplorer.demisto.setLastRun")
    mocker.patch("FastlyLogExplorer.fetch_events_command", side_effect=DemistoException("API error"))
    mock_return_error = mocker.patch("FastlyLogExplorer.return_error")

    main()

    mock_return_error.assert_called_once()
    assert "API error" in mock_return_error.call_args.args[0]
    mock_set_last_run.assert_not_called()


def test_main_routes_test_module(mocker: MockerFixture) -> None:
    """
    Given:
        - The command test-module.
    When:
        - Running main.
    Then:
        - Assert test_module runs with the validated parameters and its result is returned.
        - Assert the last run is not read.
    """
    from FastlyLogExplorer import main

    mocker.patch("FastlyLogExplorer.demisto.command", return_value="test-module")
    mocker.patch("FastlyLogExplorer.demisto.params", return_value=RAW_PARAMS)
    mocker.patch("FastlyLogExplorer.demisto.args", return_value={})
    mock_get_last_run = mocker.patch("FastlyLogExplorer.demisto.getLastRun")
    mock_test_module = mocker.patch("FastlyLogExplorer.test_module", return_value="ok")
    mock_return_results = mocker.patch("FastlyLogExplorer.return_results")

    main()

    assert mock_test_module.call_args.args[1].service_id == SERVICE_ID
    mock_return_results.assert_called_once_with("ok")
    mock_get_last_run.assert_not_called()


def test_main_routes_get_events(mocker: MockerFixture) -> None:
    """
    Given:
        - The command fastly-log-explorer-get-events with arguments.
    When:
        - Running main.
    Then:
        - Assert get_events_command runs with the Service ID and the validated arguments, and its result is returned.
    """
    from FastlyLogExplorer import main

    mocker.patch("FastlyLogExplorer.demisto.command", return_value="fastly-log-explorer-get-events")
    mocker.patch("FastlyLogExplorer.demisto.params", return_value=RAW_PARAMS)
    mocker.patch("FastlyLogExplorer.demisto.args", return_value={"limit": "5"})
    mock_get_events = mocker.patch("FastlyLogExplorer.get_events_command", return_value="results")
    mock_return_results = mocker.patch("FastlyLogExplorer.return_results")

    main()

    assert mock_get_events.call_args.args[1] == SERVICE_ID
    assert mock_get_events.call_args.args[2].limit == 5
    mock_return_results.assert_called_once_with("results")


def test_main_unknown_command(mocker: MockerFixture) -> None:
    """
    Given:
        - A command the integration does not implement.
    When:
        - Running main.
    Then:
        - Assert an error that names the command is returned.
    """
    from FastlyLogExplorer import main

    mocker.patch("FastlyLogExplorer.demisto.command", return_value="unknown-command")
    mocker.patch("FastlyLogExplorer.demisto.params", return_value=RAW_PARAMS)
    mocker.patch("FastlyLogExplorer.demisto.args", return_value={})
    mocker.patch("FastlyLogExplorer.demisto.error")
    mock_return_error = mocker.patch("FastlyLogExplorer.return_error")

    main()

    mock_return_error.assert_called_once()
    assert "unknown-command" in mock_return_error.call_args.args[0]


def test_execution_config_validated_values(mocker: MockerFixture) -> None:
    """
    Given:
        - The command fetch-events with raw parameters and a saved last run.
    When:
        - Reading the values of the execution config.
    Then:
        - Assert the parameters are validated (trailing slash removed) and the last run is the saved one.
    """
    mocker.patch("FastlyLogExplorer.demisto.command", return_value="fetch-events")
    mocker.patch("FastlyLogExplorer.demisto.params", return_value=RAW_PARAMS)
    mocker.patch("FastlyLogExplorer.demisto.args", return_value={})
    mocker.patch("FastlyLogExplorer.demisto.getLastRun", return_value=SAVED_LAST_RUN)

    execution = FastlyLogExplorerExecutionConfig()

    assert execution.command == "fetch-events"
    assert str(execution.params.url) == "https://api.example.com"
    assert execution.last_run.dict() == SAVED_LAST_RUN


# endregion
