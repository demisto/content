import math
import traceback
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import Field, SecretStr  # pylint: disable=no-name-in-module

import demistomock as demisto

from CommonServerPython import *
from CommonServerUserPython import *

from ContentClientApiModule import *
from BaseContentApiModule import *

# region Intro

"""Fastly Log Explorer event collector for Cortex XSIAM.

Collects sampled request log records from the Fastly Log Explorer API (GET /observability/log-explorer).
Each fetch queries the half-open time window [start, end) in pages of up to 100 records, follows the
`next_cursor` of each page, and stores the window and any unfinished cursor in the last run, so a window is
never queried twice and no record is collected twice.

ASSUMPTION (unconfirmed): neither the design nor the Fastly API reference documents the response container.
This code assumes the records are in the top-level `data` list and the cursor in the top-level `next_cursor`
field (see RECORDS_KEY and NEXT_CURSOR_KEY). Confirm both against a live response.
"""

# endregion

# region Constants

VENDOR = "fastly"
PRODUCT = "log_explorer"
SOURCE_LOG_TYPE = "log_explorer"

GET_EVENTS_COMMAND = "fastly-log-explorer-get-events"
CONTEXT_PREFIX = "FastlyLogExplorer.Event"

API_PATH = "/observability/log-explorer"
AUTH_HEADER_NAME = "Fastly-Key"
RECORDS_KEY = "data"  # ASSUMED, see the module docstring
NEXT_CURSOR_KEY = "next_cursor"  # ASSUMED, see the module docstring
TIMESTAMP_FIELD = "timestamp"

PAGE_SIZE = 100  # the maximum the API allows per call
MAX_FETCH_LIMIT = 1000  # 100 records x 10 calls, the highest 'max_events_fetch' the collector accepts
DEFAULT_MAX_FETCH = 1000  # must equal the 'max_events_fetch' defaultvalue in the .yml
DEFAULT_GET_EVENTS_LIMIT = 50  # must equal the 'limit' defaultValue of the get-events command in the .yml
DEFAULT_GET_EVENTS_END_TIME = "now"  # must equal the 'end_time' defaultValue of the get-events command in the .yml
FIRST_FETCH_LOOKBACK = timedelta(minutes=1)  # first fetch: now minus one minute

API_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
EVENT_TIME_KEY = "_time"
SOURCE_LOG_TYPE_KEY = "source_log_type"

# endregion

# region Parameters


class Credentials(ContentBaseModel):
    """Credentials model for the API token."""

    # the username field is omitted because `hiddenusername: true` in the .yml
    password: SecretStr


class FastlyLogExplorerParams(BaseParams):
    """Validated integration parameters (`proxy` and `insecure` come from `BaseParams`)."""

    url: str
    credentials: Credentials
    service_id: str
    is_fetch_events: bool | None = Field(default=False, alias="isFetchEvents")
    max_events_fetch: int = Field(default=DEFAULT_MAX_FETCH, alias="max_events_fetch")

    @property
    def api_key(self) -> str:
        """The Fastly API token."""
        return self.credentials.password.get_secret_value()


# endregion

# region Client


class FastlyLogExplorerClient(ContentClient):
    """Client for the Fastly Log Explorer API, built on `ContentClient` (retries and rate limits included)."""

    def __init__(self, params: FastlyLogExplorerParams) -> None:
        """Initialize the client.

        Args:
            params (FastlyLogExplorerParams): The validated integration parameters.
        """
        super().__init__(
            base_url=params.url.rstrip("/"),
            verify=params.verify,
            proxy=params.proxy,
            headers={"Accept": "application/json"},
            auth_handler=APIKeyAuthHandler(key=params.api_key, header_name=AUTH_HEADER_NAME),
            client_name="FastlyLogExplorerClient",
            diagnostic_mode=is_debug_mode(),
        )
        self.service_id = params.service_id

    def get_log_records_page(self, start: str, end: str, limit: int, next_cursor: str | None = None) -> Any:
        """Call the Retrieve log records endpoint once.

        Args:
            start (str): The inclusive start of the window, RFC3339.
            end (str): The exclusive end of the window, RFC3339.
            limit (int): The maximum number of records to return in the page, at most PAGE_SIZE.
            next_cursor (str | None): The cursor of the page to return. Must come with the same parameters as the original query.

        Returns:
            Any: The raw JSON response.
        """
        query: dict[str, Any] = {"service_id": self.service_id, "start": start, "end": end, "limit": limit}
        if next_cursor:
            query["next_cursor"] = next_cursor
        return self.get(url_suffix=API_PATH, params=query, resp_type="json")

    def get_log_records(
        self, start: str, end: str, limit: int, next_cursor: str | None = None
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Retrieve the log records of a window, following the cursor until the limit is reached.

        Args:
            start (str): The inclusive start of the window, RFC3339.
            end (str): The exclusive end of the window, RFC3339.
            limit (int): The maximum number of records to retrieve.
            next_cursor (str | None): The cursor to resume the window from.

        Returns:
            tuple[list[dict[str, Any]], str | None]: The raw records, and the cursor of the next page
                (None when the window is exhausted).
        """
        records: list[dict[str, Any]] = []
        cursor = next_cursor
        for page_number in range(1, math.ceil(limit / PAGE_SIZE) + 1):
            page_limit = min(PAGE_SIZE, limit - len(records))
            demisto.debug(f"[Pagination Loop] Requesting page {page_number} with {page_limit=}, has_cursor={bool(cursor)}.")
            page_records, cursor = parse_log_records_response(self.get_log_records_page(start, end, page_limit, cursor))
            records.extend(page_records)
            if not cursor or not page_records or len(records) >= limit:
                break
        demisto.debug(f"[Pagination Loop] Retrieved {len(records)} records, window_done={not cursor}.")
        return records, cursor

    def log_optional_diagnostic_report(self) -> None:
        """Log the diagnostic report for troubleshooting, only when diagnostic mode is enabled."""
        if not self._diagnostic_mode:
            demisto.debug("[Client] Diagnostic mode is disabled. Skipping the diagnostic report.")
            return
        try:
            report = self.get_diagnostic_report()
            demisto.debug(f"[Client] Diagnostic Report: {json.dumps(report.__dict__, default=str, indent=2)}")
            self.logger.log_metrics_summary()
        except Exception as e:
            demisto.debug(f"[Client] Failed to generate the diagnostic report: {e}. {traceback.format_exc()}")


def parse_log_records_response(response: Any) -> tuple[list[dict[str, Any]], str | None]:
    """Extract the records and the next cursor from a raw API response.

    Args:
        response (Any): The raw JSON response of the Retrieve log records endpoint.

    Returns:
        tuple[list[dict[str, Any]], str | None]: The records, and the next cursor (None if there is none).

    Raises:
        DemistoException: If the response does not have the expected shape.
    """
    if not isinstance(response, dict) or not isinstance(response.get(RECORDS_KEY), list):
        found = f"an object with the keys {sorted(response)}" if isinstance(response, dict) else type(response).__name__
        raise DemistoException(
            f"Unexpected response from the Fastly Log Explorer API: expected a JSON object with a list under '{RECORDS_KEY}', "
            f"got {found}."
        )
    return response[RECORDS_KEY], response.get(NEXT_CURSOR_KEY) or None


# endregion

# region Events


def get_now() -> datetime:
    """Return the current time in UTC (a single wrapper, so tests can mock it)."""
    return datetime.now(tz=UTC)


def to_api_time(value: datetime) -> str:
    """Format a datetime as the RFC3339 UTC string the API expects."""
    return value.astimezone(UTC).strftime(API_TIME_FORMAT)


def parse_time(value: Any, arg_name: str) -> datetime:
    """Parse an ISO 8601 or relative time (for example "3 hours ago" or "now") into a timezone-aware UTC datetime.

    Args:
        value (Any): The value to parse.
        arg_name (str): The name of the argument, for the error message.

    Returns:
        datetime: The time in UTC.

    Raises:
        ValueError: If the value is missing or is not a valid time.
    """
    parsed = arg_to_datetime(
        value, arg_name=arg_name, required=True, settings={"TIMEZONE": "UTC", "RETURN_AS_TIMEZONE_AWARE": True}
    )
    return cast(datetime, parsed).astimezone(UTC)


def format_as_events(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add `_time` and `source_log_type` to each record, keeping all original fields.

    A record whose `timestamp` is missing or cannot be parsed is logged at debug level and skipped.

    Args:
        records (list[dict[str, Any]]): The raw records from the API.

    Returns:
        list[dict[str, Any]]: The events, ready for Cortex XSIAM.
    """
    events: list[dict[str, Any]] = []
    skipped = 0
    for record in records:
        event = dict(record)
        try:
            event_time = parse_time(event.get(TIMESTAMP_FIELD), TIMESTAMP_FIELD)
        except ValueError:
            event_time = None
        if event_time is None:
            skipped += 1
            continue
        event[EVENT_TIME_KEY] = to_api_time(event_time)
        event[SOURCE_LOG_TYPE_KEY] = SOURCE_LOG_TYPE
        events.append(event)
    if skipped:
        demisto.debug(f"[Date Helper] Skipped {skipped} records with a missing or invalid '{TIMESTAMP_FIELD}'.")
    return events


def send_events(events: list[dict[str, Any]]) -> None:
    """Send the events to Cortex XSIAM."""
    send_events_to_xsiam(events=events, vendor=VENDOR, product=PRODUCT, client_class=ContentClient)


# endregion

# region fetch-events


class FastlyLogExplorerLastRun(ContentBaseModel):
    """State of the fetch-events command.

    `last_fetch_time` is the start of the next window (the end of the last finished window). While a window
    is not finished (more pages than the per-fetch limit), `window_end` and `next_token` keep the window
    and the cursor to resume from. No event data is stored.
    """

    last_fetch_time: str | None = None
    window_end: str | None = None
    next_token: str | None = None

    def set(self) -> None:
        """Save the state for the next fetch-events execution."""
        last_run = self.dict(exclude_none=True)
        demisto.debug(f"[Last Run] Setting {last_run=}.")
        demisto.setLastRun(last_run)


def validate_max_fetch(max_fetch: int) -> int:
    """Check the per-fetch maximum and cap it at MAX_FETCH_LIMIT.

    Args:
        max_fetch (int): The configured maximum number of events per fetch.

    Returns:
        int: The maximum to use.

    Raises:
        DemistoException: If the value is not a positive number.
    """
    if max_fetch <= 0:
        raise DemistoException(
            f"Invalid 'The maximum number of events per fetch' value '{max_fetch}': it must be a positive number."
        )
    if max_fetch > MAX_FETCH_LIMIT:
        demisto.debug(f"[Config] Lowered the configured {max_fetch=} to {MAX_FETCH_LIMIT=}.")
        return MAX_FETCH_LIMIT
    return max_fetch


def fetch_events(
    client: FastlyLogExplorerClient,
    last_run: FastlyLogExplorerLastRun,
    max_fetch: int,
    should_push: bool = True,
) -> FastlyLogExplorerLastRun:
    """Collect the next events and send them to Cortex XSIAM.

    The window is [start, end): the start is inclusive and the end exclusive, and the next window starts at
    this window's end, so a record is never collected twice. If the window holds more records than `max_fetch`,
    the window and the cursor are kept and the next fetch resumes there.

    Args:
        client (FastlyLogExplorerClient): The API client.
        last_run (FastlyLogExplorerLastRun): The state saved by the previous fetch.
        max_fetch (int): The configured maximum number of events per fetch.
        should_push (bool): Whether to send the events to Cortex XSIAM (False for test-module).

    Returns:
        FastlyLogExplorerLastRun: The state for the next fetch. Nothing is saved or sent if this raises, so
            the same window is retried.
    """
    max_fetch = validate_max_fetch(max_fetch)
    if last_run.window_end and last_run.last_fetch_time:
        start, end, cursor = last_run.last_fetch_time, last_run.window_end, last_run.next_token
    else:
        now = get_now()
        start = last_run.last_fetch_time or to_api_time(now - FIRST_FETCH_LOOKBACK)
        end, cursor = to_api_time(now), None
    demisto.debug(f"[Fetch] Starting with {start=}, {end=}, {max_fetch=}, has_cursor={bool(cursor)}.")

    if start >= end:
        demisto.debug("[Fetch] The window is empty, nothing to fetch.")
        return last_run

    records, next_cursor = client.get_log_records(start, end, max_fetch, cursor)
    events = format_as_events(records)
    if should_push and events:
        send_events(events)

    next_run = (
        FastlyLogExplorerLastRun(last_fetch_time=start, window_end=end, next_token=next_cursor)
        if next_cursor
        else FastlyLogExplorerLastRun(last_fetch_time=end)
    )
    demisto.info(f"[Fetch] Collected {len(events)} events. The next window starts at {next_run.last_fetch_time}.")
    return next_run


def test_module(client: FastlyLogExplorerClient) -> str:
    """Check the connection and the credentials with a real request, without sending events.

    Args:
        client (FastlyLogExplorerClient): The API client.

    Returns:
        str: 'ok' if the test passed, an actionable message for an authentication failure.
    """
    try:
        demisto.debug("[Test Module] Testing the fetch request.")
        fetch_events(client, FastlyLogExplorerLastRun(), max_fetch=1, should_push=False)
    except ContentClientAuthenticationError as e:
        demisto.error(f"[Test Module] Authentication failed. {traceback.format_exc()}")
        return (
            "AuthenticationError: make sure the API Token and the Service ID are correct "
            f"and the token has at least Engineer permissions. {e}"
        )
    demisto.debug("[Test Module] Passed.")
    return "ok"


# endregion

# region fastly-log-explorer-get-events


def get_events_command(client: FastlyLogExplorerClient, args: dict[str, Any]) -> CommandResults:
    """Retrieve log records on demand, for development and debugging. The last run is never changed.

    Args:
        client (FastlyLogExplorerClient): The API client.
        args (dict[str, Any]): The command arguments: start_time, end_time, limit and should_push_events.

    Returns:
        CommandResults: The parsed events, as sent to Cortex XSIAM.
    """
    start_time = parse_time(args.get("start_time"), "start_time")
    end_time = parse_time(args.get("end_time", DEFAULT_GET_EVENTS_END_TIME), "end_time")
    limit = arg_to_number(args.get("limit", DEFAULT_GET_EVENTS_LIMIT), arg_name="limit", required=True)
    should_push = argToBoolean(args.get("should_push_events", "false"))

    if limit is None or limit <= 0:
        raise DemistoException(f"Invalid limit '{limit}': it must be a positive number.")
    if start_time >= end_time:
        raise DemistoException(
            f"Invalid time range: start_time '{to_api_time(start_time)}' must be before end_time '{to_api_time(end_time)}'."
        )
    if should_push and not (is_xsiam() or is_platform()):
        raise DemistoException("'should_push_events' is supported only on Cortex XSIAM and the Cortex Platform.")

    demisto.debug(f"[Get events] Getting events with {limit=}, {should_push=}.")
    records, _ = client.get_log_records(to_api_time(start_time), to_api_time(end_time), limit)
    events = format_as_events(records)
    if should_push and events:
        send_events(events)

    if not events:
        return CommandResults(readable_output="No events found.")
    return CommandResults(
        outputs_prefix=CONTEXT_PREFIX,
        outputs=events,
        raw_response=records,
        readable_output=tableToMarkdown("Fastly Log Explorer Events", events, removeNull=True),
    )


# endregion

# region Main


class FastlyLogExplorerExecutionConfig(BaseExecutionConfig):
    """The centralized entry point: the command, the validated parameters and the fetch last run."""

    def __init__(self) -> None:
        super().__init__()
        # `FETCH_COMMANDS` in CommonServerPython does not include 'fetch-events', so the base class does not
        # load the last run for it. Without this, every fetch would start from the first-fetch time.
        if self._raw_command == "fetch-events":
            self._raw_last_run = demisto.getLastRun()

    @property
    def params(self) -> FastlyLogExplorerParams:
        """The validated integration parameters."""
        return FastlyLogExplorerParams(**self._raw_params)

    @property
    def args(self) -> dict[str, Any]:
        """The raw command arguments."""
        return self._raw_args

    @property
    def last_run(self) -> FastlyLogExplorerLastRun:
        """The state saved by the previous fetch-events execution."""
        return FastlyLogExplorerLastRun(**self._raw_last_run)


def main() -> None:  # pragma: no cover
    """Validate the parameters and the arguments, then run the command."""
    execution = FastlyLogExplorerExecutionConfig()
    command = execution.command
    demisto.debug(f"[Main] Starting to execute {command=}.")
    client = None
    try:
        params = execution.params
        client = FastlyLogExplorerClient(params)

        match command:
            case "test-module":
                return_results(test_module(client))

            case "fetch-events":
                next_run = fetch_events(client, execution.last_run, params.max_events_fetch)
                next_run.set()

            case "fastly-log-explorer-get-events":
                return_results(get_events_command(client, execution.args))

            case _:
                raise NotImplementedError(f"Command {command} is not implemented")

    except Exception as e:
        demisto.error(f"[Main] Failed to execute {command=}: {str(e)}. {traceback.format_exc()}")
        return_error(f"Failed to execute {command} command.\nError:\n{str(e)}", error=e)

    finally:
        if client:
            client.log_optional_diagnostic_report()


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()

# endregion
