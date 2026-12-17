import json
import math
import traceback
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import AnyUrl, Field, SecretStr, validator  # pylint: disable=no-name-in-module

import demistomock as demisto
from CommonServerPython import *
from CommonServerUserPython import *

from BaseContentApiModule import *
from ContentClientApiModule import *

# region Constants

VENDOR = "fastly"
PRODUCT = "log_explorer"
SOURCE_LOG_TYPE = "log_explorer"

API_PATH = "/observability/log-explorer"
AUTH_HEADER_NAME = "Fastly-Key"
# The API response container is not documented. These keys are an assumption to confirm against a live response.
RECORDS_KEY = "data"
NEXT_CURSOR_KEY = "next_cursor"

PAGE_SIZE = 100  # The API maximum, requested on every call so a cursor always matches its original query.
DEFAULT_MAX_FETCH = 1000
MAX_FETCH_LIMIT = 1000
FIRST_FETCH_LOOKBACK_MINUTES = 1
DEFAULT_GET_EVENTS_START_TIME = "1 minute ago"
DEFAULT_GET_EVENTS_END_TIME = "now"
DEFAULT_GET_EVENTS_LIMIT = 10

TIMESTAMP_FIELD = "timestamp"
TIME_KEY = "_time"
SOURCE_LOG_TYPE_KEY = "source_log_type"
EVENT_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

# endregion

# region Parameters


class Credentials(ContentBaseModel):
    """Credentials model for the API token."""

    # The username field is omitted because `hiddenusername: true` in the YML.
    password: SecretStr


class FastlyLogExplorerParams(BaseParams):
    """The validated instance parameters."""

    url: AnyUrl
    credentials: Credentials
    service_id: str
    is_fetch_events: bool | None = Field(default=False, alias="isFetchEvents")
    max_events_fetch: int = Field(default=DEFAULT_MAX_FETCH, alias="max_events_fetch")

    @property
    def api_token(self) -> SecretStr:
        """The Fastly API token."""
        return self.credentials.password

    @property
    def max_fetch(self) -> int:
        """The validated maximum number of events per fetch, capped at `MAX_FETCH_LIMIT`.

        Raises:
            ValueError: If the configured value is not positive.
        """
        if self.max_events_fetch <= 0:
            raise ValueError(
                f"[Config] 'The maximum number of events per fetch' must be a positive number, got {self.max_events_fetch}."
            )
        if self.max_events_fetch > MAX_FETCH_LIMIT:
            demisto.debug(f"[Config] Lowered configured max_fetch={self.max_events_fetch} to {MAX_FETCH_LIMIT}.")
            return MAX_FETCH_LIMIT
        return self.max_events_fetch

    @validator("url", allow_reuse=True)
    @classmethod
    def clean_url(cls, v):  # pylint: disable=no-self-argument
        """Remove the trailing forward slash from the 'Server URL' parameter."""
        return str(v).rstrip("/")


# endregion

# region Time helpers


def get_now() -> datetime:
    """Get the current time as a timezone-aware UTC datetime (a single wrapper, so tests can mock it)."""
    return datetime.now(tz=UTC)


def parse_utc_datetime(value: str) -> datetime:
    """Parse an ISO 8601 or relative time string to a timezone-aware UTC datetime.

    Args:
        value (str): The time to parse, for example "3 hours ago" or "2026-01-01T00:00:00Z".

    Returns:
        datetime: The parsed time in UTC.

    Raises:
        ValueError: If the value cannot be parsed.
    """
    parsed = arg_to_datetime(value, required=True)
    if parsed is None:
        raise ValueError(f"[Date Helper] Could not parse the time '{value}'.")
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def format_rfc3339(value: datetime) -> str:
    """Format a UTC datetime as an RFC3339 string, as the API requires."""
    return value.astimezone(UTC).strftime(EVENT_TIME_FORMAT)


# endregion

# region Client


class FastlyLogExplorerClient(ContentClient):
    """The Fastly Log Explorer client, which extends `ContentClient` for retries, rate limits and authentication."""

    def __init__(self, params: FastlyLogExplorerParams):
        """Initialize the client.

        Args:
            params (FastlyLogExplorerParams): The validated instance parameters.
        """
        super().__init__(
            base_url=str(params.url),
            verify=params.verify,
            proxy=params.proxy,
            headers={"Accept": "application/json"},
            auth_handler=APIKeyAuthHandler(key=params.api_token.get_secret_value(), header_name=AUTH_HEADER_NAME),
            client_name="FastlyLogExplorerClient",
            diagnostic_mode=is_debug_mode(),
        )

    def get_log_records(
        self, service_id: str, start: str, end: str, limit: int, next_cursor: str | None = None
    ) -> dict[str, Any]:
        """Retrieve one page of log records from the window [start, end).

        Args:
            service_id (str): The ID of the Fastly service whose records are returned.
            start (str): The inclusive start time, in RFC3339 format.
            end (str): The exclusive end time, in RFC3339 format.
            limit (int): The maximum number of rows to return.
            next_cursor (str | None): The cursor of the next page. Must be sent with the same other parameters.

        Returns:
            dict[str, Any]: The raw API response.
        """
        params = assign_params(service_id=service_id, start=start, end=end, limit=limit, next_cursor=next_cursor)
        return self.get(API_PATH, params=params, resp_type="json")


# endregion

# region Collecting records


def parse_records_page(response: dict[str, Any]) -> tuple[list[dict[str, Any]], str | None]:
    """Extract the records and the next cursor from a raw API response.

    Args:
        response (dict[str, Any]): The raw API response.

    Returns:
        tuple[list[dict[str, Any]], str | None]: The records of the page and the cursor of the next page, if any.

    Raises:
        DemistoException: If the response does not have the expected shape.
    """
    records = response.get(RECORDS_KEY) if isinstance(response, dict) else None
    if not isinstance(records, list):
        raise DemistoException(
            f"Unexpected response from the Fastly Log Explorer API: expected a list under '{RECORDS_KEY}', "
            f"got {type(records).__name__}."
        )
    return [record for record in records if isinstance(record, dict)], response.get(NEXT_CURSOR_KEY) or None


def collect_log_records(
    client: FastlyLogExplorerClient,
    service_id: str,
    start: str,
    end: str,
    page_size: int,
    max_pages: int,
    next_cursor: str | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """Collect pages of records from the window [start, end), up to `max_pages` calls.

    Args:
        client (FastlyLogExplorerClient): The client to use.
        service_id (str): The ID of the Fastly service.
        start (str): The inclusive start time, in RFC3339 format.
        end (str): The exclusive end time, in RFC3339 format.
        page_size (int): The number of rows requested per call.
        max_pages (int): The maximum number of calls.
        next_cursor (str | None): The cursor to resume from, if the window was started in an earlier run.

    Returns:
        tuple[list[dict[str, Any]], str | None]: The collected records and the cursor to resume from. The cursor is None
            when the window has no more pages.
    """
    records: list[dict[str, Any]] = []
    cursor = next_cursor
    for page_number in range(1, max_pages + 1):
        try:
            demisto.debug(f"[Pagination Loop] Requesting page {page_number} of at most {max_pages}, with cursor={bool(cursor)}.")
            response = client.get_log_records(service_id, start, end, page_size, cursor)
            page_records, cursor = parse_records_page(response)
        except ContentClientAuthenticationError:
            raise
        except Exception:
            if page_number == 1:
                raise
            # Keep the pages already collected. The cursor still points after the last successful page.
            demisto.error(
                f"[Pagination Loop] Page {page_number} failed, keeping {len(records)} records. {traceback.format_exc()}"
            )
            break
        records.extend(page_records)
        if not page_records:
            cursor = None
        if not cursor:
            break
    demisto.debug(f"[Pagination Loop] Collected {len(records)} records, more pages in the window: {bool(cursor)}.")
    return records, cursor


def format_as_events(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Format the raw records as XSIAM events, keeping every original field.

    Args:
        records (list[dict[str, Any]]): The raw records from the API.

    Returns:
        list[dict[str, Any]]: The events, each with `_time` and `source_log_type`. A record without a valid timestamp is skipped.
    """
    events: list[dict[str, Any]] = []
    skipped = 0
    for record in records:
        try:
            event_time = parse_utc_datetime(str(record.get(TIMESTAMP_FIELD)))
        except (ValueError, TypeError, AttributeError):
            skipped += 1
            continue
        event = record.copy()
        event[TIME_KEY] = format_rfc3339(event_time)
        event[SOURCE_LOG_TYPE_KEY] = SOURCE_LOG_TYPE
        events.append(event)
    if skipped:
        demisto.debug(f"[Fetch] Skipped {skipped} records without a valid '{TIMESTAMP_FIELD}'.")
    return events


def send_events(events: list[dict[str, Any]]) -> None:
    """Send the events to XSIAM.

    Args:
        events (list[dict[str, Any]]): The events to send.
    """
    demisto.debug(f"[Fetch] Sending {len(events)} events to XSIAM.")
    send_events_to_xsiam(events=events, vendor=VENDOR, product=PRODUCT, client_class=ContentClient)


# endregion

# region fetch-events


class FastlyLogExplorerLastRun(ContentBaseModel):
    """The state kept between fetch runs.

    A window [window_start, window_end) is fetched completely before the next one starts. While `next_cursor` is set, the
    window is still in progress and the next run resumes it with the same parameters.
    """

    window_start: str | None = None
    window_end: str | None = None
    next_cursor: str | None = None

    def set(self) -> None:
        """Save the state for the next fetch-events run."""
        last_run = json.loads(self.json(by_alias=True))  # Make sure the state is JSON serializable.
        demisto.debug(f"[Fetch] Setting last run: {last_run}.")
        demisto.setLastRun(last_run)


def fetch_events(
    client: FastlyLogExplorerClient,
    params: FastlyLogExplorerParams,
    last_run: FastlyLogExplorerLastRun,
    should_push: bool = True,
) -> FastlyLogExplorerLastRun:
    """Collect the next records and send them to XSIAM.

    Args:
        client (FastlyLogExplorerClient): The client to use.
        params (FastlyLogExplorerParams): The validated instance parameters.
        last_run (FastlyLogExplorerLastRun): The state from the previous run.
        should_push (bool): Whether to send the events to XSIAM.

    Returns:
        FastlyLogExplorerLastRun: The state for the next run.
    """
    max_fetch = params.max_fetch
    max_pages = math.ceil(max_fetch / PAGE_SIZE)
    if last_run.next_cursor and last_run.window_start and last_run.window_end:
        window_start, window_end, cursor = last_run.window_start, last_run.window_end, last_run.next_cursor
    else:
        now = get_now()
        # The first fetch starts one minute ago. Later windows start where the previous window ended.
        window_start = last_run.window_end or format_rfc3339(now - timedelta(minutes=FIRST_FETCH_LOOKBACK_MINUTES))
        window_end = format_rfc3339(now)
        cursor = None
    demisto.debug(f"[Fetch] Starting with {window_start=}, {window_end=}, {max_fetch=}, resuming={bool(cursor)}.")

    if window_start >= window_end:
        demisto.debug("[Fetch] The window is empty. Keeping the last run.")
        return last_run

    records, next_cursor = collect_log_records(
        client, params.service_id, window_start, window_end, PAGE_SIZE, max_pages, next_cursor=cursor
    )
    events = format_as_events(records)
    if should_push and events:
        send_events(events)
    demisto.info(f"[Fetch] Fetched {len(events)} events from the window {window_start} to {window_end}.")
    return FastlyLogExplorerLastRun(window_start=window_start, window_end=window_end, next_cursor=next_cursor)


# endregion

# region test-module


def test_module(client: FastlyLogExplorerClient, params: FastlyLogExplorerParams) -> str:
    """Test the connection, the credentials and the service ID with one real request.

    Args:
        client (FastlyLogExplorerClient): The client to use.
        params (FastlyLogExplorerParams): The validated instance parameters.

    Returns:
        str: "ok" if the test passed, or a message that names the parameter to check.
    """
    try:
        demisto.debug("[Test Module] Testing the API connection.")
        fetch_events(client, params, FastlyLogExplorerLastRun(), should_push=False)
    except ContentClientAuthenticationError as e:
        demisto.error(f"[Test Module] Authentication failed. {e}. {traceback.format_exc()}")
        return "Authorization Error: make sure the API Token is correctly set and has at least Engineer permissions."
    demisto.debug("[Test Module] All tests passed.")
    return "ok"


# endregion

# region fastly-log-explorer-get-events


class FastlyLogExplorerGetEventsArgs(ContentBaseModel):
    """The arguments of the fastly-log-explorer-get-events command."""

    start_time: str = DEFAULT_GET_EVENTS_START_TIME
    end_time: str = DEFAULT_GET_EVENTS_END_TIME
    limit: int = DEFAULT_GET_EVENTS_LIMIT
    should_push_events: bool = False

    @validator("start_time", "end_time", allow_reuse=True)
    @classmethod
    def validate_time(cls, v):  # pylint: disable=no-self-argument
        """Convert the time to an RFC3339 UTC string. Raises ValueError for an invalid time."""
        return format_rfc3339(parse_utc_datetime(v))

    @validator("limit", allow_reuse=True)
    @classmethod
    def validate_limit(cls, v):  # pylint: disable=no-self-argument
        """Make sure the limit is a positive number."""
        if v <= 0:
            raise ValueError(f"The limit must be a positive number, got {v}.")
        return v

    @validator("should_push_events", allow_reuse=True)
    @classmethod
    def validate_should_push_events(cls, v):  # pylint: disable=no-self-argument
        """Make sure pushing events is only requested on a tenant that can receive them."""
        should_push_events = argToBoolean(v)
        if should_push_events and not (is_xsiam() or is_platform()):
            raise ValueError("'should_push_events' is not supported on this tenant.")
        return should_push_events


def get_events_command(
    client: FastlyLogExplorerClient, params: FastlyLogExplorerParams, args: FastlyLogExplorerGetEventsArgs
) -> CommandResults:
    """Retrieve events on demand, for development and debugging. This command never changes the fetch state.

    Args:
        client (FastlyLogExplorerClient): The client to use.
        params (FastlyLogExplorerParams): The validated instance parameters.
        args (FastlyLogExplorerGetEventsArgs): The validated command arguments.

    Returns:
        CommandResults: The retrieved events as a table.
    """
    if args.start_time >= args.end_time:
        raise DemistoException(f"The start_time ({args.start_time}) must be before the end_time ({args.end_time}).")
    page_size = min(args.limit, PAGE_SIZE)
    records, _ = collect_log_records(
        client,
        params.service_id,
        args.start_time,
        args.end_time,
        page_size,
        max_pages=math.ceil(args.limit / page_size),
    )
    events = format_as_events(records[: args.limit])
    if args.should_push_events and events:
        send_events(events)
    return CommandResults(readable_output=tableToMarkdown("Fastly Log Explorer Events", events))


# endregion

# region Main


class FastlyLogExplorerExecutionConfig(BaseExecutionConfig):
    """The command, validated parameters, validated arguments and fetch state of the current execution."""

    def __init__(self):
        super().__init__()
        # `BaseExecutionConfig` loads the last run only for the commands in `FETCH_COMMANDS`, which has no `fetch-events`.
        # Without this, every fetch-events run would start from scratch.
        if self._raw_command == "fetch-events":
            self._raw_last_run = demisto.getLastRun()

    @property
    def params(self) -> FastlyLogExplorerParams:
        """The validated instance parameters."""
        return FastlyLogExplorerParams(**self._raw_params)

    @property
    def get_events_args(self) -> FastlyLogExplorerGetEventsArgs:
        """The validated arguments of the fastly-log-explorer-get-events command."""
        return FastlyLogExplorerGetEventsArgs(**self._raw_args)

    @property
    def last_run(self) -> FastlyLogExplorerLastRun:
        """The state from the previous fetch-events run."""
        return FastlyLogExplorerLastRun(**self._raw_last_run)


def main() -> None:  # pragma: no cover
    """Validate the parameters and arguments, then run the command."""
    execution = FastlyLogExplorerExecutionConfig()
    command = execution.command
    demisto.debug(f"[Main] Starting to execute {command=}.")
    try:
        params = execution.params
        client = FastlyLogExplorerClient(params)

        match command:
            case "test-module":
                return_results(test_module(client, params))

            case "fetch-events":
                next_run = fetch_events(client, params, execution.last_run)
                next_run.set()

            case "fastly-log-explorer-get-events":
                return_results(get_events_command(client, params, execution.get_events_args))

            case _:
                raise NotImplementedError(f"Command {command} is not implemented")

    except Exception as e:
        demisto.error(f"[Main] Failed to execute {command=}: {str(e)}. {traceback.format_exc()}")
        return_error(f"Failed to execute {command} command.\nError:\n{str(e)}", error=e)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()

# endregion
