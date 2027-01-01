"""Fastly Log Explorer event collector for Cortex XSIAM.

Collects sampled request log records from the Fastly Log Explorer API
(`GET /observability/log-explorer`) and sends them to Cortex XSIAM.

Each fetch queries the half-open time window [start, end) for one Fastly service. The next fetch starts
where the previous one ended, so no window is queried twice and no record is collected twice. Pages of a
window are read with the `next_cursor` that the API returns. If the per-fetch call budget ends before the
last page, the cursor and the window are saved in the last run and the next fetch resumes from them.
"""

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

TIME_FIELD = "timestamp"  # The record field that maps to `_time`
TIME_KEY = "_time"
SOURCE_LOG_TYPE_KEY = "source_log_type"
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"  # RFC3339 UTC, used for the `start` and `end` query params and for `_time`

API_KEY_HEADER = "Fastly-Key"  # The vendor documents this casing
LOG_EXPLORER_ENDPOINT = "/observability/log-explorer"

PAGE_SIZE = 100  # The API maximum for `limit`; every request asks for this many rows
DEFAULT_MAX_FETCH = 1000  # Same as the `defaultvalue` of `max_events_fetch` in the YML
MAX_FETCH_LIMIT = 1000  # The highest "maximum events per fetch" a user may set: 10 calls x PAGE_SIZE
FIRST_FETCH_LOOKBACK_MINUTES = 1  # With no saved state, collect from one minute ago. Never fetch unbounded history

# ASSUMPTION (unverified): the design does not document the response container. The records are assumed to be in
# the top-level `data` list and the next cursor in the top-level `next_cursor` field. Confirm both against a live
# response before relying on this collector.
RECORDS_KEY = "data"
NEXT_CURSOR_KEY = "next_cursor"

# endregion

# region Helpers


def get_now() -> datetime:
    """Get the current UTC time. The single place that reads the clock, so tests can mock it.

    Returns:
        datetime: The current time, timezone-aware (UTC).
    """
    return datetime.now(tz=UTC)


def format_time(value: datetime) -> str:
    """Format a datetime as an RFC3339 UTC string without fractional seconds.

    Args:
        value (datetime): The time to format.

    Returns:
        str: The formatted time, for example `2026-09-14T12:37:00Z`.
    """
    return value.astimezone(UTC).strftime(TIME_FORMAT)


def can_send_events() -> bool:
    """Check whether the current tenant accepts events.

    Returns:
        bool: True on Cortex XSIAM and Cortex Platform tenants.
    """
    return is_xsiam() or is_platform()


# endregion

# region Parameters


class Credentials(ContentBaseModel):
    """The `credentials` parameter."""

    # The username is omitted because `hiddenusername: true` in the YML
    password: SecretStr


class FastlyLogExplorerParams(BaseParams):
    """Validated integration parameters. `proxy` and `insecure` come from `BaseParams`."""

    url: AnyUrl
    credentials: Credentials
    service_id: str = Field(..., min_length=1)
    max_events_fetch: int = DEFAULT_MAX_FETCH

    @validator("url", allow_reuse=True)
    @classmethod
    def clean_url(cls, v):  # pylint: disable=no-self-argument
        """Remove the trailing slash from the Server URL."""
        return str(v).rstrip("/")

    @validator("max_events_fetch", pre=True, allow_reuse=True)
    @classmethod
    def validate_max_events_fetch(cls, v):  # pylint: disable=no-self-argument
        """Use the default for an empty value and reject a value that is not a positive number."""
        if v is None or v == "":
            return DEFAULT_MAX_FETCH
        number = arg_to_number(v)
        if number is None or number < 1:
            raise ValueError(f"must be a positive number, got '{v}'")
        return number

    @property
    def max_fetch(self) -> int:
        """The maximum events per fetch, capped at `MAX_FETCH_LIMIT`."""
        if self.max_events_fetch > MAX_FETCH_LIMIT:
            demisto.debug(f"[Config] Lowered configured max_events_fetch={self.max_events_fetch} to {MAX_FETCH_LIMIT}.")
            return MAX_FETCH_LIMIT
        return self.max_events_fetch


# endregion

# region Client


class FastlyLogExplorerClient(ContentClient):
    """Client for the Fastly Log Explorer API. Contains only API calls and returns raw responses."""

    def __init__(self, params: FastlyLogExplorerParams) -> None:
        """Create the client.

        Args:
            params (FastlyLogExplorerParams): The validated integration parameters.
        """
        super().__init__(
            base_url=str(params.url),
            verify=params.verify,
            proxy=params.proxy,
            headers={"Accept": "application/json"},
            auth_handler=APIKeyAuthHandler(key=params.credentials.password.get_secret_value(), header_name=API_KEY_HEADER),
            retry_policy=RetryPolicy(max_attempts=3, initial_delay=1.0, multiplier=2.0, max_delay=60.0, jitter=0.2),
            client_name="FastlyLogExplorer",
            diagnostic_mode=is_debug_mode(),  # On only when the command runs with `debug-mode=true`
        )

    def get_log_records(
        self,
        service_id: str,
        start: str,
        end: str,
        limit: int,
        next_cursor: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve one page of log records from the window [start, end).

        Args:
            service_id (str): The ID of the Fastly service.
            start (str): The inclusive start of the window, RFC3339.
            end (str): The exclusive end of the window, RFC3339.
            limit (int): The maximum number of rows in the page.
            next_cursor (str | None): The cursor of the page to return. The other arguments must be the same as in
                the request that returned the cursor.

        Returns:
            dict[str, Any]: The raw API response.
        """
        query = assign_params(service_id=service_id, start=start, end=end, limit=limit, next_cursor=next_cursor)
        return self._http_request("GET", url_suffix=LOG_EXPLORER_ENDPOINT, params=query, resp_type="json")


# endregion

# region Last run


class FastlyLogExplorerLastRun(ContentBaseModel):
    """The state saved between fetches."""

    # The start of the next window to query (the end of the last completed window).
    # While a window is only partly read, it is the start of that window.
    last_fetch_time: str | None = None
    # The end of the window that is only partly read. Set together with `next_token`.
    window_end: str | None = None
    # The cursor of the next page of the partly read window.
    next_token: str | None = None

    def set(self) -> None:
        """Save the state for the next fetch."""
        last_run = self.dict(by_alias=True)
        demisto.debug(f"[Last Run] Setting {last_run=}.")
        demisto.setLastRun(last_run)


# endregion

# region Fetch


def parse_page(response: dict[str, Any]) -> tuple[list[dict[str, Any]], str | None]:
    """Read the records and the next cursor from one API response.

    Args:
        response (dict[str, Any]): The raw API response.

    Returns:
        tuple[list[dict[str, Any]], str | None]: The records of the page, and the cursor of the next page
            (None when there is no next page).
    """
    records = response.get(RECORDS_KEY) or []
    next_cursor = response.get(NEXT_CURSOR_KEY) or None
    return records, next_cursor


def collect_records(
    client: FastlyLogExplorerClient,
    service_id: str,
    start: str,
    end: str,
    page_limit: int,
    max_calls: int,
    next_cursor: str | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """Read pages of the window [start, end) until the last page or until the call budget ends.

    Args:
        client (FastlyLogExplorerClient): The client.
        service_id (str): The ID of the Fastly service.
        start (str): The inclusive start of the window, RFC3339.
        end (str): The exclusive end of the window, RFC3339.
        page_limit (int): The number of rows to request in every call. The same value is used for every page, as
            the API requires the same parameters with a cursor.
        max_calls (int): The maximum number of API calls.
        next_cursor (str | None): The cursor to resume from.

    Returns:
        tuple[list[dict[str, Any]], str | None]: All records read, and the cursor of the next unread page
            (None when the window was read to its end).
    """
    records: list[dict[str, Any]] = []
    cursor = next_cursor
    for call_number in range(1, max_calls + 1):
        demisto.debug(f"[Pagination Loop] Call {call_number} of at most {max_calls}, has_cursor={bool(cursor)}.")
        response = client.get_log_records(service_id, start, end, page_limit, cursor)
        page_records, cursor = parse_page(response)
        records.extend(page_records)
        if not page_records:
            cursor = None  # An empty page ends the window
            break
        if not cursor:
            break
    demisto.debug(f"[Pagination Loop] Read {len(records)} records, more_pages={bool(cursor)}.")
    return records, cursor


def format_as_events(records: list[dict[str, Any]], fetch_time: str) -> list[dict[str, Any]]:
    """Add the XSIAM fields to the records. All original fields are kept.

    Args:
        records (list[dict[str, Any]]): The raw log records.
        fetch_time (str): The time to use as `_time` for a record that has no usable `timestamp`.

    Returns:
        list[dict[str, Any]]: The events.
    """
    events: list[dict[str, Any]] = []
    for record in records:
        event = record.copy()
        event_time = None
        if raw_time := record.get(TIME_FIELD):
            try:
                event_time = arg_to_datetime(raw_time)
            except ValueError:
                demisto.debug(traceback.format_exc())
        if event_time:
            event[TIME_KEY] = format_time(event_time)
        else:
            demisto.debug(f"[Fetch] A record has no usable '{TIME_FIELD}'. Using the fetch time as '{TIME_KEY}'.")
            event[TIME_KEY] = fetch_time
        event[SOURCE_LOG_TYPE_KEY] = SOURCE_LOG_TYPE
        events.append(event)
    return events


def send_events(events: list[dict[str, Any]]) -> None:
    """Send the events to Cortex XSIAM.

    Args:
        events (list[dict[str, Any]]): The events to send.
    """
    demisto.debug(f"[Fetch] Sending {len(events)} events to Cortex XSIAM.")
    send_events_to_xsiam(events=events, vendor=VENDOR, product=PRODUCT, client_class=ContentClient)


def fetch_events_command(
    client: FastlyLogExplorerClient,
    service_id: str,
    last_run: FastlyLogExplorerLastRun,
    max_fetch: int,
    should_push: bool = True,
) -> FastlyLogExplorerLastRun:
    """Run one fetch cycle: read the next window, send its events and return the state to save.

    The state is returned, not saved, so a failure before this point leaves the last run unchanged and the same
    window is read again on the next fetch.

    Args:
        client (FastlyLogExplorerClient): The client.
        service_id (str): The ID of the Fastly service.
        last_run (FastlyLogExplorerLastRun): The state saved by the previous fetch.
        max_fetch (int): The maximum number of events per fetch.
        should_push (bool): Whether to send the events to Cortex XSIAM. False in `test-module`.

    Returns:
        FastlyLogExplorerLastRun: The state for the next fetch.
    """
    now = get_now()
    fetch_time = format_time(now)
    resume_window = bool(last_run.next_token and last_run.last_fetch_time and last_run.window_end)

    if resume_window:
        start = str(last_run.last_fetch_time)
        end = str(last_run.window_end)
        next_cursor = last_run.next_token
    else:
        start = last_run.last_fetch_time or format_time(now - timedelta(minutes=FIRST_FETCH_LOOKBACK_MINUTES))
        end = fetch_time
        next_cursor = None

    demisto.debug(f"[Fetch] Start: {start=}, {end=}, {max_fetch=}, {resume_window=}.")
    if start >= end:
        demisto.debug("[Fetch] The window is empty. Keeping the last run.")
        return last_run

    page_limit = min(PAGE_SIZE, max_fetch)
    max_calls = max(1, max_fetch // page_limit)  # Whole pages only, so a page is never cut and its records never lost
    records, next_cursor = collect_records(client, service_id, start, end, page_limit, max_calls, next_cursor)

    events = format_as_events(records, fetch_time)
    if should_push and events:
        send_events(events)

    if next_cursor:
        next_run = FastlyLogExplorerLastRun(last_fetch_time=start, window_end=end, next_token=next_cursor)
    else:
        next_run = FastlyLogExplorerLastRun(last_fetch_time=end)
    demisto.info(f"[Fetch] Fetched {len(events)} events. Next last run: {next_run.dict(by_alias=True)}.")
    return next_run


# endregion

# region test-module


def test_module(client: FastlyLogExplorerClient, params: FastlyLogExplorerParams) -> str:
    """Test the connection, the credentials and the Service ID with a one-record fetch that sends nothing.

    Args:
        client (FastlyLogExplorerClient): The client.
        params (FastlyLogExplorerParams): The validated integration parameters.

    Returns:
        str: 'ok' on success, or a message that names what to check.
    """
    try:
        demisto.debug("[Test Module] Testing API connectivity with a one-record fetch.")
        fetch_events_command(
            client,
            service_id=params.service_id,
            last_run=FastlyLogExplorerLastRun(),
            max_fetch=1,
            should_push=False,
        )
    except ContentClientAuthenticationError as e:
        demisto.error(f"[Test Module] Authentication failed. {e}")
        return (
            "AuthenticationError: make sure the API Token is correct, that it has at least Engineer permissions, "
            "and that it has access to the Service ID."
        )
    demisto.debug("[Test Module] Passed.")
    return "ok"


# endregion

# region fastly-log-explorer-get-events


class FastlyLogExplorerGetEventsArgs(ContentBaseModel):
    """Arguments of the fastly-log-explorer-get-events command."""

    start_time: str | None = None
    end_time: str | None = None
    limit: int = 10
    should_push_events: bool = False

    @validator("start_time", "end_time", allow_reuse=True)
    @classmethod
    def validate_time(cls, v):  # pylint: disable=no-self-argument
        """Convert a relative or ISO 8601 time to an RFC3339 UTC string."""
        if not v:
            return None
        parsed = arg_to_datetime(v)  # Raises ValueError for an invalid value
        if not parsed:
            raise ValueError(f"'{v}' is not a valid time")
        return format_time(parsed)

    @validator("limit", allow_reuse=True)
    @classmethod
    def validate_limit(cls, v):  # pylint: disable=no-self-argument
        """Reject a limit that is not positive."""
        if v < 1:
            raise ValueError(f"must be a positive number, got {v}")
        return v

    @validator("should_push_events", allow_reuse=True)
    @classmethod
    def validate_should_push_events(cls, v):  # pylint: disable=no-self-argument
        """Allow pushing only on a tenant that accepts events."""
        should_push_events = argToBoolean(v)
        if should_push_events and not can_send_events():
            raise ValueError("'should_push_events' is not supported on this tenant.")
        return should_push_events


def get_events_command(
    client: FastlyLogExplorerClient,
    service_id: str,
    args: FastlyLogExplorerGetEventsArgs,
) -> CommandResults:
    """Run fastly-log-explorer-get-events: read events for a time window, for development and debugging.

    It never changes the last run. Without `start_time` and `end_time`, the window is the last minute.

    Args:
        client (FastlyLogExplorerClient): The client.
        service_id (str): The ID of the Fastly service.
        args (FastlyLogExplorerGetEventsArgs): The validated command arguments.

    Returns:
        CommandResults: The collected events as a table.
    """
    now = get_now()
    fetch_time = format_time(now)
    end = args.end_time or fetch_time
    start = args.start_time or format_time(now - timedelta(minutes=FIRST_FETCH_LOOKBACK_MINUTES))
    if start >= end:
        raise DemistoException(f"Invalid time window: start_time ({start}) must be before end_time ({end}).")

    demisto.debug(f"[Get Events] Getting events with {start=}, {end=}, limit={args.limit}.")
    page_limit = min(PAGE_SIZE, args.limit)
    max_calls = math.ceil(args.limit / page_limit)
    records, _ = collect_records(client, service_id, start, end, page_limit, max_calls)
    events = format_as_events(records[: args.limit], fetch_time)

    if args.should_push_events and events:
        send_events(events)

    return CommandResults(
        readable_output=tableToMarkdown("Fastly Log Explorer Events", events),
        raw_response=records[: args.limit],
    )


# endregion

# region ExecutionConfig


class FastlyLogExplorerExecutionConfig(BaseExecutionConfig):
    """The single entry point that holds the command, the parameters, the arguments and the last run."""

    def __init__(self) -> None:
        super().__init__()
        # `FETCH_COMMANDS` in CommonServerPython does not include `fetch-events`, so the base class does not load
        # the last run for it. Load it here, or every fetch would start from scratch.
        if self._raw_command == "fetch-events":
            self._raw_last_run = demisto.getLastRun()

    @property
    def params(self) -> FastlyLogExplorerParams:
        """Get the validated integration parameters."""
        return FastlyLogExplorerParams(**self._raw_params)

    @property
    def get_events_args(self) -> FastlyLogExplorerGetEventsArgs:
        """Get the validated arguments of the fastly-log-explorer-get-events command."""
        return FastlyLogExplorerGetEventsArgs(**self._raw_args)

    @property
    def last_run(self) -> FastlyLogExplorerLastRun:
        """Get the state saved by the previous fetch."""
        return FastlyLogExplorerLastRun(**self._raw_last_run)


# endregion

# region Main


def main() -> None:  # pragma: no cover
    """Validate the parameters and the arguments, then run the command."""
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
                next_run = fetch_events_command(client, params.service_id, execution.last_run, params.max_fetch)
                next_run.set()  # Only after the events were sent
                demisto.debug("[Main] fetch-events completed.")

            case "fastly-log-explorer-get-events":
                return_results(get_events_command(client, params.service_id, execution.get_events_args))

            case _:
                raise NotImplementedError(f"Command {command} is not implemented")

    except Exception as e:
        demisto.error(f"[Main] Failed to execute {command=}: {str(e)}. {traceback.format_exc()}")
        return_error(f"Failed to execute {command} command.\nError:\n{str(e)}", error=e)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()

# endregion
