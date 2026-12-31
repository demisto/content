import hashlib
import json
import math
import traceback
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import AnyUrl, Field, SecretStr, validator  # pylint: disable=no-name-in-module

import demistomock as demisto

from CommonServerPython import *
from CommonServerUserPython import *

from ContentClientApiModule import *
from BaseContentApiModule import *

# region Constants

VENDOR = "fastly"
PRODUCT = "log_explorer"
SOURCE_LOG_TYPE = "log_explorer"
CONTEXT_OUTPUT_PREFIX = "FastlyLogExplorer.Event"

LOG_EXPLORER_PATH = "/observability/log-explorer"
AUTH_HEADER_NAME = "Fastly-Key"
PAGE_SIZE = 100  # The API maximum for a single call (the design: "page size max = 100")
DEFAULT_MAX_FETCH = 1000  # Must equal the `defaultvalue` of `max_events_fetch` in the YAML
MAX_FETCH_LIMIT = 1000  # The cap the design sets for the maximum number of events per fetch (10 calls of 100 events)
DEFAULT_GET_EVENTS_LIMIT = 50  # Must equal the `defaultValue` of `limit` in the YAML
FIRST_FETCH_LOOKBACK_MINUTES = 1  # Event collectors start from "now minus 1 minute" when there is no saved state

TIME_KEY = "_time"
SOURCE_LOG_TYPE_KEY = "source_log_type"
RECORD_TIME_FIELD = "timestamp"
REQUEST_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"  # RFC 3339 in UTC, the format the API expects

# UNCONFIRMED: neither the design nor the public API reference documents the response container.
# These paths are an accepted untested assumption (see `## Assumptions` in the run notes) and must be
# confirmed against a live response. They are used only by `extract_records` and `extract_next_cursor`.
RECORDS_KEY = "data"
CURSOR_KEY = "next_cursor"
CURSOR_PARENT_KEY = "meta"

# endregion

# region Parameters and arguments


class Credentials(ContentBaseModel):
    """Credentials model for the API token."""

    # The username field is omitted because `hiddenusername: true` in the YAML.
    password: SecretStr


class FastlyLogExplorerParams(BaseParams):
    """Validated integration parameters (`proxy` and `insecure` come from `BaseParams`)."""

    url: AnyUrl
    credentials: Credentials
    service_id: str
    max_events_fetch: int = Field(default=DEFAULT_MAX_FETCH, ge=1)

    @validator("url", allow_reuse=True)
    @classmethod
    def clean_url(cls, value: Any) -> str:  # pylint: disable=no-self-argument
        """Remove the trailing forward slash from the 'Server URL' parameter."""
        return str(value).rstrip("/")

    @validator("max_events_fetch", pre=True, allow_reuse=True)
    @classmethod
    def default_empty_max_fetch(cls, value: Any) -> Any:  # pylint: disable=no-self-argument
        """Use the default when the 'maximum number of events per fetch' parameter is left empty."""
        return DEFAULT_MAX_FETCH if value in (None, "") else value

    @property
    def api_token(self) -> str:
        """The Fastly API token."""
        return self.credentials.password.get_secret_value()

    @property
    def max_fetch(self) -> int:
        """The maximum number of events per fetch, capped at `MAX_FETCH_LIMIT`."""
        if self.max_events_fetch > MAX_FETCH_LIMIT:
            demisto.debug(f"[Config] Lowered configured max_fetch={self.max_events_fetch} to {MAX_FETCH_LIMIT}.")
            return MAX_FETCH_LIMIT
        return self.max_events_fetch


class GetEventsArgs(ContentBaseModel):
    """Arguments of the fastly-log-explorer-get-events command."""

    start_time: datetime
    end_time: datetime
    limit: int = Field(default=DEFAULT_GET_EVENTS_LIMIT, ge=1)
    should_push_events: bool = False

    @validator("start_time", "end_time", pre=True, allow_reuse=True)
    @classmethod
    def parse_time(cls, value: Any) -> datetime:  # pylint: disable=no-self-argument
        """Parse a time argument (ISO 8601 or relative) to a timezone-aware UTC datetime."""
        parsed = arg_to_datetime(value)
        if parsed is None:
            raise ValueError(f"'{value}' is not a valid time. Use RFC 3339, for example 2026-09-14T12:37:00Z.")
        return to_utc(parsed)

    @validator("should_push_events", pre=True, allow_reuse=True)
    @classmethod
    def parse_should_push_events(cls, value: Any) -> bool:  # pylint: disable=no-self-argument
        """Parse the boolean argument and reject pushing on a tenant that cannot receive events."""
        should_push = argToBoolean(value) if value not in (None, "") else False
        if should_push and not can_send_events():
            raise ValueError("'should_push_events' is not supported on this tenant.")
        return should_push


class FastlyLogExplorerLastRun(ContentBaseModel):
    """State saved between fetch-events runs.

    `last_end` is the exclusive end of the last window that was fully collected. While a window is only
    partly collected (the per-fetch call budget ran out), `window_start`, `window_end` and `next_cursor`
    hold the point to resume from, and `last_end` is not advanced.
    """

    last_end: str | None = None
    window_start: str | None = None
    window_end: str | None = None
    next_cursor: str | None = None

    def set(self) -> None:
        """Save the state for the next fetch-events run."""
        last_run = self.dict(by_alias=True)
        demisto.debug(f"[Fetch] Setting {last_run=}.")
        demisto.setLastRun(last_run)


class FastlyLogExplorerExecutionConfig(BaseExecutionConfig):
    """Centralized entry point holding the command, params, args and last run."""

    def __init__(self) -> None:
        super().__init__()
        # `BaseExecutionConfig` loads the last run only for `FETCH_COMMANDS`, which does not include
        # "fetch-events", so it is loaded here for the events fetch.
        if self._raw_command == "fetch-events":
            self._raw_last_run = demisto.getLastRun()

    @property
    def params(self) -> FastlyLogExplorerParams:
        """Get the validated integration parameters."""
        return FastlyLogExplorerParams(**self._raw_params)

    @property
    def get_events_args(self) -> GetEventsArgs:
        """Get the validated arguments of the get-events command."""
        return GetEventsArgs(**self._raw_args)

    @property
    def last_run(self) -> FastlyLogExplorerLastRun:
        """Get the validated state of the previous fetch-events run."""
        return FastlyLogExplorerLastRun(**self._raw_last_run)


# endregion

# region Date helpers


def get_now() -> datetime:
    """Return the current time in UTC (a single wrapper so that tests can freeze it)."""
    return datetime.now(tz=UTC)


def to_utc(value: datetime) -> datetime:
    """Convert a datetime to timezone-aware UTC (a naive datetime is treated as UTC)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def format_request_time(value: datetime) -> str:
    """Format a datetime as the RFC 3339 UTC string the API expects."""
    return to_utc(value).strftime(REQUEST_TIME_FORMAT)


def parse_state_time(value: str) -> datetime:
    """Parse a time saved in the last run to a timezone-aware UTC datetime."""
    try:
        parsed = arg_to_datetime(value)
    except ValueError as error:
        raise DemistoException(f"[Date Helper] Could not parse the saved time '{value}'.") from error
    if parsed is None:
        raise DemistoException(f"[Date Helper] Could not parse the saved time '{value}'.")
    return to_utc(parsed)


# endregion

# region Client


class FastlyLogExplorerClient(ContentClient):
    """Client for the Fastly Log Explorer API."""

    def __init__(self, params: FastlyLogExplorerParams) -> None:
        super().__init__(
            base_url=str(params.url),
            verify=params.verify,
            proxy=params.proxy,
            auth_handler=APIKeyAuthHandler(key=params.api_token, header_name=AUTH_HEADER_NAME),
            headers={"Accept": "application/json"},
            retry_policy=RetryPolicy(
                max_attempts=3, initial_delay=1.0, multiplier=2.0, max_delay=60.0, jitter=0.2, respect_retry_after=True
            ),
            client_name="FastlyLogExplorerClient",
        )

    def get_log_records_page(
        self,
        service_id: str,
        start: datetime,
        end: datetime,
        limit: int,
        next_cursor: str | None = None,
    ) -> Any:
        """Retrieve one page of log records of the half-open window [start, end).

        Args:
            service_id (str): The ID of the Fastly service.
            start (datetime): The inclusive start time of the window.
            end (datetime): The exclusive end time of the window.
            limit (int): The maximum number of rows to return in the page.
            next_cursor (str | None): The cursor of the page to retrieve. A cursor query must repeat the
                parameters of the original query.

        Returns:
            Any: The raw API response.
        """
        query: dict[str, Any] = {
            "service_id": service_id,
            "start": format_request_time(start),
            "end": format_request_time(end),
            "limit": limit,
        }
        if next_cursor:
            query["next_cursor"] = next_cursor
        return self._http_request(method="GET", url_suffix=LOG_EXPLORER_PATH, params=query)


# endregion

# region Response parsing


def extract_records(response: Any) -> list[dict[str, Any]]:
    """Get the log records out of a raw API response (path unconfirmed, see `RECORDS_KEY`).

    Args:
        response (Any): The raw API response.

    Returns:
        list[dict[str, Any]]: The log records of the page.

    Raises:
        DemistoException: If the response does not have the expected shape.
    """
    records = response if isinstance(response, list) else response.get(RECORDS_KEY) if isinstance(response, dict) else None
    if not isinstance(records, list):
        raise DemistoException(
            f"Unexpected response from the Fastly Log Explorer API: expected a list of records under '{RECORDS_KEY}', "
            f"got {type(response).__name__}."
        )
    return [record for record in records if isinstance(record, dict)]


def extract_next_cursor(response: Any) -> str | None:
    """Get the cursor of the next page out of a raw API response (path unconfirmed, see `CURSOR_KEY`).

    Args:
        response (Any): The raw API response.

    Returns:
        str | None: The cursor of the next page, or None when there is no further page.
    """
    if not isinstance(response, dict):
        return None
    meta = response.get(CURSOR_PARENT_KEY)
    cursor = (meta.get(CURSOR_KEY) if isinstance(meta, dict) else None) or response.get(CURSOR_KEY)
    return str(cursor) if cursor else None


# endregion

# region Events


def normalize_events(records: list[dict[str, Any]], fallback_time: datetime) -> list[dict[str, Any]]:
    """Add the XSIAM mandatory fields to the raw records.

    Args:
        records (list[dict[str, Any]]): The raw log records.
        fallback_time (datetime): The `_time` to use for a record without a usable timestamp.

    Returns:
        list[dict[str, Any]]: The events, each with all the original fields plus `_time` and `source_log_type`.
    """
    events: list[dict[str, Any]] = []
    for record in records:
        event = record.copy()
        record_time: datetime | None = None
        if raw_time := record.get(RECORD_TIME_FIELD):
            try:
                record_time = arg_to_datetime(raw_time)
            except ValueError:
                record_time = None
        if record_time is None:
            demisto.debug(f"[Date Helper] A record has no usable '{RECORD_TIME_FIELD}'. Using the window end as its time.")
        event[TIME_KEY] = format_request_time(to_utc(record_time) if record_time else fallback_time)
        event[SOURCE_LOG_TYPE_KEY] = SOURCE_LOG_TYPE
        events.append(event)
    return events


def deduplicate_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Remove repeated events (the records have no unique ID, so each is identified by a hash of its fields).

    Args:
        events (list[dict[str, Any]]): The events of one fetch run.

    Returns:
        list[dict[str, Any]]: The events without repeats, in their original order.
    """
    seen_hashes: set[str] = set()
    unique_events: list[dict[str, Any]] = []
    for event in events:
        event_hash = hashlib.sha256(json.dumps(event, sort_keys=True, default=str).encode()).hexdigest()
        if event_hash in seen_hashes:
            continue
        seen_hashes.add(event_hash)
        unique_events.append(event)
    demisto.debug(f"[Dedup] Kept {len(unique_events)} of {len(events)} events.")
    return unique_events


def fetch_log_pages(
    client: FastlyLogExplorerClient,
    service_id: str,
    window_start: datetime,
    window_end: datetime,
    page_size: int,
    max_pages: int,
    next_cursor: str | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    """Page through the log records of a window, up to a fixed number of calls.

    Args:
        client (FastlyLogExplorerClient): The API client.
        service_id (str): The ID of the Fastly service.
        window_start (datetime): The inclusive start time of the window.
        window_end (datetime): The exclusive end time of the window.
        page_size (int): The number of rows to request per call.
        max_pages (int): The maximum number of calls to make.
        next_cursor (str | None): The cursor to resume from, if any.

    Returns:
        tuple[list[dict[str, Any]], str | None]: The raw records, and the cursor of the next page when the call
            budget ran out before the window was exhausted (None when the window is complete).
    """
    records: list[dict[str, Any]] = []
    for page_number in range(1, max_pages + 1):
        response = client.get_log_records_page(service_id, window_start, window_end, page_size, next_cursor)
        page_records = extract_records(response)
        next_cursor = extract_next_cursor(response)
        demisto.debug(
            f"[Pagination Loop] Page {page_number} of at most {max_pages}: {len(page_records)} records, "
            f"more pages: {bool(next_cursor)}."
        )
        records.extend(page_records)
        if not page_records or not next_cursor:
            return records, None
    return records, next_cursor


def fetch_events(
    client: FastlyLogExplorerClient,
    service_id: str,
    last_run: FastlyLogExplorerLastRun,
    max_fetch: int,
    should_push: bool = True,
) -> FastlyLogExplorerLastRun:
    """Collect the new log records, send them to XSIAM and return the state for the next run.

    Any exception propagates before anything is sent or saved, so a failed window is retried by the next run.

    Args:
        client (FastlyLogExplorerClient): The API client.
        service_id (str): The ID of the Fastly service.
        last_run (FastlyLogExplorerLastRun): The state of the previous run.
        max_fetch (int): The maximum number of events per fetch (it sets the number of calls, at 100 events each).
        should_push (bool): Whether to send the events to XSIAM.

    Returns:
        FastlyLogExplorerLastRun: The state for the next run.
    """
    next_cursor: str | None = None
    if last_run.next_cursor and last_run.window_start and last_run.window_end:
        window_start = parse_state_time(last_run.window_start)
        window_end = parse_state_time(last_run.window_end)
        next_cursor = last_run.next_cursor
    else:
        now = get_now().replace(microsecond=0)
        window_start = (
            parse_state_time(last_run.last_end) if last_run.last_end else now - timedelta(minutes=FIRST_FETCH_LOOKBACK_MINUTES)
        )
        window_end = now
    max_pages = math.ceil(max_fetch / PAGE_SIZE)
    demisto.debug(
        f"[Fetch] Starting with {window_start=}, {window_end=}, {max_fetch=}, {max_pages=}, resume={bool(next_cursor)}."
    )

    if window_start >= window_end:
        demisto.debug("[Fetch] The window is empty. Keeping the saved state.")
        return last_run

    records, next_cursor = fetch_log_pages(client, service_id, window_start, window_end, PAGE_SIZE, max_pages, next_cursor)
    events = deduplicate_events(normalize_events(records, fallback_time=window_end))
    if should_push and events:
        send_events_to_xsiam(events=events, vendor=VENDOR, product=PRODUCT, client_class=ContentClient)

    if next_cursor:
        next_run = FastlyLogExplorerLastRun(
            window_start=format_request_time(window_start),
            window_end=format_request_time(window_end),
            next_cursor=next_cursor,
        )
    else:
        next_run = FastlyLogExplorerLastRun(last_end=format_request_time(window_end))
    demisto.info(f"[Fetch] Fetched {len(events)} events. Next state: {next_run}.")
    return next_run


# endregion

# region fastly-log-explorer-get-events


def can_send_events() -> bool:
    """Whether the tenant can receive events (Cortex XSIAM or Cortex Platform)."""
    return bool(is_xsiam() or is_platform())


def get_events_command(client: FastlyLogExplorerClient, args: GetEventsArgs, params: FastlyLogExplorerParams) -> CommandResults:
    """Run the fastly-log-explorer-get-events command.

    It never reads or writes the last run, so it does not interfere with the automatic fetch.

    Args:
        client (FastlyLogExplorerClient): The API client.
        args (GetEventsArgs): The validated command arguments.
        params (FastlyLogExplorerParams): The validated integration parameters.

    Returns:
        CommandResults: The parsed events (the same ones that are sent to XSIAM).
    """
    page_size = min(args.limit, PAGE_SIZE)
    max_pages = math.ceil(args.limit / page_size)
    demisto.debug(f"[Fetch] get-events with start_time={args.start_time}, end_time={args.end_time}, limit={args.limit}.")
    records, _ = fetch_log_pages(client, params.service_id, args.start_time, args.end_time, page_size, max_pages)
    events = deduplicate_events(normalize_events(records, fallback_time=args.end_time))[: args.limit]

    if args.should_push_events and events:
        send_events_to_xsiam(events=events, vendor=VENDOR, product=PRODUCT, client_class=ContentClient)

    if not events:
        return CommandResults(readable_output="No events found.")
    return CommandResults(
        outputs_prefix=CONTEXT_OUTPUT_PREFIX,
        outputs=events,
        raw_response=records,
        readable_output=tableToMarkdown("Fastly Log Explorer Events", events),
    )


# endregion

# region test-module


def test_module(client: FastlyLogExplorerClient, params: FastlyLogExplorerParams) -> str:
    """Check the connection, the API token and the service ID with one real request.

    Args:
        client (FastlyLogExplorerClient): The API client.
        params (FastlyLogExplorerParams): The validated integration parameters.

    Returns:
        str: 'ok' when the request succeeds.
    """
    now = get_now().replace(microsecond=0)
    try:
        demisto.debug("[Test Module] Requesting one record to test the connection.")
        fetch_log_pages(
            client,
            params.service_id,
            window_start=now - timedelta(minutes=FIRST_FETCH_LOOKBACK_MINUTES),
            window_end=now,
            page_size=1,
            max_pages=1,
        )
    except ContentClientAuthenticationError as error:
        demisto.error(f"[Test Module] Authentication failed: {error}")
        return "Authorization Error: make sure the API Token is correct and has at least Engineer permissions."
    demisto.debug("[Test Module] The connection test passed.")
    return "ok"


# endregion

# region Main


def main() -> None:  # pragma: no cover
    """Parse and validate the parameters and arguments, then run the command."""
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
                next_run = fetch_events(client, params.service_id, execution.last_run, params.max_fetch)
                next_run.set()
                demisto.debug("[Main] fetch-events completed.")

            case "fastly-log-explorer-get-events":
                return_results(get_events_command(client, execution.get_events_args, params))

            case _:
                raise NotImplementedError(f"The command '{command}' is not implemented.")

    except Exception as error:
        demisto.error(f"[Main] {traceback.format_exc()}")
        return_error(f"Failed to execute the {command} command. Error: {error}", error=error)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()

# endregion
