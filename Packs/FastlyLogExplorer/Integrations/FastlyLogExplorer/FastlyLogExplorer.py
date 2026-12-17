import math
import traceback
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import AnyUrl, SecretStr, validator  # pylint: disable=no-name-in-module

import demistomock as demisto
from CommonServerPython import *
from CommonServerUserPython import *

from BaseContentApiModule import *
from ContentClientApiModule import *

""" CONSTANTS """

VENDOR = "fastly"
PRODUCT = "log_explorer"
SOURCE_LOG_TYPE = "log_explorer"

LOG_EXPLORER_ENDPOINT = "/observability/log-explorer"
AUTH_HEADER_NAME = "Fastly-Key"

# The design does not document the response envelope, so these two keys are an unverified assumption.
RESPONSE_RECORDS_KEY = "data"
RESPONSE_CURSOR_KEY = "next_cursor"

PAGE_SIZE = 100  # The API maximum for `limit`
DEFAULT_MAX_EVENTS_FETCH = 1000
MAX_EVENTS_FETCH_LIMIT = 1000  # 10 calls of PAGE_SIZE per fetch
FIRST_FETCH_LOOKBACK = timedelta(minutes=1)

REQUEST_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
EVENT_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
EVENT_TIME_KEY = "_time"
SOURCE_LOG_TYPE_KEY = "source_log_type"
RECORD_TIME_FIELD = "timestamp"

GET_EVENTS_COMMAND = "fastly-log-explorer-get-events"

""" PARAMETERS """


class Credentials(ContentBaseModel):
    """Credentials model; the username field is omitted because `hiddenusername: true` in the YML."""

    password: SecretStr


class FastlyLogExplorerParams(BaseParams):
    """Integration parameters (`proxy` and `insecure` come from `BaseParams`)."""

    url: AnyUrl
    credentials: Credentials
    service_id: str
    max_events_fetch: int = DEFAULT_MAX_EVENTS_FETCH

    @validator("url", allow_reuse=True)
    @classmethod
    def clean_url(cls, v):  # pylint: disable=no-self-argument
        """Remove the trailing forward slash from the 'Server URL' parameter."""
        return str(v).rstrip("/")

    @validator("max_events_fetch", pre=True, allow_reuse=True)
    @classmethod
    def default_max_events_fetch(cls, v):  # pylint: disable=no-self-argument
        """Use the default when the parameter is left empty."""
        return DEFAULT_MAX_EVENTS_FETCH if v in (None, "") else v

    @property
    def max_fetch(self) -> int:
        """The validated maximum number of events per fetch, capped at MAX_EVENTS_FETCH_LIMIT."""
        if self.max_events_fetch < 1:
            raise ValueError(f"[Config] The maximum number of events per fetch must be at least 1, got {self.max_events_fetch}.")
        if self.max_events_fetch > MAX_EVENTS_FETCH_LIMIT:
            demisto.debug(f"[Config] Lowered configured max_fetch={self.max_events_fetch} to {MAX_EVENTS_FETCH_LIMIT}.")
            return MAX_EVENTS_FETCH_LIMIT
        return self.max_events_fetch


""" CLIENT """


class FastlyLogExplorerClient(ContentClient):
    """Client for the Fastly Log Explorer API, built on `ContentClient`."""

    def __init__(self, params: FastlyLogExplorerParams):
        super().__init__(
            base_url=str(params.url),
            verify=params.verify,
            proxy=params.proxy,
            headers={"Accept": "application/json"},
            auth_handler=APIKeyAuthHandler(key=params.credentials.password.get_secret_value(), header_name=AUTH_HEADER_NAME),
            retry_policy=RetryPolicy(max_attempts=3, initial_delay=1.0, multiplier=2.0, max_delay=60.0, jitter=0.2),
            client_name="FastlyLogExplorerClient",
            diagnostic_mode=is_debug_mode(),
        )

    def get_log_records(
        self, service_id: str, start: str, end: str, limit: int = PAGE_SIZE, next_cursor: str | None = None
    ) -> dict[str, Any]:
        """Retrieve one page of log records.

        Args:
            service_id: The ID of the Fastly service.
            start: The inclusive start time (RFC3339).
            end: The exclusive end time (RFC3339).
            limit: The maximum number of records to return (API maximum is 100).
            next_cursor: The cursor of the page to retrieve; it must be sent with the same other parameters.

        Returns:
            The raw API response.
        """
        query: dict[str, Any] = {"service_id": service_id, "start": start, "end": end, "limit": limit}
        if next_cursor:
            query["next_cursor"] = next_cursor
        return self.get(url_suffix=LOG_EXPLORER_ENDPOINT, params=query, resp_type="json")


""" HELPERS """


def get_now() -> datetime:
    """The current UTC time, in one place so that tests can freeze it."""
    return datetime.now(tz=UTC)


def can_send_events() -> bool:
    """Whether the tenant can ingest events (Cortex XSIAM or Cortex Platform)."""
    return is_xsiam() or is_platform()


def as_utc(value: datetime) -> datetime:
    """Return the datetime as UTC. `arg_to_datetime` returns a naive datetime, already in UTC, for relative input."""
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def to_request_time(value: str) -> str:
    """Convert an ISO 8601 or relative time input to the RFC3339 UTC format the API expects.

    Raises:
        ValueError: If the value cannot be parsed as a time.
    """
    parsed = arg_to_datetime(value, required=True)
    return as_utc(cast(datetime, parsed)).strftime(REQUEST_TIME_FORMAT)


class FastlyLogExplorerLastRun(ContentBaseModel):
    """State kept between `fetch-events` runs. It holds metadata only, never events.

    Idle: only `window_start` is set, the inclusive start of the next window.
    Mid-window: `window_end` is set too, with the cursor of the next page to request and the number of records of
    that page that were already sent (`skip`).
    """

    window_start: str | None = None
    window_end: str | None = None
    next_cursor: str | None = None
    skip: int = 0

    def set(self) -> None:
        """Save the state for the next `fetch-events` execution."""
        last_run = json.loads(self.json())
        demisto.debug(f"[Fetch] Setting last run: {last_run}.")
        demisto.setLastRun(last_run)


def paginate_window(
    client: FastlyLogExplorerClient,
    service_id: str,
    start: str,
    end: str,
    max_events: int,
    cursor: str | None = None,
    skip: int = 0,
) -> tuple[list[dict[str, Any]], str | None, int, bool]:
    """Page through the window [start, end) until the window ends or `max_events` records were collected.

    Args:
        client: The Fastly Log Explorer client.
        service_id: The ID of the Fastly service.
        start: The inclusive start time (RFC3339).
        end: The exclusive end time (RFC3339).
        max_events: The maximum number of records to collect.
        cursor: The cursor of the first page to request, when resuming a window.
        skip: The number of records of the first page that were already collected, when resuming a window.

    Returns:
        The records, the cursor and skip count to resume from, and whether the whole window was collected.
    """
    records: list[dict[str, Any]] = []
    max_pages = math.ceil(max_events / PAGE_SIZE) + (1 if skip else 0)  # a resumed page is requested again
    for page_number in range(1, max_pages + 1):
        response = client.get_log_records(service_id, start, end, PAGE_SIZE, cursor)
        page = response.get(RESPONSE_RECORDS_KEY) or []
        next_cursor = response.get(RESPONSE_CURSOR_KEY) or None
        demisto.debug(f"[Pagination Loop] Page {page_number}: {len(page)} records, has next cursor: {bool(next_cursor)}.")

        new_records = page[skip:]
        remaining = max_events - len(records)
        if len(new_records) > remaining:
            # Stop mid-page: the next run requests this same page again and skips what was already collected.
            records.extend(new_records[:remaining])
            return records, cursor, skip + remaining, False

        records.extend(new_records)
        skip = 0
        if not page or not next_cursor:
            return records, None, 0, True
        cursor = next_cursor
        if len(records) >= max_events:
            break
    return records, cursor, 0, False


def format_as_events(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add `_time` and `source_log_type` to the records, keeping every original field.

    Args:
        records: The raw log records.

    Returns:
        The events to send to Cortex XSIAM.
    """
    events: list[dict[str, Any]] = []
    for record in records:
        event = record.copy()
        raw_time = event.get(RECORD_TIME_FIELD)
        parsed_time = arg_to_datetime(raw_time) if raw_time else None
        if parsed_time:
            event[EVENT_TIME_KEY] = as_utc(parsed_time).strftime(EVENT_TIME_FORMAT)
        else:
            demisto.debug(f"[Fetch] A record has no valid '{RECORD_TIME_FIELD}' field; sending it without '{EVENT_TIME_KEY}'.")
        event[SOURCE_LOG_TYPE_KEY] = SOURCE_LOG_TYPE
        events.append(event)
    return events


def send_events(events: list[dict[str, Any]]) -> None:
    """Send the events to Cortex XSIAM."""
    demisto.debug(f"[Fetch] Sending {len(events)} events to Cortex XSIAM.")
    send_events_to_xsiam(events=events, vendor=VENDOR, product=PRODUCT, client_class=ContentClient)


""" COMMAND FUNCTIONS """


def test_module(client: FastlyLogExplorerClient, params: FastlyLogExplorerParams) -> str:
    """Check the connection, the credentials and the service by requesting one record. It sends no events."""
    demisto.debug("[Test Module] Requesting one record.")
    now = get_now()
    start = (now - FIRST_FETCH_LOOKBACK).strftime(REQUEST_TIME_FORMAT)
    try:
        paginate_window(client, params.service_id, start, now.strftime(REQUEST_TIME_FORMAT), max_events=1)
    except ContentClientAuthenticationError as e:
        demisto.debug(f"[Test Module] {traceback.format_exc()}")
        return (
            "Authorization Error: make sure the API Token is correct, has at least Engineer permissions, "
            f"and has access to the Service ID. ({e})"
        )
    except Exception as e:
        demisto.debug(f"[Test Module] {traceback.format_exc()}")
        return f"Could not connect: make sure the Server URL and the Service ID are correct. ({e})"
    return "ok"


def fetch_events_command(
    client: FastlyLogExplorerClient, params: FastlyLogExplorerParams, last_run: FastlyLogExplorerLastRun
) -> None:
    """Fetch one batch of log records, send it to Cortex XSIAM, and save the state for the next run.

    The window [start, end) is half-open, and the next window starts at this window's end, so a record is never
    collected twice. Nothing is sent or saved if the fetch fails, so the failed window is requested again.
    """
    max_fetch = params.max_fetch
    cursor: str | None = None
    skip = 0
    if last_run.window_end and last_run.window_start:
        start, end, cursor, skip = last_run.window_start, last_run.window_end, last_run.next_cursor, last_run.skip
        demisto.debug(f"[Fetch] Resuming the window {start} - {end} with {skip=}, {max_fetch=}.")
    else:
        now = get_now()
        start = last_run.window_start or (now - FIRST_FETCH_LOOKBACK).strftime(REQUEST_TIME_FORMAT)
        end = now.strftime(REQUEST_TIME_FORMAT)
        demisto.debug(f"[Fetch] Starting the window {start} - {end} with {max_fetch=}.")
        if start >= end:
            demisto.debug("[Fetch] The window is empty. Nothing to fetch.")
            return

    records, resume_cursor, resume_skip, window_done = paginate_window(
        client, params.service_id, start, end, max_fetch, cursor=cursor, skip=skip
    )
    if records:
        send_events(format_as_events(records))

    if window_done:
        next_run = FastlyLogExplorerLastRun(window_start=end)
    else:
        next_run = FastlyLogExplorerLastRun(window_start=start, window_end=end, next_cursor=resume_cursor, skip=resume_skip)
    next_run.set()
    demisto.info(f"[Fetch] Fetched {len(records)} records. Window done: {window_done}.")


class GetEventsArgs(ContentBaseModel):
    """Arguments of the get-events command."""

    start_time: str
    end_time: str | None = None
    limit: int = 10
    should_push_events: bool = False

    @validator("start_time", "end_time", allow_reuse=True)
    @classmethod
    def validate_time(cls, v):  # pylint: disable=no-self-argument
        """Convert the time inputs to the RFC3339 UTC format."""
        return to_request_time(v) if v else None

    @validator("limit", allow_reuse=True)
    @classmethod
    def validate_limit(cls, v):  # pylint: disable=no-self-argument
        """The limit must be positive."""
        if v < 1:
            raise ValueError(f"limit must be at least 1, got {v}.")
        return v

    @validator("should_push_events", pre=True, allow_reuse=True)
    @classmethod
    def validate_should_push_events(cls, v):  # pylint: disable=no-self-argument
        """Pushing events works only on a tenant that can ingest them."""
        should_push_events = argToBoolean(v)
        if should_push_events and not can_send_events():
            raise ValueError("should_push_events is not supported on this tenant.")
        return should_push_events


def get_events_command(client: FastlyLogExplorerClient, params: FastlyLogExplorerParams, args: GetEventsArgs) -> CommandResults:
    """Retrieve log records on demand, for development and debugging. It never changes the saved state."""
    end = args.end_time or get_now().strftime(REQUEST_TIME_FORMAT)
    if args.start_time >= end:
        raise ValueError(f"start_time ({args.start_time}) must be before end_time ({end}).")
    records, _, _, _ = paginate_window(client, params.service_id, args.start_time, end, args.limit)
    events = format_as_events(records)
    if args.should_push_events and events:
        send_events(events)
    return CommandResults(
        readable_output=tableToMarkdown("Fastly Log Explorer Events", events, removeNull=True),
        raw_response=events,
    )


""" EXECUTION CONFIG """


class FastlyLogExplorerExecutionConfig(BaseExecutionConfig):
    """Holds the command, the validated parameters and arguments, and the fetch last run."""

    def __init__(self):
        super().__init__()
        # `FETCH_COMMANDS` in CommonServerPython does not include `fetch-events`, so the base class leaves the last run
        # empty for it. Load it here, or every fetch would start from scratch and collect the same window again.
        if self._raw_command == "fetch-events":
            self._raw_last_run = demisto.getLastRun() or {}

    @property
    def params(self) -> FastlyLogExplorerParams:
        """The validated integration parameters."""
        return FastlyLogExplorerParams(**self._raw_params)

    @property
    def get_events_args(self) -> GetEventsArgs:
        """The validated arguments of the get-events command."""
        return GetEventsArgs(**self._raw_args)

    @property
    def last_run(self) -> FastlyLogExplorerLastRun:
        """The state saved by the previous `fetch-events` run."""
        return FastlyLogExplorerLastRun(**self._raw_last_run)


""" MAIN FUNCTION """


def main() -> None:  # pragma: no cover
    """Parse the configuration, then run the command."""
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
                fetch_events_command(client, params, execution.last_run)
            case "fastly-log-explorer-get-events":
                return_results(get_events_command(client, params, execution.get_events_args))
            case _:
                raise NotImplementedError(f"Command {command} is not implemented")
    except Exception as e:
        demisto.error(f"[Main] Failed to execute {command=}: {str(e)}. {traceback.format_exc()}")
        return_error(f"Failed to execute {command} command.\nError:\n{str(e)}", error=e)


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
