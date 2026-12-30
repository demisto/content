import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
from CommonServerUserPython import *  # noqa: F401

import json
import time
import traceback
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

""" CONSTANTS """

VENDOR = "databricks"
PRODUCT = "databricks"  # Dataset: databricks_databricks_raw
SOURCE_LOG_TYPE = "audit"

# ConnectUs: the handler subscribes to this sub-capability of log-collection, and the
# connection profile (api_key.databricks_pat) is selected by it.
UCP_CAPABILITY = "log-collection"
UCP_SUB_CAPABILITY = "log-collection_databricks-audit-logs"
TOKEN_MISSING_ERROR = (
    "Personal Access Token is required. Enter it in the instance settings, "
    "or configure the integration from the Databricks connector in Data Sources, where the token is entered in the connection."
)

DEFAULT_MAX_EVENTS_PER_FETCH = 10000
DEFAULT_GET_EVENTS_LIMIT = 10
# Databricks writes rows to system.access.audit minutes after their event_time (measured 7-11 minutes).
# Fetch only reads events older than this lag, so a row is in the table before its time window is read.
INGESTION_LAG = timedelta(minutes=15)
# The first fetch (and databricks-get-events by default) reads one minute ending at the lag:
# [now - 16 minutes, now - 15 minutes).
DEFAULT_WINDOW = timedelta(minutes=1)

# Call budget per fetch: 1 submit (API 1) + up to 8 poll/chunk calls (API 2 / API 3) = 9.
# The 10th call is reserved for cancelling a statement that is still running.
MAX_CALLS_PER_RUN = 9
# test-module submits the query once and does not poll: a cold warehouse fails the test instead of waiting.
TEST_MODULE_MAX_CALLS = 1
POLL_INTERVAL_SECONDS = 5
WAIT_TIMEOUT = "50s"
# Must exceed WAIT_TIMEOUT, because the submit call can block for up to that long.
REQUEST_TIMEOUT_SECONDS = 70
BYTE_LIMIT = 16_000_000
# Bounded retries with backoff for throttling and transient server errors.
RETRIES = 3
BACKOFF_FACTOR = 2
RETRY_STATUSES = [429, 500, 502, 503, 504]
# The submit call retries only when Databricks did not accept the statement, so it is never submitted twice.
SUBMIT_RETRY_STATUSES = [429, 503]

PENDING_STATES = {"PENDING", "RUNNING"}
SUCCEEDED_STATE = "SUCCEEDED"

# Struct/map columns that arrive as JSON-encoded strings.
JSON_COLUMNS = ("user_identity", "request_params", "response", "identity_metadata")

AUDIT_QUERY_TEMPLATE = (
    "SELECT * FROM system.access.audit"
    " WHERE event_date >= :start_date"
    " AND (event_time > :start_time OR (event_time = :start_time AND event_id > :last_event_id))"
    " AND event_time < :end_time"
    "{account_level_filter}"
    " ORDER BY event_time, event_id"
    " LIMIT {limit}"
)
EXCLUDE_ACCOUNT_LEVEL_FILTER = " AND workspace_id <> '0'"

WAREHOUSE_ID_MISSING_ERROR = (
    "Warehouse ID is required to collect audit events. "
    "In Databricks, click SQL Warehouses, open the warehouse that should run the audit query, "
    "and copy the ID shown in parentheses after its name."
)

WAREHOUSE_NOT_READY_ERROR = "The SQL warehouse did not finish the query in time. It may be starting up; try again in a minute."

""" CLIENT """


class Client(BaseClient):
    """Client for the Databricks workspace REST API (SQL Statement Execution API).

    Authentication, by how the instance was created:
    - From the Databricks connector (ConnectUs / UCP): api_key is None. The personal access token comes
      from the api_key connection profile, and BaseClient injects it on every request as
      "Authorization: Bearer <key>", the header Databricks expects, so no header is set here.
    - From the integration settings: api_key is the token from the instance's credentials param,
      and is sent in the same header.
    """

    def __init__(self, base_url: str, verify: bool, proxy: bool, api_key: str | None = None):
        headers = {"Accept": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        super().__init__(
            base_url=base_url,
            verify=verify,
            proxy=proxy,
            headers=headers,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )

    def _request(self, method: str, url_suffix: str, retry_statuses: list[int] = RETRY_STATUSES, **kwargs) -> dict:
        """Send a request, retrying the given statuses up to RETRIES times with backoff."""
        return self._http_request(
            method,
            url_suffix,
            retries=RETRIES,
            status_list_to_retry=retry_statuses,
            backoff_factor=BACKOFF_FACTOR,
            **kwargs,
        )

    def _resolve_ucp_capability(self) -> tuple:
        """Select the connection profile by the handler's sub-capability, for every command."""
        return UCP_CAPABILITY, UCP_SUB_CAPABILITY

    def execute_sql_statement(self, warehouse_id: str, statement: str, parameters: list[dict]) -> dict:
        """API 1: submit the statement and wait up to WAIT_TIMEOUT for it to finish."""
        body = {
            "warehouse_id": warehouse_id,
            "statement": statement,
            "parameters": parameters,
            "byte_limit": BYTE_LIMIT,
            "disposition": "INLINE",
            "format": "JSON_ARRAY",
            "wait_timeout": WAIT_TIMEOUT,
            "on_wait_timeout": "CONTINUE",
        }
        return self._request("POST", "/api/2.0/sql/statements", retry_statuses=SUBMIT_RETRY_STATUSES, json_data=body)

    def get_sql_statement_status(self, statement_id: str) -> dict:
        """API 2: poll the statement status."""
        return self._request("GET", f"/api/2.0/sql/statements/{statement_id}")

    def get_sql_result_chunk(self, statement_id: str, chunk_index: int) -> dict:
        """API 3: download a result chunk."""
        return self._request("GET", f"/api/2.0/sql/statements/{statement_id}/result/chunks/{chunk_index}")

    def cancel_sql_statement(self, statement_id: str) -> dict:
        return self._request("POST", f"/api/2.0/sql/statements/{statement_id}/cancel")


""" HELPER FUNCTIONS """


@dataclass
class AuditQueryResult:
    """Outcome of one run of the audit query.

    completed is False when the statement was still PENDING / RUNNING when the call budget ran out
    (it is cancelled, and no rows are returned).
    """

    columns: list[str] = field(default_factory=list)
    rows: list[list] = field(default_factory=list)
    completed: bool = True


def normalize_base_url(url: str | None) -> str:
    url = (url or "").strip().rstrip("/")
    if not url:
        raise DemistoException("Databricks Workspace URL is required, for example https://<workspace>.cloud.databricks.com.")
    if not url.startswith(("https://", "http://")):
        url = f"https://{url}"
    return url


def get_personal_access_token(params: dict) -> str:
    """The token from the instance's credentials param, for instances created outside the connector."""
    credentials = params.get("credentials") or {}
    token = credentials.get("password") if isinstance(credentials, dict) else credentials
    token = str(token or "").strip()
    if not token:
        raise DemistoException(TOKEN_MISSING_ERROR)
    return token


def require_warehouse_id(warehouse_id: str) -> str:
    if not warehouse_id:
        raise DemistoException(WAREHOUSE_ID_MISSING_ERROR)
    return warehouse_id


def format_timestamp(value: datetime) -> str:
    """Format a datetime as an ISO 8601 UTC string with milliseconds, matching event_time (e.g. 2026-10-28T09:47:05.043Z)."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    value = value.astimezone(UTC)
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"


def build_audit_query(limit: int, collect_account_level_events: bool) -> str:
    return AUDIT_QUERY_TEMPLATE.format(
        account_level_filter="" if collect_account_level_events else EXCLUDE_ACCOUNT_LEVEL_FILTER,
        limit=int(limit),
    )


def build_query_parameters(start_time: str, last_event_id: str, end_time: str) -> list[dict]:
    """Named parameter markers for the audit query. :start_date (the date part of :start_time) prunes partitions."""
    return [
        {"name": "start_date", "value": start_time[:10], "type": "DATE"},
        {"name": "start_time", "value": start_time, "type": "TIMESTAMP"},
        {"name": "last_event_id", "value": last_event_id, "type": "STRING"},
        {"name": "end_time", "value": end_time, "type": "TIMESTAMP"},
    ]


def get_lag_end() -> datetime:
    """The latest time that is read: now minus INGESTION_LAG."""
    return datetime.now(UTC) - INGESTION_LAG


def get_statement_state(response: dict) -> str:
    return (response.get("status") or {}).get("state", "")


def cancel_statement(client: Client, statement_id: str) -> None:
    try:
        client.cancel_sql_statement(statement_id)
        demisto.debug(f"[Query] Cancelled statement {statement_id}.")
    except Exception as e:  # Best effort - an orphaned statement expires on its own.
        demisto.debug(f"[Query] {traceback.format_exc()}")
        demisto.debug(f"[Query] Failed to cancel statement {statement_id}: {e}")


def run_audit_query(
    client: Client, warehouse_id: str, statement: str, parameters: list[dict], max_calls: int = MAX_CALLS_PER_RUN
) -> AuditQueryResult:
    """Run the audit query: submit (API 1), poll (API 2) and download further chunks (API 3), within max_calls.

    Raises:
        DemistoException: When the statement ends in FAILED, CANCELED or CLOSED.
    """
    response = client.execute_sql_statement(warehouse_id, statement, parameters)
    calls = 1
    statement_id = response.get("statement_id", "")
    state = get_statement_state(response)
    demisto.debug(f"[Query] Submitted statement {statement_id}, state={state}.")

    while state in PENDING_STATES:
        if calls >= max_calls:
            demisto.info(
                f"[Query] Statement {statement_id} is still {state} after {calls} calls. Cancelling it; "
                "the next run will retry from the same checkpoint."
            )
            cancel_statement(client, statement_id)
            return AuditQueryResult(completed=False)
        time.sleep(POLL_INTERVAL_SECONDS)  # pylint: disable=E9003
        response = client.get_sql_statement_status(statement_id)
        calls += 1
        state = get_statement_state(response)
        demisto.debug(f"[Query] Polled statement {statement_id}, state={state}.")

    if state != SUCCEEDED_STATE:
        error = (response.get("status") or {}).get("error") or {}
        details = " ".join(str(part) for part in (error.get("error_code"), error.get("message")) if part)
        message = f"The audit query (statement {statement_id}) ended in state {state or 'UNKNOWN'}. {details}"
        raise DemistoException(message.strip())

    manifest = response.get("manifest") or {}
    columns = [column.get("name") for column in (manifest.get("schema") or {}).get("columns") or []]
    result = response.get("result") or {}
    rows = list(result.get("data_array") or [])
    next_chunk_index = result.get("next_chunk_index")

    while next_chunk_index is not None:
        if calls >= max_calls:
            demisto.info(
                f"[Query] Call budget used up with chunk {next_chunk_index} of statement {statement_id} still pending. "
                f"Keeping the {len(rows)} rows received; the next run resumes after the last one."
            )
            break
        chunk = client.get_sql_result_chunk(statement_id, next_chunk_index)
        calls += 1
        chunk_rows = chunk.get("data_array") or []
        rows.extend(chunk_rows)
        demisto.debug(
            f"[Query] Downloaded chunk {next_chunk_index} of statement {statement_id}: "
            f"{len(chunk_rows)} rows, {len(rows)} rows so far."
        )
        next_chunk_index = chunk.get("next_chunk_index")

    if manifest.get("truncated"):
        demisto.info(
            f"[Query] The result of statement {statement_id} was truncated at the byte limit. "
            f"Keeping the {len(rows)} rows received; the next run resumes after the last one."
        )

    demisto.debug(f"[Query] Statement {statement_id} returned {len(rows)} rows using {calls} calls.")
    return AuditQueryResult(columns=columns, rows=rows, completed=True)


def parse_json_column(value: Any) -> Any:
    """Parse a JSON object/array encoded as a string; return anything else unchanged."""
    if isinstance(value, str) and value.lstrip().startswith(("{", "[")):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def row_to_event(columns: list[str], row: list) -> dict:
    """Map a JSON_ARRAY row to an event, parsing the struct/map columns."""
    event = dict(zip(columns, row))
    for column in JSON_COLUMNS:
        if column in event:
            event[column] = parse_json_column(event[column])
    response = event.get("response")
    if isinstance(response, dict) and "result" in response:
        # response.result is itself a JSON-encoded string.
        response["result"] = parse_json_column(response["result"])
    return event


def add_fields_to_events(events: list[dict]) -> None:
    for event in events:
        event["_time"] = event.get("event_time")
        event["_source_log_type"] = SOURCE_LOG_TYPE


""" COMMAND FUNCTIONS """


def test_module(client: Client, warehouse_id: str, collect_account_level_events: bool) -> str:
    """Run the fetch query once, for 1 event in the first-fetch window. No events is fine; any error fails the test.

    The query is submitted once and not polled, so a warehouse that is still starting fails with WAREHOUSE_NOT_READY_ERROR.
    """
    lag_end = get_lag_end()
    _, completed = get_audit_events(
        client,
        warehouse_id,
        1,
        collect_account_level_events,
        format_timestamp(lag_end - DEFAULT_WINDOW),
        "",
        format_timestamp(lag_end),
        max_calls=TEST_MODULE_MAX_CALLS,
    )
    if not completed:
        raise DemistoException(WAREHOUSE_NOT_READY_ERROR)
    return "ok"


def get_audit_events(
    client: Client,
    warehouse_id: str,
    limit: int,
    collect_account_level_events: bool,
    start_time: str,
    last_event_id: str,
    end_time: str,
    max_calls: int = MAX_CALLS_PER_RUN,
) -> tuple[list[dict], bool]:
    """Read audit events after (start_time, last_event_id) and before end_time, in (event_time, event_id) order.

    Used by both fetch-events and databricks-get-events.

    Returns:
        The events, and whether the query completed (False when it was cancelled before finishing).
    """
    require_warehouse_id(warehouse_id)
    demisto.debug(f"[Query] Getting audit events after event_time={start_time}, event_id={last_event_id!r}, before {end_time}.")
    result = run_audit_query(
        client,
        warehouse_id,
        build_audit_query(limit, collect_account_level_events),
        build_query_parameters(start_time, last_event_id, end_time),
        max_calls,
    )
    events = [row_to_event(result.columns, row) for row in result.rows]
    return events, result.completed


def fetch_events(
    client: Client,
    warehouse_id: str,
    max_events_per_fetch: int,
    collect_account_level_events: bool,
    last_run: dict,
) -> tuple[list[dict], dict]:
    """Fetch audit events newer than the checkpoint and older than now minus INGESTION_LAG.

    The query resumes strictly after the last sent row in (event_time, event_id) order, so no event
    is dropped or duplicated, and a group of events sharing one timestamp that is larger than one
    fetch continues on the next fetch. The window ends INGESTION_LAG before now (exclusive), because
    Databricks writes rows late; the checkpoint never moves past that end.

    Returns:
        The events to send, and the next last-run object.
    """
    end = get_lag_end()
    end_time = format_timestamp(end)
    start_time = last_run.get("last_event_time") or format_timestamp(end - DEFAULT_WINDOW)
    last_event_id = last_run.get("last_event_id") or ""

    events, completed = get_audit_events(
        client, warehouse_id, max_events_per_fetch, collect_account_level_events, start_time, last_event_id, end_time
    )

    if not completed:
        # Leave the checkpoint unchanged; retry on the next fetch.
        return [], last_run

    if not events:
        # Nothing in the window: move the checkpoint to the window end. The end is exclusive and the saved
        # event_id is empty, so events at exactly end_time are still read by the next fetch.
        # (ISO strings in one format compare chronologically; never move the checkpoint backwards.)
        next_time = max(end_time, start_time)
        next_run = {"last_event_time": next_time, "last_event_id": "" if next_time != start_time else last_event_id}
        demisto.debug(f"[Fetch] No new audit events. Next run: {next_run}.")
        return [], next_run

    last_event = events[-1]
    next_run = {"last_event_time": last_event.get("event_time"), "last_event_id": last_event.get("event_id") or ""}
    demisto.debug(f"[Fetch] Fetched {len(events)} audit events. Next run: {next_run}.")
    return events, next_run


def get_events_command(client: Client, warehouse_id: str, collect_account_level_events: bool, args: dict) -> CommandResults:
    """Get audit events with the same query as fetch-events, for the window given by start_time and end_time.

    By default the window is the one the first fetch reads: [now - 16 minutes, now - 15 minutes).
    """
    limit = arg_to_number(args.get("limit"))
    if limit is None:
        limit = DEFAULT_GET_EVENTS_LIMIT
    if limit <= 0:
        raise DemistoException("The limit argument must be a positive number.")
    lag_end = get_lag_end()
    start = arg_to_datetime(args.get("start_time"), arg_name="start_time") or lag_end - DEFAULT_WINDOW
    end = arg_to_datetime(args.get("end_time"), arg_name="end_time") or lag_end
    should_push_events = argToBoolean(args.get("should_push_events", False))

    events, completed = get_audit_events(
        client, warehouse_id, limit, collect_account_level_events, format_timestamp(start), "", format_timestamp(end)
    )
    if not completed:
        return CommandResults(
            readable_output=(
                "The audit query did not finish in time and was cancelled. "
                "The SQL warehouse may be starting; try again shortly."
            )
        )

    headers = list(events[0]) if events else []
    readable_output = tableToMarkdown("Databricks Audit Events", events, headers=headers, removeNull=False)

    if should_push_events and events:
        add_fields_to_events(events)
        send_events_to_xsiam(events=events, vendor=VENDOR, product=PRODUCT)

    return CommandResults(readable_output=readable_output, raw_response=events)


""" MAIN FUNCTION """


def main() -> None:
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()
    demisto.debug(f"[Main] Command being called is {command}")

    try:
        # Connector instances get the token brokered by the platform (BaseClient injects it);
        # instances created from the integration settings carry it in the credentials param.
        api_key = None if should_use_ucp_auth() else get_personal_access_token(params)
        warehouse_id = (params.get("warehouse_id") or "").strip()
        max_events_per_fetch = arg_to_number(params.get("max_events_per_fetch")) or DEFAULT_MAX_EVENTS_PER_FETCH
        if max_events_per_fetch <= 0:
            raise DemistoException("The maximum number of events per fetch must be a positive number.")
        collect_account_level_events = argToBoolean(params.get("collect_account_level_events") or False)

        client = Client(
            base_url=normalize_base_url(params.get("url")),
            verify=not argToBoolean(params.get("insecure") or False),
            proxy=argToBoolean(params.get("proxy") or False),
            api_key=api_key,
        )

        if command == "test-module":
            return_results(test_module(client, warehouse_id, collect_account_level_events))

        elif command == "fetch-events":
            events, next_run = fetch_events(
                client, warehouse_id, max_events_per_fetch, collect_account_level_events, demisto.getLastRun()
            )
            add_fields_to_events(events)
            send_events_to_xsiam(events=events, vendor=VENDOR, product=PRODUCT)
            demisto.setLastRun(next_run)

        elif command == "databricks-get-events":
            return_results(get_events_command(client, warehouse_id, collect_account_level_events, args))

        else:
            raise NotImplementedError(f"Command {command} is not implemented.")

    except Exception as e:
        demisto.error(f"[Main] {traceback.format_exc()}")
        return_error(f"Failed to execute {command} command.\nError:\n{e}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
