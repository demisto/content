import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
from CommonServerUserPython import *  # noqa: F401

import copy
import traceback

import requests
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

# ---------- CONSTANTS ----------

VENDOR = "asana"
PRODUCT = "asana"  # Dataset: asana_asana_raw
SOURCE_LOG_TYPE = "audit_log"

# ConnectUs: the handler subscribes to log-collection (it is the capability's only handler, so there
# is no sub-capability). Every command, including test-module and asana-get-events, selects the
# connection profile (api_key.saas_posture_config_profile, shared with Security Posture and Identity
# Posture) by it.
UCP_CAPABILITY = "log-collection"
UCP_SUB_CAPABILITY = None
UCP_REQUIRED_ERROR = (
    "Asana Event Collector runs only through the Asana connector. "
    "Configure it from Data Sources, where the Service Account token is entered in the connection."
)

DEFAULT_SERVER_URL = "https://app.asana.com"
API_PATH = "/api/1.0"

# The documented maximum page size of the audit log and workspaces endpoints.
PAGE_SIZE = 100
MAX_WORKSPACE_PAGES = 100  # Upper bound on the GET /workspaces pages read in one run
DEFAULT_MAX_EVENTS_PER_FETCH = 1000
MIN_MAX_EVENTS_PER_FETCH = 100
MAX_MAX_EVENTS_PER_FETCH = 1000

DEFAULT_GET_EVENTS_LIMIT = 10
DEFAULT_GET_EVENTS_START_TIME = "1 hour"
# The first fetch looks back this far, so a new instance ingests the recent events right away.
FIRST_FETCH_LOOKBACK = timedelta(hours=1)

STATUS_BAD_REQUEST = 400
STATUS_UNAUTHORIZED = 401
STATUS_PAYMENT_REQUIRED = 402
STATUS_FORBIDDEN = 403
STATUS_NOT_FOUND = 404
STATUS_TOO_MANY_REQUESTS = 429

# A transient server error or read timeout is retried within the request, with a short backoff.
# A rate limit (429) is not retried here: it ends the cycle, and the next cycle starts at that workspace.
RETRIES = 2
STATUS_LIST_TO_RETRY = [500, 502, 503, 504]
BACKOFF_FACTOR = 2

SUPPORTED_PLANS = "Enterprise+, Legacy Enterprise, or Enterprise with the Compliance Management add-on"
INVALID_WORKSPACE_GID_ERROR = (
    "Invalid workspace GID: {value}. A workspace or organization GID contains digits only, for example 1234567890."
)
NO_WORKSPACES_ERROR = (
    "The Service Account token has no access to an Asana organization. "
    f"Make sure the token belongs to a Service Account of an organization on {SUPPORTED_PLANS}."
)
LIST_WORKSPACES_ACCESS_ERROR = (
    "Listing the Asana workspaces was denied. Listing them requires a Service Account with Full Permissions. "
    "Enter the organization GIDs in the Workspace GIDs parameter, or give the Service Account Full Permissions."
)
AUDIT_LOG_ACCESS_ERROR = (
    "Access to the audit log of workspace {workspace_gid} was denied. The Audit Log API requires a "
    "Service Account token with the Audit Logs scope or Full Permissions, and the organization must be on "
    f"{SUPPORTED_PLANS}."
)

# ---------- CLIENT ----------


class Client(BaseClient):
    """Client for the Asana REST API.

    Authentication is ConnectUs (UCP) only: the Service Account token comes from the connector's
    api_key connection profile, and BaseClient injects it on every request as
    "Authorization: Bearer <key>", which is the header Asana expects. No UCP hook is overridden and
    no header is set here.
    """

    def __init__(self, server_url: str):
        super().__init__(base_url=f"{server_url}{API_PATH}", headers={"Accept": "application/json"})

    def _resolve_ucp_capability(self) -> tuple:
        """Select the connection profile by log-collection for every command, not by the default command mapping."""
        return UCP_CAPABILITY, UCP_SUB_CAPABILITY

    def list_workspaces(self, offset: str | None = None) -> dict:
        """GET /workspaces - one page of the workspaces the token can access."""
        params = assign_params(limit=PAGE_SIZE, offset=offset, opt_fields="name,is_organization")
        return self._get("/workspaces", params)

    def get_audit_log_events(
        self,
        workspace_gid: str,
        limit: int,
        offset: str | None = None,
        start_at: str | None = None,
        end_at: str | None = None,
    ) -> dict:
        """GET /workspaces/{workspace_gid}/audit_log_events - one page of audit log events, oldest first."""
        params = assign_params(limit=limit, offset=offset, start_at=start_at, end_at=end_at)
        return self._get(f"/workspaces/{workspace_gid}/audit_log_events", params)

    def _get(self, url_suffix: str, params: dict) -> dict:
        """GET with retries on transient server errors and read timeouts."""
        return self._http_request(
            "GET",
            url_suffix,
            params=params,
            retries=RETRIES,
            status_list_to_retry=STATUS_LIST_TO_RETRY,
            backoff_factor=BACKOFF_FACTOR,
        )


# ---------- HELPER FUNCTIONS ----------


def normalize_server_url(server_url: str | None) -> str:
    """Return the server URL without a trailing slash or API path. The API path is added by the client."""
    url = (server_url or "").strip().rstrip("/") or DEFAULT_SERVER_URL
    return url.removesuffix(API_PATH)


def get_max_events_per_fetch(value: str | int | None) -> int:
    """Return the configured maximum number of events per fetch, clamped to the supported range."""
    max_events = arg_to_number(value) or DEFAULT_MAX_EVENTS_PER_FETCH
    clamped = min(max(max_events, MIN_MAX_EVENTS_PER_FETCH), MAX_MAX_EVENTS_PER_FETCH)
    if clamped != max_events:
        demisto.debug(f"The maximum number of events per fetch {max_events} is out of range, using {clamped}.")
    return clamped


def to_asana_time(value: datetime) -> str:
    """Format a datetime the way Asana returns created_at, for example 2026-01-01T00:00:00.000Z.

    A naive datetime is taken as UTC, which is what arg_to_datetime returns.
    """
    value = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return value.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def get_status_code(error: Exception) -> int | None:
    """Return the HTTP status code of a failed request, if the error carries a response."""
    response = getattr(error, "res", None)
    return getattr(response, "status_code", None)


def get_retry_after(error: Exception) -> str | None:
    """Return the Retry-After header of a failed request, if the error carries a response."""
    response = getattr(error, "res", None)
    return response.headers.get("Retry-After") if response is not None else None


def parse_workspace_gids(value: Any) -> list[str]:
    """Parse workspace GIDs from the parameter or the command argument.

    Every value is converted to a string and trimmed, empty values and duplicates are dropped, and
    a value that is not digits only raises an error. Only digits are accepted, because the GID is
    part of the request path.
    """
    workspace_gids: list[str] = []
    for item in argToList(value):
        workspace_gid = str(item).strip()
        if not workspace_gid or workspace_gid in workspace_gids:
            continue
        if not workspace_gid.isdigit():
            raise DemistoException(INVALID_WORKSPACE_GID_ERROR.format(value=workspace_gid))
        workspace_gids.append(workspace_gid)
    return workspace_gids


def explain_error(error: Exception, workspace_gid: str) -> str:
    """Translate an audit log request failure into an actionable message."""
    status_code = get_status_code(error)
    if status_code == STATUS_UNAUTHORIZED:
        return "Authorization failed. Make sure the Service Account token in the Asana connector is valid."
    if status_code in (STATUS_PAYMENT_REQUIRED, STATUS_FORBIDDEN):
        return AUDIT_LOG_ACCESS_ERROR.format(workspace_gid=workspace_gid)
    if status_code == STATUS_NOT_FOUND:
        return f"Workspace {workspace_gid} was not found. Check the Workspace GIDs parameter."
    return str(error)


def list_workspaces_page(client: Client, offset: str | None) -> dict:
    """Read one page of workspaces, and explain a denied request.

    A Service Account limited to the Audit Logs scope cannot list workspaces: that needs Full Permissions.
    """
    try:
        return client.list_workspaces(offset)
    except DemistoException as error:
        if get_status_code(error) in (STATUS_PAYMENT_REQUIRED, STATUS_FORBIDDEN):
            raise DemistoException(LIST_WORKSPACES_ACCESS_ERROR) from error
        if get_status_code(error) == STATUS_UNAUTHORIZED:
            raise DemistoException(explain_error(error, "")) from error
        raise


def resolve_workspaces(client: Client, configured_workspace_gids: list[str]) -> list[str]:
    """Return the workspaces in scope.

    Configured workspace IDs are used as they are. When none is configured, every organization the
    token can access is used. Personal (non-organization) workspaces are skipped, because Asana
    provides audit logs for organizations only.
    """
    if configured_workspace_gids:
        return configured_workspace_gids

    workspace_gids: list[str] = []
    offset = None
    for _ in range(MAX_WORKSPACE_PAGES):
        response = list_workspaces_page(client, offset)
        for workspace in response.get("data") or []:
            if workspace.get("is_organization") is False:
                demisto.debug(f"Skipping workspace {workspace.get('gid')}: it is not an organization.")
                continue
            workspace_gids.append(str(workspace["gid"]))
        offset = (response.get("next_page") or {}).get("offset")
        if not offset:
            break
    else:
        demisto.debug(f"Stopped listing workspaces after {MAX_WORKSPACE_PAGES} pages.")

    if not workspace_gids:
        raise DemistoException(NO_WORKSPACES_ERROR)
    demisto.debug(f"Workspaces in scope: {workspace_gids}")
    return workspace_gids


def get_calls_per_workspace(max_events_per_fetch: int, workspace_count: int) -> int:
    """Split the fetch budget across the workspaces. Every workspace gets at least one call."""
    return max(1, max_events_per_fetch // PAGE_SIZE // workspace_count)


def remove_ingested_events(events: list[dict], state: dict) -> list[dict]:
    """Drop events already ingested at the checkpoint time.

    start_at is inclusive, so a query restarted from the checkpoint returns the events of that
    millisecond again.
    """
    last_created_at = state.get("last_created_at")
    ingested_gids = set(state.get("last_gids") or [])
    return [
        event for event in events if not (event.get("created_at") == last_created_at and str(event.get("gid")) in ingested_gids)
    ]


def update_checkpoint(state: dict, events: list[dict]) -> None:
    """Save the newest created_at of the events and the gids ingested at that time."""
    if not events:
        return
    newest_created_at = max(event["created_at"] for event in events)
    newest_gids = [str(event.get("gid")) for event in events if event["created_at"] == newest_created_at]
    if newest_created_at == state.get("last_created_at"):
        newest_gids = list(dict.fromkeys([*(state.get("last_gids") or []), *newest_gids]))
    state["last_created_at"] = newest_created_at
    state["last_gids"] = newest_gids


def restart_from_checkpoint(state: dict) -> None:
    """Drop the offset, so the next query starts at the newest event already ingested."""
    state.pop("offset", None)
    if state.get("last_created_at"):
        state["start_at"] = state["last_created_at"]


def add_fields_to_events(events: list[dict]) -> None:
    """Add the event time and the source log type to every event."""
    for event in events:
        event["_time"] = event.get("created_at")
        event["_source_log_type"] = SOURCE_LOG_TYPE


# ---------- FETCH ----------


class EventSendError(Exception):
    """Sending events to the dataset failed. Ends the fetch, so the events are fetched again next time."""


def fetch_workspace_events(
    client: Client,
    workspace_gid: str,
    state: dict,
    max_calls: int,
    send: Callable[[list[dict]], None],
    save: Callable[[], None],
) -> int:
    """Fetch the audit log events of one workspace. Every page is sent, then committed to state, then saved.

    The workspace state:
    - start_at: the start time of the current query. Set to 1 hour before the current time on the first fetch.
    - offset: the offset token Asana returned for the next page of that query.
    - last_created_at, last_gids: the newest event time ingested and the gids ingested at that time.

    A page moves the state only after send returns. If send raises, the state still points at the
    page, so it is fetched again on the next run.

    Asana keeps returning next_page for streaming even when there are no new events, so an empty
    data array, not a null next_page, ends the workspace for this fetch.
    """
    ingested = 0
    for _ in range(max_calls):
        if not state.get("start_at"):
            state["start_at"] = to_asana_time(datetime.now(UTC) - FIRST_FETCH_LOOKBACK)
        offset = state.get("offset")
        try:
            response = client.get_audit_log_events(workspace_gid, PAGE_SIZE, offset=offset, start_at=state["start_at"])
        except DemistoException as error:
            if offset and get_status_code(error) == STATUS_BAD_REQUEST:
                # Offset tokens expire. Restart from the checkpoint instead of losing events.
                demisto.info(
                    f"Asana rejected the saved offset of workspace {workspace_gid} ({error}). "
                    f"Restarting from {state.get('last_created_at') or state['start_at']}."
                )
                restart_from_checkpoint(state)
                continue
            raise

        page = response.get("data") or []
        events = remove_ingested_events(page, state)
        next_offset = (response.get("next_page") or {}).get("offset")
        page_state = copy.deepcopy(state)
        update_checkpoint(page_state, events)
        if next_offset:
            page_state["offset"] = next_offset
        else:
            restart_from_checkpoint(page_state)

        send(events)
        state.clear()
        state.update(page_state)
        save()
        ingested += len(events)
        demisto.debug(f"Workspace {workspace_gid}: {len(page)} events returned, {len(events)} new.")
        if not page or not next_offset:
            break
    return ingested


def order_workspaces(workspace_gids: list[str], first_gid: str | None) -> list[str]:
    """Rotate the workspaces so the fetch starts at first_gid, the workspace a rate limit stopped last time."""
    if first_gid not in workspace_gids:
        return workspace_gids
    index = workspace_gids.index(first_gid)
    return workspace_gids[index:] + workspace_gids[:index]


def fetch_events(client: Client, configured_workspace_gids: list[str], max_events_per_fetch: int, last_run: dict) -> int:
    """Fetch new audit log events from every workspace in scope. Returns the number of events sent.

    Each page is sent to the dataset and the state is saved right after it, so an interrupted fetch
    resumes after the last page sent. A failed send ends the fetch with an error.

    A rate-limited request (429) ends the cycle. The next cycle starts at that workspace, so the
    workspaces later in the list are not skipped every time.

    A workspace that fails is reported as a fetch error, and the others are still fetched. The fetch
    fails only when every workspace fails.
    """
    try:
        resolved_workspace_gids = resolve_workspaces(client, configured_workspace_gids)
    except DemistoException as error:
        if get_status_code(error) != STATUS_TOO_MANY_REQUESTS:
            raise
        # Same as a rate limit on the audit log: end the cycle without an error, and try again next cycle.
        demisto.info(
            f"Asana rate limit reached while listing workspaces (Retry-After: {get_retry_after(error)}). "
            "The next fetch tries again."
        )
        demisto.updateModuleHealth({"eventsPulled": 0})
        return 0

    workspaces_state: dict[str, dict] = copy.deepcopy(last_run.get("workspaces") or {})
    workspace_gids = order_workspaces(resolved_workspace_gids, last_run.get("next_workspace"))
    max_calls = get_calls_per_workspace(max_events_per_fetch, len(workspace_gids))
    next_workspace: str | None = None

    def send(events: list[dict]) -> None:
        if not events:
            return
        add_fields_to_events(events)
        try:
            # The total of the fetch is reported once at the end, so a page does not overwrite it.
            send_events_to_xsiam(events=events, vendor=VENDOR, product=PRODUCT, should_update_health_module=False)
        except Exception as error:
            raise EventSendError(f"Failed to send {len(events)} Asana audit log events: {error}") from error

    def save() -> None:
        new_last_run: dict = {"workspaces": workspaces_state}
        if next_workspace:
            new_last_run["next_workspace"] = next_workspace
        demisto.setLastRun(new_last_run)

    total = 0
    errors: dict[str, str] = {}
    try:
        for workspace_gid in workspace_gids:
            state = workspaces_state.setdefault(workspace_gid, {})
            try:
                total += fetch_workspace_events(client, workspace_gid, state, max_calls, send, save)
            except DemistoException as error:
                if get_status_code(error) == STATUS_TOO_MANY_REQUESTS:
                    demisto.info(
                        f"Asana rate limit reached at workspace {workspace_gid} (Retry-After: {get_retry_after(error)}). "
                        "The next fetch starts at this workspace."
                    )
                    next_workspace = workspace_gid
                    break
                errors[workspace_gid] = explain_error(error, workspace_gid)
                demisto.error(f"Failed to fetch the audit log of workspace {workspace_gid}: {errors[workspace_gid]}")
            except requests.exceptions.RequestException as error:
                # BaseClient does not wrap every requests error (a read timeout, for example).
                errors[workspace_gid] = f"Request to Asana failed: {error}"
                demisto.error(f"Failed to fetch the audit log of workspace {workspace_gid}: {errors[workspace_gid]}")
    finally:
        # One health update per fetch, with the total of all pages, including 0.
        demisto.updateModuleHealth({"eventsPulled": total})

    save()
    demisto.debug(f"Sent {total} events.")
    if errors and len(errors) == len(workspace_gids):
        raise DemistoException("\n".join(errors.values()))
    if errors:
        # Reported after the state and the events-pulled total are saved, so the progress of the other
        # workspaces is kept and the failed workspace is still visible in the fetch history.
        failures = "; ".join(f"workspace {workspace_gid}: {message}" for workspace_gid, message in errors.items())
        demisto.updateModuleHealth(
            f"[Fetch] Failed to fetch {len(errors)} of {len(workspace_gids)} workspaces: {failures}", is_error=True
        )
    return total


# ---------- COMMAND FUNCTIONS ----------


def check_audit_log_access(client: Client, workspace_gid: str) -> None:
    """Read one audit log event of the workspace, and raise an actionable error if it fails."""
    try:
        client.get_audit_log_events(workspace_gid, limit=1)
    except DemistoException as error:
        raise DemistoException(explain_error(error, workspace_gid)) from error


def test_module(client: Client, configured_workspace_gids: list[str]) -> str:
    """Read one audit log event from every workspace in scope."""
    for workspace_gid in resolve_workspaces(client, configured_workspace_gids):
        check_audit_log_access(client, workspace_gid)
    return "ok"


def get_workspace_events(client: Client, workspace_gid: str, limit: int, start_at: str, end_at: str | None) -> list[dict]:
    """Read up to limit events of one workspace, without any state."""
    events: list[dict] = []
    offset = None
    while len(events) < limit:
        response = client.get_audit_log_events(
            workspace_gid, min(PAGE_SIZE, limit - len(events)), offset=offset, start_at=start_at, end_at=end_at
        )
        page = response.get("data") or []
        events.extend(page)
        offset = (response.get("next_page") or {}).get("offset")
        if not page or not offset:
            break
    return events


def events_to_table(events: list[dict]) -> str:
    """Render the main fields of the events as a Markdown table."""
    rows = [
        {
            "ID": event.get("gid"),
            "Created At": event.get("created_at"),
            "Event Type": event.get("event_type"),
            "Category": event.get("event_category"),
            "Actor": (event.get("actor") or {}).get("email") or (event.get("actor") or {}).get("name"),
            "Resource": (event.get("resource") or {}).get("name"),
        }
        for event in events
    ]
    headers = ["ID", "Created At", "Event Type", "Category", "Actor", "Resource"]
    return tableToMarkdown("Asana Audit Log Events", rows, headers=headers, removeNull=False)


def get_events_command(client: Client, configured_workspace_gids: list[str], args: dict) -> CommandResults:
    """asana-get-events: read audit log events for debugging, without changing the fetch state."""
    workspace_gids = resolve_workspaces(client, parse_workspace_gids(args.get("workspace_ids")) or configured_workspace_gids)
    limit = arg_to_number(args.get("limit")) or DEFAULT_GET_EVENTS_LIMIT
    start_time = arg_to_datetime(args.get("start_time") or DEFAULT_GET_EVENTS_START_TIME, arg_name="start_time")
    end_time = arg_to_datetime(args.get("end_time"), arg_name="end_time")
    start_at = to_asana_time(start_time)  # type: ignore[arg-type]
    end_at = to_asana_time(end_time) if end_time else None
    should_push_events = argToBoolean(args.get("should_push_events", False))

    events: list[dict] = []
    for workspace_gid in workspace_gids:
        if len(events) >= limit:
            break
        events.extend(get_workspace_events(client, workspace_gid, limit - len(events), start_at, end_at))

    readable_output = events_to_table(events)
    if should_push_events and events:
        add_fields_to_events(events)
        send_events_to_xsiam(events=events, vendor=VENDOR, product=PRODUCT)

    return CommandResults(readable_output=readable_output, raw_response=events)


# ---------- MAIN FUNCTION ----------


def run_command(command: str, params: dict, args: dict) -> None:
    """Run the command. The token is brokered by the platform through the connector's connection profile."""
    if not should_use_ucp_auth():
        raise DemistoException(UCP_REQUIRED_ERROR)
    configured_workspace_gids = parse_workspace_gids(params.get("workspace_ids"))
    client = Client(server_url=normalize_server_url(params.get("url")))

    if command == "test-module":
        return_results(test_module(client, configured_workspace_gids))

    elif command == "fetch-events":
        max_events_per_fetch = get_max_events_per_fetch(params.get("max_fetch"))
        fetch_events(client, configured_workspace_gids, max_events_per_fetch, demisto.getLastRun())

    elif command == "asana-get-events":
        return_results(get_events_command(client, configured_workspace_gids, args))

    else:
        raise NotImplementedError(f"Command {command} is not implemented.")


def main() -> None:  # pragma: no cover
    """Parse the parameters and run the command."""
    command = demisto.command()
    demisto.debug(f"Command being called is {command}")
    try:
        run_command(command, demisto.params(), demisto.args())
    except Exception as e:
        demisto.error(traceback.format_exc())
        return_error(f"Failed to execute {command} command.\nError:\n{e}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
