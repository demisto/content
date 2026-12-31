import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

from CiscoMerakiApiModule import *

""" Imports """
import hashlib
import http
import json
import time
import traceback
import urllib.parse
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

""" Constants """

VENDOR = "cisco"
PRODUCT = "meraki"
GET_EVENTS_COMMAND = "cisco-meraki-get-events"
DEFAULT_MAX_EVENTS_PER_TYPE = 10000
FIRST_FETCH_LOOKBACK = timedelta(hours=1)
NETWORK_CACHE_TTL = timedelta(hours=24)
# Upper bound on the pages read for one event type, network or network list in one cycle.
MAX_PAGES_PER_CYCLE = 100
# Network events stop starting new (network, product type) targets once this time has passed since the fetch started,
# so the run sends its events and saves its state before the fetch times out.
FETCH_TIME_BUDGET = timedelta(minutes=3)
# Client errors that do not mean a saved page link is invalid (auth and rate limit), so the link is kept.
LINK_KEPT_STATUS_CODES = {401, 403, 429}
BOUNDARY_TOLERANCE = timedelta(seconds=1)
MERAKI_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
NETWORK_EVENTS_PRODUCT_TYPES = {"appliance", "camera", "cellularGateway", "switch", "systemsManager", "wireless"}

CONFIGURATION_CHANGES = "configuration_changes"
NETWORK_EVENTS = "network_events"
API_REQUESTS = "api_requests"
APPLIANCE_SECURITY_EVENTS = "appliance_security_events"


@dataclass(frozen=True)
class WindowedEventType:
    """An organization-level event type fetched by a [t0, t1] time window and Link-header pagination."""

    name: str
    display: str
    url_template: str
    time_field: str
    max_page_size: int
    max_lookback: timedelta
    extra_params: tuple[tuple[str, str], ...] = ()


# Registry of the organization-level, time-windowed event types. Add an entry to support a new type.
WINDOWED_EVENT_TYPES: dict[str, WindowedEventType] = {
    CONFIGURATION_CHANGES: WindowedEventType(
        name=CONFIGURATION_CHANGES,
        display="Configuration changes",
        url_template="organizations/{organization_id}/configurationChanges",
        time_field="ts",
        # The API accepts perPage up to 100,000, so a per-type limit up to that size is fetched in a single request.
        max_page_size=100000,
        max_lookback=timedelta(days=365),
    ),
    API_REQUESTS: WindowedEventType(
        name=API_REQUESTS,
        display="API requests",
        url_template="organizations/{organization_id}/apiRequests",
        time_field="ts",
        max_page_size=1000,
        max_lookback=timedelta(days=31),
    ),
    APPLIANCE_SECURITY_EVENTS: WindowedEventType(
        name=APPLIANCE_SECURITY_EVENTS,
        display="Appliance security events",
        url_template="organizations/{organization_id}/appliance/security/events",
        time_field="ts",
        max_page_size=1000,
        max_lookback=timedelta(days=365),
        extra_params=(("sortOrder", "ascending"),),
    ),
}
NETWORK_EVENTS_DISPLAY = "Network events"
NETWORK_EVENTS_TIME_FIELD = "occurredAt"
NETWORK_EVENTS_MAX_PAGE_SIZE = 1000

# Display names (the `event_types` param / argument values) mapped to internal names.
EVENT_TYPE_DISPLAY_TO_NAME = {
    **{event_type.display: name for name, event_type in WINDOWED_EVENT_TYPES.items()},
    NETWORK_EVENTS_DISPLAY: NETWORK_EVENTS,
}
EVENT_TYPE_TIME_FIELDS = {
    **{name: event_type.time_field for name, event_type in WINDOWED_EVENT_TYPES.items()},
    NETWORK_EVENTS: NETWORK_EVENTS_TIME_FIELD,
}


""" Helpers """


def utc_now() -> datetime:
    return datetime.now(UTC)


def format_meraki_time(value: datetime) -> str:
    return value.astimezone(UTC).strftime(MERAKI_TIME_FORMAT)


def parse_meraki_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def event_hash(event: dict[str, Any]) -> str:
    """Meraki events carry no unique ID, so duplicates at window boundaries are detected by hashing the full event."""
    return hashlib.sha256(json.dumps(event, sort_keys=True, default=str).encode()).hexdigest()


def boundary_hashes(events: list[dict[str, Any]], time_field: str, boundary: datetime) -> list[str]:
    """Hashes of the events whose timestamp is within the boundary tolerance of the next window start."""
    hashes = []
    for event in events:
        event_time = parse_meraki_time(event.get(time_field))
        if event_time and event_time >= boundary - BOUNDARY_TOLERANCE:
            hashes.append(event_hash(event))
    return hashes


def next_link(links: dict[str, Any]) -> str | None:
    return dict_safe_get(links, ["next", "url"])


def is_rejected_link(exc: DemistoException) -> bool:
    """Whether the API rejected a saved page link for good (a client error), rather than a transient failure."""
    status_code = exc.res.status_code if exc.res is not None else None
    return status_code is not None and 400 <= status_code < 500 and status_code not in LINK_KEPT_STATUS_CODES


def parse_event_types(raw_event_types: Any) -> list[str]:
    """Map the display names of the event types param/argument to internal names (all types when empty)."""
    selected = argToList(raw_event_types) or list(EVENT_TYPE_DISPLAY_TO_NAME)
    unknown = [value for value in selected if value not in EVENT_TYPE_DISPLAY_TO_NAME]
    if unknown:
        raise DemistoException(
            f"Unknown event types: {', '.join(unknown)}. Valid values: {', '.join(EVENT_TYPE_DISPLAY_TO_NAME)}."
        )
    return [EVENT_TYPE_DISPLAY_TO_NAME[value] for value in selected]


def enrich_events(events: list[dict[str, Any]], event_type: str) -> list[dict[str, Any]]:
    """Add the `_time` and `_source_log_type` fields used by XSIAM to every event."""
    time_field = EVENT_TYPE_TIME_FIELDS[event_type]
    for event in events:
        event["_time"] = event.get(time_field)
        event["_source_log_type"] = event_type
    return events


""" Client """


class CiscoMerakiEventCollectorClient(MerakiBaseClient):
    """Meraki Dashboard API client for the event collector. Credentials are brokered by the Cisco Meraki connector."""

    def __init__(self, organization_id: str, **kwargs) -> None:
        super().__init__(**kwargs)
        self.organization_id = organization_id

    def get_page(self, url_suffix: str, params: dict[str, Any] | None = None) -> tuple[Any, dict[str, Any]]:
        """GET the first page of a paginated endpoint.

        Returns:
            tuple[Any, dict[str, Any]]: The JSON body and the relationship links of the response.
        """
        response: requests.Response = self._http_request(method="GET", url_suffix=url_suffix, params=params, resp_type="response")
        demisto.debug(f"[API] GET {url_suffix} returned {response.status_code}; next page available: {'next' in response.links}.")
        return response.json(), response.links

    def list_networks(self) -> list[dict[str, Any]]:
        page, links = self.get_page(url_suffix=f"organizations/{self.organization_id}/networks", params={"perPage": 100000})
        networks: list[dict[str, Any]] = list(page or [])
        for _ in range(MAX_PAGES_PER_CYCLE - 1):
            next_url = next_link(links)
            if not next_url:
                break
            page, links = self.call_link(next_url)
            networks.extend(page or [])
        else:
            demisto.debug(f"[API] Stopped listing networks after {MAX_PAGES_PER_CYCLE} pages.")
        return networks


""" Fetchers """


def fetch_windowed_events(
    client: CiscoMerakiEventCollectorClient,
    event_type: WindowedEventType,
    state: dict[str, Any],
    max_events: int,
    now: datetime,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Fetch one organization-level event type for the current cycle.

    A cycle either resumes a saved `next_url` inside its saved window, or opens a new window
    [last t1 (or now - 1 hour), now] clamped to the type's maximum lookback.
    The cycle never returns more than `max_events`: when the limit is reached in the middle of a page,
    the rest of that page is left for the next cycle, which requests the same page again and skips
    the events already sent (`page_skip`).

    Returns:
        tuple: The new events and the next state for this type.
    """
    log_prefix = f"[Fetch][{event_type.name}]"
    previous_hashes = set(state.get("boundary_hashes") or [])
    # Hashes of the events at the window end, gathered over every cycle of the window: with newest-first results
    # they are sent in the first cycle, and the next window (which starts at this window end) must drop them.
    window_end_hashes = set(state.get("window_end_hashes") or [])
    next_url = state.get("next_url")
    skip = 0
    page: Any = None
    links: dict[str, Any] = {}
    current_url = ""
    resumed = False
    if next_url:
        window_start, window_end = state["window_start"], state["window_end"]
        if next_url.startswith(client._base_url):
            try:
                page, links = client.call_link(next_url)
                resumed = True
            except DemistoException as exc:
                if not is_rejected_link(exc):
                    raise
                demisto.info(f"{log_prefix} The saved page link was rejected: {exc}")
        if resumed:
            skip = int(state.get("page_skip") or 0)
            current_url = next_url
            demisto.debug(f"{log_prefix} Resumed the saved window {window_start} - {window_end} (skipping {skip} sent events).")
        else:
            demisto.info(
                f"{log_prefix} Reopening the window {window_start} - {window_end} from its first page;"
                " events already sent from this window may be sent again."
            )
    else:
        earliest = now - event_type.max_lookback
        start = parse_meraki_time(state.get("last_window_end")) or (now - FIRST_FETCH_LOOKBACK)
        window_start, window_end = format_meraki_time(max(start, earliest)), format_meraki_time(now)
    if not resumed:
        params = {
            "t0": window_start,
            "t1": window_end,
            "perPage": max(Client.MIN_PAGE_SIZE, min(event_type.max_page_size, max_events)),
            **dict(event_type.extra_params),
        }
        url_suffix = event_type.url_template.format(organization_id=client.organization_id)
        current_url = f"{client._base_url.rstrip('/')}/{url_suffix}?{urllib.parse.urlencode(params)}"
        demisto.debug(f"{log_prefix} Opening the window {window_start} - {window_end} (perPage {params['perPage']}).")
        page, links = client.get_page(url_suffix=url_suffix, params=params)

    events: list[dict[str, Any]] = []
    duplicates = 0
    pages = 1
    resume_skip = 0
    while pages <= MAX_PAGES_PER_CYCLE:
        raw_events = list(page or [])
        for index in range(skip, len(raw_events)):
            if len(events) >= max_events:
                # Trim: the rest of this page is fetched again next cycle, skipping what was sent.
                resume_skip = index
                break
            if event_hash(raw_events[index]) in previous_hashes:
                duplicates += 1
            else:
                events.append(raw_events[index])
        skip = 0
        if resume_skip:
            next_url = current_url
            break
        next_url = next_link(links)
        if not next_url or len(events) >= max_events or pages >= MAX_PAGES_PER_CYCLE:
            # On the page limit the saved next_url resumes the window next cycle.
            break
        current_url = next_url
        page, links = client.call_link(next_url)
        pages += 1

    window_end_time = parse_meraki_time(window_end) or now
    window_end_hashes.update(boundary_hashes(events, event_type.time_field, window_end_time))
    if next_url:
        demisto.debug(
            f"{log_prefix} Reached the limit of {max_events} events or {MAX_PAGES_PER_CYCLE} pages; saving the page link"
            f" (skip {resume_skip}) to resume next cycle."
        )
        new_state = {
            "next_url": next_url,
            "page_skip": resume_skip,
            "window_start": window_start,
            "window_end": window_end,
            "boundary_hashes": list(previous_hashes),
            "window_end_hashes": sorted(window_end_hashes),
            "last_window_end": state.get("last_window_end"),
        }
    else:
        new_state = {
            "last_window_end": window_end,
            "boundary_hashes": sorted(window_end_hashes),
        }
    demisto.debug(f"{log_prefix} Fetched {len(events)} events from {pages} page(s), dropped {duplicates} duplicates.")
    return events, new_state


def get_network_targets(
    client: CiscoMerakiEventCollectorClient, network_ids: list[str], state: dict[str, Any], now: datetime
) -> tuple[list[tuple[str, str]], dict[str, Any]]:
    """Return the (network ID, product type) pairs to fetch, using a network list cached for 24 hours.

    Returns:
        tuple: The targets and the updated network cache.
    """
    cache = state.get("network_cache") or {}
    cached_at = parse_meraki_time(cache.get("updated_at"))
    if not cached_at or now - cached_at > NETWORK_CACHE_TTL:
        demisto.debug("[Network Cache] The cache is missing or expired; refreshing the network list.")
        networks = [
            {"id": network["id"], "productTypes": network.get("productTypes") or []} for network in client.list_networks()
        ]
        cache = {"updated_at": format_meraki_time(now), "networks": networks}
        demisto.debug(f"[Network Cache] Cached {len(networks)} networks.")
    else:
        demisto.debug(f"[Network Cache] Using {len(cache.get('networks') or [])} cached networks from {cache.get('updated_at')}.")

    networks = cache.get("networks") or []
    if network_ids:
        known_ids = {network["id"] for network in networks}
        unknown_ids = [network_id for network_id in network_ids if network_id not in known_ids]
        if unknown_ids:
            demisto.info(f"Ignoring network IDs not found in organization {client.organization_id}: {', '.join(unknown_ids)}")
        networks = [network for network in networks if network["id"] in network_ids]

    targets = [
        (network["id"], product_type)
        for network in networks
        for product_type in network["productTypes"]
        if product_type in NETWORK_EVENTS_PRODUCT_TYPES
    ]
    return targets, cache


def fetch_network_events(
    client: CiscoMerakiEventCollectorClient,
    network_ids: list[str],
    state: dict[str, Any],
    max_events: int,
    now: datetime,
    errors: list[str] | None = None,
    deadline: float | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Fetch network events, keeping one cursor per (network, product type).

    The type's budget is shared across networks; the starting network rotates every cycle so that
    no network is starved. A failing (network, product type) keeps its cursor and does not stop the others.

    Args:
        errors (list[str] | None): Collects one message per failing (network, product type).
        deadline (float | None): A `time.monotonic()` value. Once it has passed, no new target is started;
            the cursors of the finished targets are kept and the next cycle starts at the first target not reached.

    Returns:
        tuple: The new events and the next state for this type.
    """
    previous_cache_time = parse_meraki_time((state.get("network_cache") or {}).get("updated_at"))
    targets, network_cache = get_network_targets(client, network_ids, state, now)
    cursors: dict[str, Any] = dict(state.get("cursors") or {})
    # Fix the start of every target on first sight, so a target not reached this cycle does not slide to now - 1 hour.
    # A network found on a cache refresh starts at the previous refresh, so events since it was added are not skipped.
    # `seed_start` and `ending_before` are set only by cisco-meraki-get-events.
    cache_refreshed = network_cache.get("updated_at") == format_meraki_time(now)
    if state.get("seed_start"):
        first_start = state["seed_start"]
    elif cache_refreshed and previous_cache_time:
        first_start = format_meraki_time(previous_cache_time)
    else:
        first_start = format_meraki_time(now - FIRST_FETCH_LOOKBACK)
    for network_id, product_type in targets:
        cursors[f"{network_id}:{product_type}"] = cursors.get(f"{network_id}:{product_type}") or {"starting_after": first_start}
    rotation = state.get("rotation", 0) % len(targets) if targets else 0
    next_rotation = rotation + 1
    events: list[dict[str, Any]] = []

    for position, (network_id, product_type) in enumerate(targets[rotation:] + targets[:rotation]):
        remaining = max_events - len(events)
        if remaining <= 0:
            break
        if deadline is not None and time.monotonic() >= deadline:
            next_rotation = rotation + position
            demisto.info(
                f"[Fetch][{NETWORK_EVENTS}] The fetch time budget ran out after {position} of {len(targets)} targets;"
                " the next cycle continues from the next target."
            )
            break
        key = f"{network_id}:{product_type}"
        try:
            network_events, cursors[key] = fetch_single_network_events(
                client, network_id, product_type, cursors[key], remaining, now, state.get("ending_before")
            )
        except Exception as exc:  # noqa: BLE001 - one failing network must not stop the others
            message = f"network {network_id} ({product_type}): {exc}"
            demisto.error(f"[Fetch][{NETWORK_EVENTS}] Failed to fetch {message}")
            if errors is not None:
                errors.append(message)
            continue
        events.extend(network_events)

    active_keys = {f"{network_id}:{product_type}" for network_id, product_type in targets}
    new_state = {
        "network_cache": network_cache,
        "cursors": {key: value for key, value in cursors.items() if key in active_keys},
        "rotation": next_rotation % len(targets) if targets else 0,
    }
    demisto.debug(f"[Fetch][{NETWORK_EVENTS}] Fetched {len(events)} events from {len(targets)} network/product targets.")
    return events, new_state


def fetch_single_network_events(
    client: CiscoMerakiEventCollectorClient,
    network_id: str,
    product_type: str,
    cursor: dict[str, Any],
    max_events: int,
    now: datetime,
    ending_before: str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    previous_hashes = set(cursor.get("boundary_hashes") or [])
    starting_after = cursor.get("starting_after") or format_meraki_time(now - FIRST_FETCH_LOOKBACK)
    params = {
        "productType": product_type,
        "startingAfter": starting_after,
        "perPage": max(Client.MIN_PAGE_SIZE, min(NETWORK_EVENTS_MAX_PAGE_SIZE, max_events)),
    }
    if ending_before:
        params["endingBefore"] = ending_before
    events: list[dict[str, Any]] = []
    page, links = client.get_page(url_suffix=f"networks/{network_id}/events", params=params)
    for page_number in range(1, MAX_PAGES_PER_CYCLE + 1):
        page_events = (page or {}).get("events") or []
        events.extend(event for event in page_events if event_hash(event) not in previous_hashes)
        next_url = next_link(links)
        # On the page limit the cursor moves to the newest kept event, so the rest is fetched next cycle.
        if not next_url or not page_events or len(events) >= max_events or page_number >= MAX_PAGES_PER_CYCLE:
            break
        page, links = client.call_link(next_url)
    # The cursor moves only to the newest kept event, so trimmed events are fetched next cycle.
    # Assumes the API returns events oldest first.
    events = events[:max_events]

    demisto.debug(
        f"[Fetch][{NETWORK_EVENTS}] Network {network_id} ({product_type}): {len(events)} events after {starting_after}."
    )
    if not events:
        return [], cursor

    event_times = [t for t in (parse_meraki_time(event.get(NETWORK_EVENTS_TIME_FIELD)) for event in events) if t]
    latest = max(event_times, default=None) or parse_meraki_time(starting_after) or now
    new_hashes = set(boundary_hashes(events, NETWORK_EVENTS_TIME_FIELD, latest))
    previous_start = parse_meraki_time(starting_after)
    # The cursor is truncated to the second, so the next request returns the cursor's second again. While the cursor
    # stays inside the boundary, the events sent in earlier cycles at that second are still returned: keep their hashes.
    if previous_start and previous_start >= latest - BOUNDARY_TOLERANCE:
        new_hashes |= previous_hashes
    new_cursor = {
        "starting_after": format_meraki_time(latest),
        "boundary_hashes": sorted(new_hashes),
    }
    return events, new_cursor


def fetch_one_event_type(
    client: CiscoMerakiEventCollectorClient,
    event_type: str,
    network_ids: list[str],
    type_state: dict[str, Any],
    max_events: int,
    now: datetime,
    errors: list[str],
    deadline: float | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Fetch one event type. The state is bound to the organization and base URL, and starts fresh when either changes,
    so saved page links and the network cache never point at another organization or region."""
    scope = {"organization_id": client.organization_id, "base_url": client._base_url}
    changed = [key for key, value in scope.items() if type_state.get(key) not in (None, value)]
    if changed:
        demisto.info(f"[Fetch][{event_type}] The {' and '.join(changed)} changed; starting this event type fresh.")
        type_state = {}
    if event_type == NETWORK_EVENTS:
        events, new_state = fetch_network_events(client, network_ids, type_state, max_events, now, errors, deadline)
    else:
        events, new_state = fetch_windowed_events(client, WINDOWED_EVENT_TYPES[event_type], type_state, max_events, now)
    return events, {**new_state, **scope}


def fetch_events_by_type(
    client: CiscoMerakiEventCollectorClient,
    event_types: list[str],
    network_ids: list[str],
    last_run: dict[str, Any],
    max_events_per_type: int,
    now: datetime | None = None,
    deadline: float | None = None,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any], list[str]]:
    """Fetch every selected event type with its own, independent budget and state.

    A failing event type keeps its previous state and does not stop the other types.

    Returns:
        tuple: The enriched events per type, the next last run and the error messages (empty when all succeeded).
    """
    now = now or utc_now()
    events_by_type: dict[str, list[dict[str, Any]]] = {}
    # Keep state only for the selected types, so a type selected again later starts fresh instead of backfilling.
    next_run = {name: value for name, value in last_run.items() if name in event_types}
    errors: list[str] = []

    for event_type in event_types:
        try:
            events, next_run[event_type] = fetch_one_event_type(
                client, event_type, network_ids, last_run.get(event_type) or {}, max_events_per_type, now, errors, deadline
            )
        except Exception as exc:  # noqa: BLE001 - one failing event type must not stop the others
            demisto.error(f"[Fetch][{event_type}] Failed; keeping the previous state for this type: {exc}")
            errors.append(f"{event_type}: {exc}")
            events = []
        events_by_type[event_type] = enrich_events(events, event_type)
    return events_by_type, next_run, errors


""" Commands """


def collector_test_module(client: CiscoMerakiEventCollectorClient) -> str:
    """Test the credential and endpoint region only.

    The connector runs the test on the Connection step, before the Organization ID is entered,
    so this must not depend on it.
    """
    try:
        client.check_connectivity()
    except DemistoException as exc:
        if exc.res is not None and exc.res.status_code == http.HTTPStatus.UNAUTHORIZED:
            return "Authorization Error: invalid credentials."
        if exc.res is not None and exc.res.status_code == http.HTTPStatus.NOT_FOUND:
            return "The endpoint region is invalid."
        raise
    demisto.debug("[Test Module] The Cisco Meraki API is reachable with the configured credential.")
    return "ok"


def require_organization_id(client: CiscoMerakiEventCollectorClient) -> None:
    if not client.organization_id:
        raise DemistoException("The Organization ID parameter is required.")


def get_events_command(
    client: CiscoMerakiEventCollectorClient, args: dict[str, Any], network_ids: list[str]
) -> list[CommandResults | str]:
    """Fetch events on demand, without changing the fetch state. For development and debugging only."""
    event_types = parse_event_types(args.get("event_types"))
    limit = arg_to_number(args.get("limit")) or 10
    start_time = arg_to_datetime(args.get("start_time") or "1 hour", required=True)
    end_time = arg_to_datetime(args.get("end_time")) if args.get("end_time") else None
    now = end_time.astimezone(UTC) if end_time else utc_now()
    seed = format_meraki_time(start_time)  # type: ignore[arg-type]
    seeded_last_run = {
        **{name: {"last_window_end": seed} for name in WINDOWED_EVENT_TYPES},
        NETWORK_EVENTS: {"seed_start": seed, "ending_before": format_meraki_time(end_time) if end_time else None},
    }
    events_by_type, _, errors = fetch_events_by_type(client, event_types, network_ids, seeded_last_run, limit, now)

    results: list[CommandResults | str] = []
    for event_type, events in events_by_type.items():
        results.append(
            CommandResults(
                readable_output=tableToMarkdown(f"Cisco Meraki {event_type} events", events, removeNull=True),
                raw_response=events,
            )
        )
    if argToBoolean(args.get("should_push_events", False)):
        send_events_to_xsiam([event for events in events_by_type.values() for event in events], vendor=VENDOR, product=PRODUCT)
    if errors:
        results.append(CommandResults(readable_output=format_fetch_errors(errors), entry_type=EntryType.ERROR))
    return results


def format_fetch_errors(errors: list[str]) -> str:
    return "Some Cisco Meraki event types failed and will be retried next cycle:\n" + "\n".join(f"- {e}" for e in errors)


def fetch_events_command(
    client: CiscoMerakiEventCollectorClient, event_types: list[str], network_ids: list[str], max_events_per_type: int
) -> None:
    """Fetch, send and save state for every type that succeeded, then raise if any type or network failed.

    Raises:
        DemistoException: After the successful events were sent and the state saved, when any type or network failed.
    """
    last_run = demisto.getLastRun() or {}
    deadline = time.monotonic() + FETCH_TIME_BUDGET.total_seconds()
    events_by_type, next_run, errors = fetch_events_by_type(
        client, event_types, network_ids, last_run, max_events_per_type, deadline=deadline
    )
    events = [event for type_events in events_by_type.values() for event in type_events]
    demisto.debug(
        f"[Fetch] Sending {len(events)} events to XSIAM: { {name: len(value) for name, value in events_by_type.items()} }"
    )
    send_events_to_xsiam(events, vendor=VENDOR, product=PRODUCT)
    demisto.setLastRun(next_run)
    demisto.debug(f"[Fetch] Saved the last run for {len(next_run)} event types.")
    if errors:
        raise DemistoException(format_fetch_errors(errors))


""" Entry point """


def main() -> None:
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()
    demisto.debug(f"[Main] Command being called is {command}")

    try:
        if not should_use_ucp_auth():
            raise DemistoException(
                "This integration gets its credential from the Cisco Meraki connector. Configure it from the connector page."
            )
        organization_id = params.get("organization_id") or ""
        network_ids = argToList(params.get("network_ids"))
        client = CiscoMerakiEventCollectorClient(organization_id=organization_id, base_url=resolve_meraki_base_url(params))

        if command == "test-module":
            return_results(collector_test_module(client))
        elif command == "fetch-events":
            require_organization_id(client)
            fetch_events_command(
                client,
                parse_event_types(params.get("event_types")),
                network_ids,
                arg_to_number(params.get("max_events_per_type")) or DEFAULT_MAX_EVENTS_PER_TYPE,
            )
        elif command == GET_EVENTS_COMMAND:
            require_organization_id(client)
            return_results(get_events_command(client, args, network_ids))
        else:
            raise NotImplementedError(f"Command {command} is not implemented.")
    except Exception as e:
        demisto.error(traceback.format_exc())
        return_error(f"Failed to execute {command} command.\nError:\n{e}")


""" Entry Point """

if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
