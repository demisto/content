"""Shared code for the Cisco Webex Event Collector.

The integration itself lives in the private CiscoWebex pack and only calls `run_cisco_webex_event_collector()`.
"""

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
from CommonServerUserPython import *  # noqa
import base64
import hashlib

from dateutil import parser

""" CONSTANTS """

VENDOR = "cisco"
PRODUCT = "webex_v2"
DEFAULT_MAX_FETCH = 200
MAX_FETCH_LIMIT = 2000
ADMIN_AUDIT_EVENTS = "Admin Audit Events"
SECURITY_AUDIT_EVENTS = "Security Audit Events"
COMPLIANCE_EVENTS = "Events"

# Per event type: last_run key, API path, time-range parameter names, page size cap,
# whether the org ID is sent, and the message shown when the API returns 403.
EVENT_TYPES: dict[str, dict] = {
    ADMIN_AUDIT_EVENTS: {
        "last_run_key": "admin_audits",
        "url_suffix": "adminAudit/events",
        "from_param": "from",
        "to_param": "to",
        "page_size": 200,
        "needs_org_id": True,
        "forbidden_message": (
            "Insufficient permissions: the token lacks the audit:events_read scope. Enable it on the Webex integration "
            "and re-authorize as a Full admin. Webex does not grant this scope to other users."
        ),
    },
    SECURITY_AUDIT_EVENTS: {
        "last_run_key": "security_audits",
        "url_suffix": "admin/securityAudit/events",
        "from_param": "startTime",
        "to_param": "endTime",
        "page_size": 1000,
        "needs_org_id": True,
        "forbidden_message": (
            "Ingesting security audit telemetry requires an active Webex Pro Pack license, the Full Administrator role "
            "and the Allow user authentication data setting."
        ),
    },
    COMPLIANCE_EVENTS: {
        "last_run_key": "compliance_officer_events",
        "url_suffix": "events",
        "from_param": "from",
        "to_param": "to",
        "page_size": 1000,
        "needs_org_id": False,
        "forbidden_message": (
            "Insufficient permissions: the token lacks the spark-compliance:events_read scope, or the authorizing user "
            "does not have the Compliance officer role. Enable the scope on the Webex integration and re-authorize."
        ),
    },
}
UCP_CAPABILITY = "log-collection"
AUTHORIZATION_INCOMPLETE_MESSAGE = "Authorization incomplete. Select Authorize to approve the Webex application."
UNAUTHORIZED_MESSAGE = "Expired refresh token. Re-authorize the Webex integration."
ORG_ID_REQUIRED_MESSAGE = "Organization ID is required for Admin Audit Events and Security Audit Events."

""" HELPER FUNCTIONS """


def date_time_to_iso_format(date_time: datetime) -> str:
    """Returns the datetime as an ISO 8601 string with milliseconds and a trailing Z."""
    return f"{date_time.isoformat(timespec='milliseconds')}Z"


def add_fields_to_events(events: list[dict], event_type: str):
    """Adds the `_time` and `source_log_type` fields to every event."""
    for event in events:
        event["_time"] = event.get("created")
        event["source_log_type"] = event_type


def increase_datetime_for_next_fetch(events: list, latest_datetime_previous_fetch: str) -> str:
    """Returns the latest event `created` time (or the previous fetch time, if later) plus one millisecond."""
    latest_event = max(events, key=lambda event: parser.parse(event["created"]))
    latest_date_time = max(
        parser.parse(latest_event.get("created"), ignoretz=True), parser.parse(latest_datetime_previous_fetch, ignoretz=True)
    )
    return date_time_to_iso_format(latest_date_time + timedelta(milliseconds=1))


def collectable_event_types(event_types: list[str], org_id: str) -> list[str]:
    """Returns the event types that can be collected. Without an org ID, the audit event types are skipped."""
    if org_id:
        return event_types
    skipped = [event_type for event_type in event_types if EVENT_TYPES[event_type]["needs_org_id"]]
    if skipped:
        demisto.debug(f"No Organization ID configured, skipping: {skipped}")
    return [event_type for event_type in event_types if not EVENT_TYPES[event_type]["needs_org_id"]]


def describe_error(event_type: str, error: Exception) -> str:
    """Maps an API error to the verification message for the given event type."""
    if isinstance(error, UcpException):
        return AUTHORIZATION_INCOMPLETE_MESSAGE
    status_code = getattr(getattr(error, "res", None), "status_code", None)
    if status_code == 401:
        return UNAUTHORIZED_MESSAGE
    if status_code == 403:
        return f"{EVENT_TYPES[event_type]['forbidden_message']}{webex_message(error)}"
    return str(error)


def webex_message(error: Exception) -> str:
    """Returns Webex's own error message (and tracking ID) from the response, to explain an ambiguous 403."""
    try:
        body = error.res.json()  # type: ignore[attr-defined]
    except Exception:
        return ""
    message = body.get("message") or "; ".join(e.get("description", "") for e in body.get("errors", []) if isinstance(e, dict))
    tracking_id = body.get("trackingId")
    details = ", ".join(part for part in (message, f"tracking ID {tracking_id}" if tracking_id else "") if part)
    return f" (Webex: {details})" if details else ""


def fingerprint(secret: str) -> str:
    """Returns a short, non-reversible fingerprint of a secret, so logs can show which token was used."""
    return hashlib.sha256(secret.encode()).hexdigest()[:12] if secret else "none"


def decode_org_id(org_id: str) -> str:
    """Returns the decoded Webex org ID (for example ciscospark://us/ORGANIZATION/<uuid>), or the input as-is."""
    try:
        return base64.b64decode(org_id + "=" * (-len(org_id) % 4)).decode()
    except Exception:
        return org_id


def ucp_token_summary() -> str:
    """Describes the Log Collection token the platform returns, without exposing any secret value."""
    try:
        method_id = get_ucp_method_unique_id(UCP_CAPABILITY)
        credentials = get_ucp_credentials(method_id)
    except Exception as e:
        return f"unavailable ({type(e).__name__}: {e})"
    data = credentials.get("oauth2", credentials)
    metadata = {
        key: value
        for key, value in data.items()
        if not any(word in key.lower() for word in ("token", "secret", "password", "key", "code"))
    }
    access_token = data.get("access_token", "")
    return (
        f"method={method_id} credential_keys={sorted(credentials)} token_sha256={fingerprint(access_token)} "
        f"token_length={len(access_token)} token_type={data.get('token_type')} metadata={metadata}"
    )


def log_api_diagnostics(event_type: str, error: Exception) -> None:
    """Logs the exact request sent and the response received for a failed call, with the token fingerprinted."""
    response = getattr(error, "res", None)
    if response is None:
        demisto.info(f"[CiscoWebexDiag] {event_type}: no HTTP response ({type(error).__name__}: {error})")
        return
    request = response.request
    sent_token = (request.headers.get("Authorization") or "").partition(" ")[2]
    demisto.info(
        f"[CiscoWebexDiag] {event_type}: {request.method} {request.url} -> {response.status_code} "
        f"sent_token_sha256={fingerprint(sent_token)} trackingid={response.headers.get('trackingid')} "
        f"response_headers={dict(response.headers)} body={response.text[:1000]}"
    )


""" CLIENT CLASS """


class Client(BaseClient):
    """Webex API client. The OAuth access token is injected by BaseClient from the connector's authorization profile."""

    def __init__(self, base_url: str, verify: bool, proxy: bool, org_id: str):
        super().__init__(base_url=base_url, verify=verify, proxy=proxy)
        self.org_id = org_id

    def _resolve_ucp_capability(self):
        """Always use the Log Collection authorization profile, never another capability's profile on the connector."""
        return UCP_CAPABILITY, None

    def get_events(self, event_type: str, from_date: str, limit: int, next_url: str = "") -> requests.Response:
        """Returns one page of events, either from `next_url` or for the given time range."""
        if next_url:
            return self._http_request(method="GET", full_url=next_url, resp_type="response")
        config = EVENT_TYPES[event_type]
        params = {
            config["from_param"]: from_date,
            config["to_param"]: date_time_to_iso_format(datetime.utcnow()),
            "max": min(limit, config["page_size"]),
        }
        if config["needs_org_id"]:
            params["orgId"] = self.org_id
        return self._http_request(method="GET", url_suffix=config["url_suffix"], params=params, resp_type="response")


""" COMMAND FUNCTIONS """


def get_events_with_pagination(
    client: Client, event_type: str, from_date: str, limit: int, next_url: str = ""
) -> tuple[list, str]:
    """Collects events page by page (following the `Link: next` header) until `limit` is reached."""
    response = client.get_events(event_type, from_date, limit, next_url)
    events: list[dict] = response.json().get("items", [])

    while (next_url := demisto.get(response.links, "next.url", "")) and len(events) < limit:
        response = client.get_events(event_type, from_date, limit, next_url)
        events.extend(response.json().get("items", []))

    add_fields_to_events(events, event_type)
    return events, next_url


def test_module(client: Client, event_types: list[str]) -> str:
    """Queries every selected event type and reports a specific error line for each one that fails."""
    if not event_types:
        raise DemistoException("Select at least one event type.")

    event_types = collectable_event_types(event_types, client.org_id)
    if not event_types:
        raise DemistoException(ORG_ID_REQUIRED_MESSAGE)
    from_date = date_time_to_iso_format(datetime.utcnow() - timedelta(hours=1))
    errors = []
    for event_type in event_types:
        try:
            client.get_events(event_type, from_date, limit=1)
        except Exception as e:
            log_api_diagnostics(event_type, e)
            errors.append(f"{event_type}: {describe_error(event_type, e)}")
    if errors:
        demisto.info(f"[CiscoWebexDiag] org_id={decode_org_id(client.org_id)} base_url={client._base_url} {ucp_token_summary()}")
        raise DemistoException("\n".join(errors))
    return "ok"


def get_events_command(client: Client, event_type: str, args: dict) -> tuple[CommandResults, list]:
    """Returns the events of one event type for manual review."""
    if EVENT_TYPES[event_type]["needs_org_id"] and not client.org_id:
        raise DemistoException(ORG_ID_REQUIRED_MESSAGE)
    from_date = args.get("since_datetime") or date_time_to_iso_format(datetime.utcnow() - timedelta(hours=3))
    limit = arg_to_number(args.get("limit")) or 5
    events, _ = get_events_with_pagination(client, event_type, from_date, limit)
    return CommandResults(readable_output=tableToMarkdown(event_type, events)), events


def fetch_events(client: Client, last_run: dict, max_fetch: int, event_types: list[str]) -> tuple[list, dict]:
    """
    Fetches each selected event type from its own checkpoint. A failure in one event type is logged and
    leaves that type's checkpoint unchanged, without blocking the other types.
    """
    all_events: list[dict] = []
    first_fetch = date_time_to_iso_format(datetime.utcnow() - timedelta(weeks=1))
    demisto.debug(f"Starting fetch with last_run: {last_run}")

    for event_type in collectable_event_types(event_types, client.org_id):
        key = EVENT_TYPES[event_type]["last_run_key"]
        type_run = last_run.setdefault(key, {"since_datetime": first_fetch, "next_url": ""})
        since_datetime = type_run["since_datetime"]
        try:
            events, next_url = get_events_with_pagination(
                client, event_type, since_datetime, max_fetch, type_run.get("next_url", "")
            )
        except Exception as e:
            log_api_diagnostics(event_type, e)
            demisto.error(f"Failed fetching {event_type}: {describe_error(event_type, e)}")
            continue
        type_run["next_url"] = next_url
        if events:
            type_run["since_datetime"] = increase_datetime_for_next_fetch(events, since_datetime)
            all_events.extend(events)

    demisto.debug(f"Fetched {len(all_events)} events, next last_run: {last_run}")
    return all_events, last_run


""" ENTRY POINT FOR THE INTEGRATION """


def run_cisco_webex_event_collector() -> None:  # pragma: no cover
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    max_fetch = arg_to_number(params.get("max_fetch")) or DEFAULT_MAX_FETCH
    if not 0 < max_fetch <= MAX_FETCH_LIMIT:
        max_fetch = DEFAULT_MAX_FETCH
    event_types = [event_type for event_type in argToList(params.get("event_types")) if event_type in EVENT_TYPES]

    demisto.debug(f"Command being called is {command}")
    try:
        client = Client(
            base_url=urljoin(params.get("base_url") or "https://webexapis.com", "/v1/"),
            verify=not argToBoolean(params.get("insecure", False)),
            proxy=argToBoolean(params.get("proxy", False)),
            org_id=params.get("org_id", ""),
        )
        command_to_event_type = {
            "cisco-webex-v2-get-admin-audit-events": ADMIN_AUDIT_EVENTS,
            "cisco-webex-v2-get-security-audit-events": SECURITY_AUDIT_EVENTS,
            "cisco-webex-v2-get-compliance-officer-events": COMPLIANCE_EVENTS,
        }

        if command == "test-module":
            return_results(test_module(client, event_types))

        elif command in command_to_event_type:
            command_results, events = get_events_command(client, command_to_event_type[command], args)
            if argToBoolean(args.get("should_push_events", False)):
                send_events_to_xsiam(events, vendor=VENDOR, product=PRODUCT)
            return_results(command_results)

        elif command == "fetch-events":
            events, next_run = fetch_events(client, demisto.getLastRun() or {}, max_fetch, event_types)
            send_events_to_xsiam(events, vendor=VENDOR, product=PRODUCT)
            demisto.setLastRun(next_run)

        else:
            raise NotImplementedError(f'Command "{command}" was not implemented.')

    except Exception as e:
        return_error(f"Failed to execute {command} command.\nError:\n{str(e)}")
