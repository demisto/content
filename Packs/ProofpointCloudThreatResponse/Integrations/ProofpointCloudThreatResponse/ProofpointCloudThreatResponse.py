from collections.abc import Iterable
from datetime import UTC
import httpx
from typing import Any
import traceback

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401,F403
from CommonServerUserPython import *  # noqa: F401,F403
from ContentClientApiModule import *  # noqa: F401,F403

# ----------------------------------------------------------------------------- #
# Constants
# ----------------------------------------------------------------------------- #
BASE_URL = "https://threatprotection-api.proofpoint.com"
AUTH_URL = "https://auth.proofpoint.com/v1/token"
CLIENT_NAME = "ProofpointCloudThreatResponse"
INTEGRATION_NAME = "Proofpoint Cloud Threat Response"
CONTEXT_TOKEN_KEY = "access_token"
CONTEXT_EXPIRES_KEY = "token_expires_at"
TOKEN_EXPIRY_BUFFER_SEC = 60
DATE_FORMAT_API = "%Y-%m-%d %H:%M:%S"
DEFAULT_FETCH_LIMIT = 50
MAX_PAGE_SIZE = 200
SOURCE_FILTERS_ALLOWED = {"abuse_mailbox", "tap", "smart_search", "message_csv_upload"}
OTHER_FILTERS_ALLOWED = {"open_incidents", "closed_incidents", "vap"}
VERDICT_FILTERS_ALLOWED = {
    "verdict_failed",
    "verdict_low_risk",
    "verdict_manual_review",
    "verdict_threat",
}
DISPOSITION_ALLOWED = {
    "bulk",
    "clean",
    "impostor",
    "in_progress",
    "internal",
    "low_risk",
    "malware",
    "manual_review",
    "not_set",
    "phish",
    "scam",
    "simulated_phish",
    "spam",
    "suspicious",
    "tap_false_positive",
    "toad",
    "vendor",
}
CONFIDENCE_FILTERS_ALLOWED = {"confidence_high", "confidence_medium", "confidence_low"}
PRIORITY_FILTERS_ALLOWED = {"high", "medium", "low"}
OUTPUT_PREFIX = "ProofPointCloud.Incident"

# ----------------------------------------------------------------------------- #
# New-command constants (CIAC-16956)
# ----------------------------------------------------------------------------- #
WORKFLOW_OUTPUT_PREFIX = "ProofPointCloud.Workflow"
MESSAGE_OUTPUT_PREFIX = "ProofPointCloud.Message"
INCIDENT_MESSAGE_OUTPUT_PREFIX = "ProofPointCloud.Incident.Message"
SAFELIST_OUTPUT_PREFIX = "ProofPointCloud.SafeList"
BLOCKLIST_OUTPUT_PREFIX = "ProofPointCloud.BlockList"

DEFAULT_LIST_LIMIT = 50
# The Messages API returns at most 100 messages per page.
MAX_MESSAGES_PAGE_SIZE = 100
SORT_ALLOWED = {"asc", "desc"}
WORKFLOW_TYPE_ALLOWED = {"incident", "message"}
WORKFLOW_TERMINAL_STATES = {"SUCCESS", "FAILED", "CANCELLED"}
DEFAULT_POLL_INTERVAL = 30
DEFAULT_POLL_TIMEOUT = 600

# Message list filters
MESSAGE_SOURCE_FILTERS_ALLOWED = {
    "abuse_mailbox",
    "tap",
    "smart_search",
    "message_csv_upload",
    "mail_bomb",
}
MESSAGE_STATUS_FILTERS_ALLOWED = {
    "message_delivered",
    "message_unread",
    "message_read",
    "permitted_click",
}
CONFIDENCE_FILTERS_ALLOWED_MSG = CONFIDENCE_FILTERS_ALLOWED
TAP_THREAT_TYPE_FILTERS_ALLOWED = {
    "tap_threat_type_delivered_attachment_threat",
    "tap_threat_type_delivered_message_threat",
    "tap_threat_type_delivered_url_threat",
    "tap_threat_type_unprotected_url_threat",
}

# Safe/Block list entry attributes and operators
LIST_ATTRIBUTE_ALLOWED = {"from", "hfrom", "ip", "host", "helo", "rcpt"}
SAFELIST_OPERATOR_ALLOWED = {"equal", "contain", "is_in_list"}
BLOCKLIST_OPERATOR_ALLOWED = {"equal", "not_equal", "contain", "not_contain", "is_in_list"}


# ----------------------------------------------------------------------------- #
# Auth handler
# ----------------------------------------------------------------------------- #


class ProofpointCTRAuthHandler(AuthHandler):  # type: ignore[misc]  # noqa: F405
    """OAuth2 ``client_credentials`` handler for Proofpoint Cloud Threat Response.

    The handler caches the access token in the integration context using the
    :class:`ContentClientContextStore` so that subsequent invocations within
    the token TTL avoid re-authenticating.
    """

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        auth_url: str = AUTH_URL,
        context_store: "ContentClientContextStore | None" = None,  # noqa: F821
    ) -> None:
        if not client_id:
            raise ContentClientAuthenticationError(  # noqa: F405
                "Proofpoint CTR auth handler requires a non-empty Client ID."
            )
        if not client_secret:
            raise ContentClientAuthenticationError(  # noqa: F405
                "Proofpoint CTR auth handler requires a non-empty Client Secret."
            )
        self._client_id = client_id
        self._client_secret = client_secret
        self._auth_url = auth_url
        self._context_store = context_store or ContentClientContextStore(CLIENT_NAME)  # noqa: F405
        self._access_token: str | None = None
        self._expires_at: int = 0
        self._load_token_from_context()

    # ------------------------------------------------------------ persistence
    def _load_token_from_context(self) -> None:
        context = self._context_store.read()
        stored = context.get(CLIENT_NAME, {}) or {}
        self._access_token = stored.get(CONTEXT_TOKEN_KEY)
        self._expires_at = int(stored.get(CONTEXT_EXPIRES_KEY, 0))

    def _save_token_to_context(self) -> None:
        context = self._context_store.read()
        context[CLIENT_NAME] = {
            CONTEXT_TOKEN_KEY: self._access_token,
            CONTEXT_EXPIRES_KEY: self._expires_at,
        }
        self._context_store.write(context)

    def _token_is_valid(self) -> bool:
        if not self._access_token:
            return False
        return int(time.time()) < (self._expires_at - TOKEN_EXPIRY_BUFFER_SEC)  # noqa: F405

    # ------------------------------------------------------------ AuthHandler
    async def on_request(self, client: "ContentClient", request: httpx.Request) -> None:  # noqa: F821
        if not self._token_is_valid():
            self._fetch_token(client)
        request.headers["Authorization"] = f"Bearer {self._access_token}"

    async def on_auth_failure(
        self,
        client: "ContentClient",  # noqa: F821
        response: httpx.Response,
    ) -> bool:
        demisto.debug("Proofpoint CTR: auth failure, refreshing token")
        # Force a refresh on the next request.
        self._access_token = None
        self._expires_at = 0
        try:
            self._fetch_token(client)
        except ContentClientAuthenticationError:  # noqa: F405
            return False
        return True

    def _fetch_token(self, client: "ContentClient") -> None:  # noqa: F821
        """Call the Proofpoint auth endpoint and cache the resulting token."""
        demisto.debug("Proofpoint CTR: requesting a new access token")
        try:
            with httpx.Client(verify=client._verify) as http_client:
                response = http_client.post(
                    self._auth_url,
                    data={
                        "grant_type": "client_credentials",
                        "client_id": self._client_id,
                        "client_secret": self._client_secret,
                    },
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                response.raise_for_status()
                payload = response.json()
        except httpx.HTTPStatusError as exc:
            raise ContentClientAuthenticationError(  # noqa: F405
                f"Proofpoint authentication failed with status {exc.response.status_code}: {exc.response.text}",
                response=exc.response,
            ) from exc
        except Exception as exc:  # noqa: BLE001
            raise ContentClientAuthenticationError(  # noqa: F405
                f"Failed to retrieve Proofpoint access token: {exc}"
            ) from exc

        token = payload.get("access_token")
        if not token:
            raise ContentClientAuthenticationError(  # noqa: F405
                "No 'access_token' field in Proofpoint auth response."
            )
        expires_in = int(payload.get("expires_in", 3600))
        self._access_token = token
        self._expires_at = int(time.time()) + expires_in  # noqa: F405
        self._save_token_to_context()


# ----------------------------------------------------------------------------- #
# Client
# ----------------------------------------------------------------------------- #


class Client(ContentClient):  # type: ignore[misc]  # noqa: F405
    """HTTP client for Proofpoint Cloud Threat Response APIs.

    Built on top of :class:`ContentClient`, the client delegates auth, retry,
    rate-limiting and circuit-breaker concerns to the underlying ApiModule and
    only exposes the two CTR endpoints used by this integration.
    """

    def __init__(
        self,
        base_url: str,
        client_id: str,
        client_secret: str,
        verify: bool = True,
        proxy: bool = False,
    ) -> None:
        auth_handler = ProofpointCTRAuthHandler(
            client_id=client_id,
            client_secret=client_secret,
        )
        retry_policy = RetryPolicy(  # type: ignore[call-arg]  # noqa: F405
            max_attempts=4,
            retryable_status_codes=(429, 500, 502, 503, 504),
        )
        super().__init__(
            base_url=base_url,
            verify=verify,
            proxy=proxy,
            headers={"Content-Type": "application/json"},
            auth_handler=auth_handler,
            client_name=CLIENT_NAME,
            retry_policy=retry_policy,
        )

    def list_incidents(self, body: dict[str, Any]) -> dict[str, Any]:
        """Call ``POST /api/v1/tric/incidents`` with the supplied body."""
        return self._http_request(
            method="POST",
            url_suffix="/api/v1/tric/incidents",
            json_data=body,
        )

    def get_incident(self, incident_id: str) -> dict[str, Any]:
        """Call ``GET /api/v1/tric/incidents/<incident_id>``."""
        return self._http_request(
            method="GET",
            url_suffix=f"/api/v1/tric/incidents/{incident_id}",
        )

    def get_incident_messages(self, incident_id: str, body: dict[str, Any]) -> dict[str, Any]:
        """Call ``POST /api/v1/tric/incidents/<incident_id>/messages``.

        Unlike ``GET /incidents/<id>``, this endpoint also returns the messages
        linked to the incident.
        """
        return self._http_request(
            method="POST",
            url_suffix=f"/api/v1/tric/incidents/{incident_id}/messages",
            json_data=body,
            ok_codes=(200, 201),
        )

    # ------------------------------------------------------------ workflows
    def list_workflows(self, params: dict[str, Any]) -> Any:
        """Call ``GET /api/v1/tric/workflows`` with the supplied query params."""
        return self._http_request(
            method="GET",
            url_suffix="/api/v1/tric/workflows",
            params=params,
        )

    def run_workflow(self, workflow_id: str, target_ids: list[str]) -> dict[str, Any]:
        """Call ``POST /api/v1/tric/workflows/{workflow_id}/run``."""
        return self._http_request(
            method="POST",
            url_suffix=f"/api/v1/tric/workflows/{workflow_id}/run",
            json_data={"targetIds": target_ids},
        )

    def get_workflow_run(self, run_id: str) -> dict[str, Any]:
        """Call ``GET /api/v1/tric/workflows/run/{run_id}``."""
        return self._http_request(
            method="GET",
            url_suffix=f"/api/v1/tric/workflows/run/{run_id}",
        )

    # ------------------------------------------------------------ messages
    def get_message(self, message_id: str) -> dict[str, Any]:
        """Call ``GET /api/v1/tric/messages/{message_id}``."""
        return self._http_request(
            method="GET",
            url_suffix=f"/api/v1/tric/messages/{message_id}",
        )

    def list_messages(self, body: dict[str, Any]) -> dict[str, Any]:
        """Call ``POST /api/v1/tric/messages`` with the supplied body."""
        return self._http_request(
            method="POST",
            url_suffix="/api/v1/tric/messages",
            json_data=body,
        )

    def download_message(self, message_id: str) -> bytes:
        """Call ``GET /api/v1/tric/messages/{message_id}/download`` for raw EML bytes."""
        return self._http_request(
            method="GET",
            url_suffix=f"/api/v1/tric/messages/{message_id}/download",
            resp_type="content",
        )

    # ------------------------------------------------------------ incidents
    def upload_message(self, body: dict[str, Any]) -> dict[str, Any]:
        """Call ``POST /api/v1/tric/incidents/uploadMessage`` with the supplied body."""
        return self._http_request(
            method="POST",
            url_suffix="/api/v1/tric/incidents/uploadMessage",
            json_data=body,
        )

    # ------------------------------------------------------------ safe/block lists
    def get_org_safelist(self, cluster_id: str) -> dict[str, Any]:
        """Call ``GET /api/v1/emailProtection/modules/spam/orgSafeList``."""
        return self._http_request(
            method="GET",
            url_suffix="/api/v1/emailProtection/modules/spam/orgSafeList",
            params={"clusterId": cluster_id},
        )

    def modify_org_safelist(self, cluster_id: str, body: dict[str, Any]) -> Any:
        """Call ``POST /api/v1/emailProtection/modules/spam/orgSafeList``."""
        return self._http_request(
            method="POST",
            url_suffix="/api/v1/emailProtection/modules/spam/orgSafeList",
            params={"clusterId": cluster_id},
            json_data=body,
            resp_type="response",
        )

    def get_org_blocklist(self, cluster_id: str) -> dict[str, Any]:
        """Call ``GET /api/v1/emailProtection/modules/spam/orgBlockList``."""
        return self._http_request(
            method="GET",
            url_suffix="/api/v1/emailProtection/modules/spam/orgBlockList",
            params={"clusterId": cluster_id},
        )

    def modify_org_blocklist(self, cluster_id: str, body: dict[str, Any]) -> Any:
        """Call ``POST /api/v1/emailProtection/modules/spam/orgBlockList``."""
        return self._http_request(
            method="POST",
            url_suffix="/api/v1/emailProtection/modules/spam/orgBlockList",
            params={"clusterId": cluster_id},
            json_data=body,
            resp_type="response",
        )


# ----------------------------------------------------------------------------- #
# Helpers
# ----------------------------------------------------------------------------- #


def format_ctr_date(value: datetime) -> str:  # noqa: F405
    """Format a datetime as ``YYYY-MM-DD HH:MM:SS`` (UTC, no timezone suffix)."""
    if value.tzinfo is not None:
        value = value.astimezone(UTC).replace(tzinfo=None)
    return value.strftime(DATE_FORMAT_API)


def parse_ctr_date(value: str | None) -> "datetime | None":  # noqa: F405,F821
    """Parse a date string from arguments or last-run into a UTC ``datetime``."""
    if not value:
        return None
    parsed = dateparser.parse(  # noqa: F405
        value, settings={"TIMEZONE": "UTC", "RETURN_AS_TIMEZONE_AWARE": False}
    )
    if not parsed:
        raise DemistoException(f"Could not parse date value: {value!r}")  # noqa: F405
    return parsed


def _validate_allowed(values: list[str], allowed: set[str], arg_name: str) -> list[str]:
    """Raise if any item in ``values`` is not part of ``allowed``."""
    invalid = [v for v in values if v not in allowed]
    if invalid:
        raise DemistoException(  # noqa: F405
            f"Invalid value(s) for {arg_name!r}: {invalid}. Allowed: {sorted(allowed)}."
        )
    return values


def build_filters_body(
    start_time: "datetime | None" = None,  # noqa: F821
    end_time: "datetime | None" = None,  # noqa: F821
    incident_id_filters: "list[str] | None" = None,
    source_filters: "list[str] | None" = None,
    other_filters: "list[str] | None" = None,
    verdict_filters: "list[str] | None" = None,
    disposition: "list[str] | None" = None,
    confidence_filters: "list[str] | None" = None,
    priority_filters: "list[str] | None" = None,
    start_row: int = 0,
    end_row: int = DEFAULT_FETCH_LIMIT,
    sort_col: str = "createdAt",
    sort_dir: str = "desc",
) -> dict[str, Any]:
    """Build a request body for ``POST /api/v1/tric/incidents``.

    Empty/None filter lists are omitted to mirror the design's expected shape.
    """
    filters: dict[str, Any] = {}
    if start_time and end_time:
        filters["time_range_filter"] = {
            "start": format_ctr_date(start_time),
            "end": format_ctr_date(end_time),
        }
    if incident_id_filters:
        filters["incident_id_filters"] = list(incident_id_filters)
    if source_filters:
        filters["source_filters"] = _validate_allowed(list(source_filters), SOURCE_FILTERS_ALLOWED, "source_filters")
    if other_filters:
        filters["other_filters"] = _validate_allowed(list(other_filters), OTHER_FILTERS_ALLOWED, "other_filters")
    if verdict_filters:
        filters["verdict_filters"] = _validate_allowed(list(verdict_filters), VERDICT_FILTERS_ALLOWED, "verdict_filters")
    if disposition:
        filters["disposition_filters"] = _validate_allowed(list(disposition), DISPOSITION_ALLOWED, "disposition")
    if confidence_filters:
        filters["confidence_filters"] = _validate_allowed(
            list(confidence_filters), CONFIDENCE_FILTERS_ALLOWED, "confidence_filters"
        )
    if priority_filters:
        filters["priority_filters"] = _validate_allowed(list(priority_filters), PRIORITY_FILTERS_ALLOWED, "priority_filters")

    return {
        "filters": filters,
        "endRow": end_row,
        "startRow": start_row,
        "sortParams": [{"sort": sort_dir, "colId": sort_col}],
    }


def _coerce_int_arg(value: Any, default: int, name: str) -> int:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise DemistoException(f"Argument {name!r} must be an integer.") from exc  # noqa: F405


# ----------------------------------------------------------------------------- #
# Commands
# ----------------------------------------------------------------------------- #


def run_test_module(client: Client, params: dict[str, Any]) -> str:
    """Validate connectivity and (when fetching) the configured state filter."""
    if argToBoolean(params.get("isFetch", False)):  # noqa: F405
        states = argToList(params.get("fetch_states") or [])  # noqa: F405
        if not states:
            return (
                "When 'Fetch incidents' is enabled you must select at least one value in "
                "'Fetch incidents with specific states'."
            )
        if "open_incidents" in states and "closed_incidents" in states:
            return (
                "Selecting both 'open_incidents' and 'closed_incidents' in 'Fetch incidents "
                "with specific states' returns an empty result from the Proofpoint API. "
                "Please choose only one of them."
            )

    end = datetime.now(tz=UTC)  # noqa: F405
    start = end - timedelta(minutes=1)  # noqa: F405
    body = build_filters_body(start_time=start, end_time=end, start_row=0, end_row=1)
    client.list_incidents(body)
    return "ok"


def proofpoint_ctr_incidents_list_command(client: Client, args: dict[str, Any]) -> "CommandResults":  # noqa: F405,F821
    """List CTR incidents based on the supplied filter arguments."""
    start_dt = parse_ctr_date(args.get("start_time"))
    end_dt = parse_ctr_date(args.get("end_time"))
    if start_dt and not end_dt:
        end_dt = datetime.now(tz=UTC)  # noqa: F405

    limit = _coerce_int_arg(args.get("limit"), DEFAULT_FETCH_LIMIT, "limit")
    if limit < 1:
        raise DemistoException("Argument 'limit' must be a positive integer.")  # noqa: F405
    end_row = limit

    sort_dir = (args.get("sort") or "desc").lower()
    if sort_dir not in {"asc", "desc"}:
        raise DemistoException("Argument 'sort' must be one of 'asc' or 'desc'.")  # noqa: F405

    body = build_filters_body(
        start_time=start_dt,
        end_time=end_dt,
        incident_id_filters=argToList(args.get("incident_id_filters")),  # noqa: F405
        source_filters=argToList(args.get("source_filters")),  # noqa: F405
        other_filters=argToList(args.get("other_filters")),  # noqa: F405
        verdict_filters=argToList(args.get("verdict_filters")),  # noqa: F405
        disposition=argToList(args.get("disposition")),  # noqa: F405
        confidence_filters=argToList(args.get("confidence_filters")),  # noqa: F405
        priority_filters=argToList(args.get("priority_filters")),  # noqa: F405
        start_row=0,
        end_row=end_row,
        sort_dir=sort_dir,
    )

    response = client.list_incidents(body)
    incidents = response.get("incidents") or []

    hr_rows = [
        {
            "ID": inc.get("id"),
            "Created At": inc.get("createdAt"),
            "Type": (inc.get("sourcesData") or [{}])[0].get("type"),
            "State": inc.get("state"),
            "Message Count": inc.get("messageCount"),
            "Assigned Team Name": inc.get("assignedTeamName"),
            "Title": inc.get("title"),
            "Source Types": inc.get("sourceTypes"),
        }
        for inc in incidents
    ]
    readable = tableToMarkdown(  # noqa: F405
        f"{INTEGRATION_NAME} Incidents",
        hr_rows,
        headers=[
            "ID",
            "Created At",
            "Type",
            "State",
            "Message Count",
            "Assigned Team Name",
            "Title",
            "Source Types",
        ],
        removeNull=True,
    )
    return CommandResults(  # noqa: F405
        outputs_prefix=OUTPUT_PREFIX,
        outputs_key_field="id",
        outputs=incidents,
        readable_output=readable,
        raw_response=response,
    )


def proofpoint_ctr_incident_get_command(client: Client, args: dict[str, Any]) -> "CommandResults":  # noqa: F405,F821
    """Retrieve full details for one or more CTR incidents.

    The output is structured so that the top-level ``id`` field matches the
    key used by :func:`proofpoint_ctr_incidents_list_command` (``outputs_key_field="id"``).
    This allows XSOAR to enrich an existing context entry created by the list
    command rather than creating a duplicate entry.

    The enriched fields (``summary``, ``activities``, ``comments``) are merged
    into the same object alongside the flat summary fields so that the context
    entry is a superset of what the list command produced.
    """
    incident_ids = argToList(args.get("incident_id"))  # noqa: F405
    if not incident_ids:
        raise DemistoException("Argument 'incident_id' is required.")  # noqa: F405

    results: list[dict[str, Any]] = []
    hr_rows: list[dict[str, Any]] = []
    summary: dict[str, Any] = {}
    for inc_id in incident_ids:
        response = client.get_incident(inc_id)
        summary = response.get("summary") or {}

        # Flatten the summary fields to the top level so that ``id`` is a
        # top-level key.  This makes the key field consistent with the list
        # command and allows XSOAR to merge/enrich the existing context entry.
        enriched: dict[str, Any] = {
            **summary,
            "activities": response.get("activities"),
            "comments": response.get("comments"),
        }
        results.append(enriched)
        hr_rows.append(
            {
                "ID": summary.get("id") or inc_id,
                "Created At": summary.get("createdAt"),
                "State": summary.get("state"),
                "Message Count": summary.get("messageCount"),
                "Assigned Team Name": summary.get("assignedTeamName"),
                "Title": summary.get("title"),
            }
        )

    readable = tableToMarkdown(  # noqa: F405
        f"{INTEGRATION_NAME} Incident: {summary.get('displayId')}",
        hr_rows,
        headers=[
            "ID",
            "Created At",
            "State",
            "Message Count",
            "Assigned Team Name",
            "Title",
        ],
        removeNull=True,
    )
    return CommandResults(  # noqa: F405
        outputs_prefix=OUTPUT_PREFIX,
        outputs_key_field="id",
        outputs=results,
        readable_output=readable,
        raw_response=results,
    )


def proofpoint_ctr_incident_messages_list_command(client: Client, args: dict[str, Any]) -> "CommandResults":  # noqa: F405,F821
    """Retrieve an incident together with its associated messages.

    ``GET /incidents/<id>`` does not return linked messages, so this command uses
    ``POST /incidents/<id>/messages``. The API expects the UUID in the path and the
    numeric display ID in ``incident_id_filters``; the display ID is resolved from
    the incident so the user only needs to supply the UUID.

    The output enriches the existing ``ProofPointCloud.Incident`` entry (keyed by ``id``).
    """
    incident_id = args.get("incident_id")
    if not incident_id:
        raise DemistoException("Argument 'incident_id' is required.")  # noqa: F405

    limit = _coerce_int_arg(args.get("limit"), DEFAULT_LIST_LIMIT, "limit")
    if limit < 1 or limit > MAX_PAGE_SIZE:
        raise DemistoException(f"Argument 'limit' must be between 1 and {MAX_PAGE_SIZE}.")  # noqa: F405
    sort_dir = _validate_sort(args.get("sort"))

    incident_summary = client.get_incident(incident_id).get("summary") or {}
    display_id = incident_summary.get("displayId") or incident_id

    body = {
        "filters": {"incident_id_filters": [str(display_id)]},
        "startRow": 0,
        "endRow": limit,
        "sortParams": [{"sort": sort_dir, "colId": "createdAt"}],
    }
    response = client.get_incident_messages(incident_id, body)
    summary = response.get("summary") or incident_summary
    messages = response.get("messages") or []

    output = {
        **summary,
        "comments": response.get("comments") or [],
        "activities": response.get("activities") or [],
        "messages": messages,
        "total": response.get("total"),
    }

    rows = [
        {
            "ID": msg.get("id"),
            "Subject": msg.get("emailSubject"),
            "Sender": msg.get("senderAddress"),
            "Sender IP": msg.get("senderIp"),
            "Recipient": msg.get("recipientAddress"),
            "Received At": msg.get("receivedAt"),
            "Disposition": msg.get("disposition"),
            "Remediation Status": msg.get("remediationStatus"),
            "TAP Threat Types": msg.get("tapThreatTypes"),
        }
        for msg in messages
    ]
    readable = tableToMarkdown(  # noqa: F405
        f"{INTEGRATION_NAME} Incident {summary.get('displayId') or incident_id} Messages",
        rows,
        headers=[
            "ID",
            "Subject",
            "Sender",
            "Sender IP",
            "Recipient",
            "Received At",
            "Disposition",
            "Remediation Status",
            "TAP Threat Types",
        ],
        removeNull=True,
    )
    return CommandResults(  # noqa: F405
        outputs_prefix=OUTPUT_PREFIX,
        outputs_key_field="id",
        outputs=output,
        readable_output=readable,
        raw_response=response,
    )


# ----------------------------------------------------------------------------- #
# Workflows commands
# ----------------------------------------------------------------------------- #


def proofpoint_ctr_workflows_list_command(client: Client, args: dict[str, Any]) -> "CommandResults":  # noqa: F405,F821
    """List Proofpoint CTR manual workflows."""
    query_params: dict[str, Any] = {}
    enabled = args.get("enabled")
    if enabled is not None and enabled != "":
        query_params["enabled"] = argToBoolean(enabled)  # noqa: F405
    wf_type = args.get("type")
    if wf_type:
        _validate_allowed([wf_type], WORKFLOW_TYPE_ALLOWED, "type")
        query_params["type"] = wf_type

    all_results = argToBoolean(args.get("all_results", False))  # noqa: F405
    limit = _coerce_int_arg(args.get("limit"), DEFAULT_LIST_LIMIT, "limit")

    response = client.list_workflows(query_params)
    workflows = response if isinstance(response, list) else (response.get("workflows") or response.get("data") or [])
    if not all_results:
        workflows = workflows[:limit]

    hr_rows = [
        {
            "ID": wf.get("id"),
            "Name": wf.get("name"),
            "Enabled": wf.get("enabled"),
            "Type": wf.get("type"),
            "Created At": wf.get("createdAt"),
        }
        for wf in workflows
    ]
    readable = tableToMarkdown(  # noqa: F405
        f"{INTEGRATION_NAME} Workflows",
        hr_rows,
        headers=["ID", "Name", "Enabled", "Type", "Created At"],
        removeNull=True,
    )
    return CommandResults(  # noqa: F405
        outputs_prefix=WORKFLOW_OUTPUT_PREFIX,
        outputs_key_field="id",
        outputs=workflows,
        readable_output=readable,
        raw_response=response,
    )


def _workflow_run_readable(run: dict[str, Any]) -> str:
    return tableToMarkdown(  # noqa: F405
        f"{INTEGRATION_NAME} Workflow Run",
        [
            {
                "Run ID": run.get("id"),
                "State": run.get("state"),
                "Workflow ID": run.get("workflowId"),
                "Created At": run.get("createdAt"),
                "Updated At": run.get("updatedAt"),
            }
        ],
        headers=["Run ID", "State", "Workflow ID", "Created At", "Updated At"],
        removeNull=True,
    )


@polling_function(  # noqa: F405
    name="proofpoint-ctr-run-workflow",
    interval=arg_to_number(demisto.args().get("interval_in_seconds")) or DEFAULT_POLL_INTERVAL,  # noqa: F405
    timeout=arg_to_number(demisto.args().get("timeout_in_seconds")) or DEFAULT_POLL_TIMEOUT,  # noqa: F405
    requires_polling_arg=False,  # means it will always default to poll
)
def proofpoint_ctr_run_workflow_command(args: dict[str, Any], client: Client) -> "PollResult":  # noqa: F405,F821
    """Run a manual workflow and poll for the terminal state.

    Uses the Cortex XSOAR generic polling mechanism: the first invocation
    initiates the run (POST) and, when polling is enabled, schedules follow-up
    polls (GET) until ``state`` reaches a terminal value.
    """
    run_id = args.get("run_id")
    if not run_id:
        workflow_id = args.get("workflow_id")
        if not workflow_id:
            raise DemistoException("Argument 'workflow_id' is required.")  # noqa: F405
        target_ids = argToList(args.get("target_ids"))  # noqa: F405
        if not target_ids:
            raise DemistoException("Argument 'target_ids' is required.")  # noqa: F405
        run = client.run_workflow(workflow_id, target_ids)
        run_id = run.get("id")
        if not run_id:
            raise DemistoException(  # noqa: F405
                "The workflow run response did not contain a run 'id'."
            )
    else:
        run = client.get_workflow_run(run_id)

    state = run.get("state")
    command_results = CommandResults(  # noqa: F405
        outputs_prefix=WORKFLOW_OUTPUT_PREFIX,
        outputs_key_field="id",
        outputs=run,
        readable_output=_workflow_run_readable(run),
        raw_response=run,
    )

    continue_to_poll = state not in WORKFLOW_TERMINAL_STATES
    return PollResult(  # noqa: F405
        response=command_results,
        continue_to_poll=continue_to_poll,
        partial_result=command_results,
        args_for_next_run={**args, "run_id": run_id},
    )


# ----------------------------------------------------------------------------- #
# Messages commands
# ----------------------------------------------------------------------------- #


def _normalize_single_message(response: dict[str, Any]) -> dict[str, Any]:
    """Normalize the single ``GET /messages/{id}`` response to the flat snake_case
    shape used by the list endpoint and documented in the YAML outputs.

    The single-message endpoint nests the message fields under a ``details`` object
    with camelCase keys (e.g. ``emailSubject``), whereas the list endpoint returns
    flat snake_case items. This maps the former to the latter so the human-readable
    table and context outputs are consistent across both branches.
    """
    if not isinstance(response, dict):
        return response

    details = response.get("details")
    if not isinstance(details, dict):
        # Already flat (e.g. list-style item) - return as-is.
        return response

    camel_to_snake = {
        "id": "id",
        "emailSubject": "email_subject",
        "senderAddress": "sender_address",
        "recipientAddress": "recipient_address",
        "receivedAt": "received_at",
        "disposition": "disposition",
        "remediationStatus": "remediation_status",
    }
    return {snake: details.get(camel) for camel, snake in camel_to_snake.items()}


def _message_hr_rows(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "ID": msg.get("id"),
            "Subject": msg.get("email_subject"),
            "From": msg.get("sender_address"),
            "To": msg.get("recipient_address"),
            "Received": msg.get("received_at"),
            "Disposition": msg.get("disposition"),
            "Remediation Status": msg.get("remediation_status"),
        }
        for msg in messages
    ]


def build_messages_body(args: dict[str, Any]) -> dict[str, Any]:
    """Build a request body for ``POST /api/v1/tric/messages``.

    Filter keys must match the Messages API identifiers exactly: the API
    silently ignores unknown keys and returns unfiltered results.
    """
    filters: dict[str, Any] = {}
    start_dt = parse_ctr_date(args.get("start_time"))
    end_dt = parse_ctr_date(args.get("end_time"))
    if end_dt and not start_dt:
        raise DemistoException("Argument 'start_time' is required when 'end_time' is provided.")  # noqa: F405
    if start_dt and not end_dt:
        end_dt = datetime.now(tz=UTC)  # noqa: F405
    if start_dt and end_dt:
        filters["time_range_filter"] = {
            "start": format_ctr_date(start_dt),
            "end": format_ctr_date(end_dt),
        }

    if rfc := argToList(args.get("rfc_message_id")):  # noqa: F405
        filters["message_id_filters"] = rfc
    if recipients := argToList(args.get("recipient_address")):  # noqa: F405
        filters["recipient_address_filters"] = recipients
    if senders := argToList(args.get("sender_address")):  # noqa: F405
        filters["sender_address_filters"] = senders
    if subject := args.get("subject"):
        # Sent as a single-item list; not split on commas since subjects may contain them.
        filters["subject_filters"] = [subject]
    if sources := argToList(args.get("source_filters")):  # noqa: F405
        filters["source_filters"] = _validate_allowed(sources, MESSAGE_SOURCE_FILTERS_ALLOWED, "source_filters")
    if statuses := argToList(args.get("status_filters")):  # noqa: F405
        filters["status_filters"] = _validate_allowed(statuses, MESSAGE_STATUS_FILTERS_ALLOWED, "status_filters")
    if quarantine := argToList(args.get("quarantine_filters")):  # noqa: F405
        filters["quarantine_filters"] = quarantine
    if disposition := argToList(args.get("disposition_filters")):  # noqa: F405
        filters["disposition_filters"] = _validate_allowed(disposition, DISPOSITION_ALLOWED, "disposition_filters")
    if confidence := argToList(args.get("confidence_filters")):  # noqa: F405
        filters["confidence_filters"] = _validate_allowed(confidence, CONFIDENCE_FILTERS_ALLOWED, "confidence_filters")
    if verdict := argToList(args.get("verdict_filters")):  # noqa: F405
        filters["verdict_filters"] = _validate_allowed(verdict, VERDICT_FILTERS_ALLOWED, "verdict_filters")
    if tap_threat := argToList(args.get("tap_threat_id")):  # noqa: F405
        filters["tap_threat_filters"] = tap_threat
    if tap_type := argToList(args.get("tap_threat_type_filters")):  # noqa: F405
        filters["tap_threat_type_filters"] = _validate_allowed(
            tap_type, TAP_THREAT_TYPE_FILTERS_ALLOWED, "tap_threat_type_filters"
        )

    limit = _coerce_int_arg(args.get("limit"), DEFAULT_LIST_LIMIT, "limit")
    if limit < 1 or limit > MAX_MESSAGES_PAGE_SIZE:
        raise DemistoException(f"Argument 'limit' must be between 1 and {MAX_MESSAGES_PAGE_SIZE}.")  # noqa: F405
    sort_dir = _validate_sort(args.get("sort"))
    return {
        "filters": filters,
        "startRow": 0,
        "endRow": limit,
        "sortParams": [{"sort": sort_dir, "colId": "received_time"}],
    }


def _validate_sort(value: Any) -> str:
    sort_dir = str(value or "desc").lower()
    if sort_dir not in SORT_ALLOWED:
        raise DemistoException("Argument 'sort' must be one of 'asc' or 'desc'.")  # noqa: F405
    return sort_dir


def proofpoint_ctr_message_list_command(client: Client, args: dict[str, Any]) -> "CommandResults":  # noqa: F405,F821
    """Retrieve one message by UUID, or list messages by filters."""
    message_id = args.get("message_id")
    if message_id:
        response = client.get_message(message_id)
        messages = [_normalize_single_message(response)] if isinstance(response, dict) else (response or [])
    else:
        body = build_messages_body(args)
        response = client.list_messages(body)
        messages = response.get("messages") or response.get("data") or []

    readable = tableToMarkdown(  # noqa: F405
        f"{INTEGRATION_NAME} Messages",
        _message_hr_rows(messages),
        headers=["ID", "Subject", "From", "To", "Received", "Disposition", "Remediation Status"],
        removeNull=True,
    )
    return CommandResults(  # noqa: F405
        outputs_prefix=MESSAGE_OUTPUT_PREFIX,
        outputs_key_field="id",
        outputs=messages,
        readable_output=readable,
        raw_response=response,
    )


def proofpoint_ctr_message_download_command(client: Client, args: dict[str, Any]) -> dict[str, Any]:
    """Download a message as an EML file into the War Room.

    Note: this feature is currently functional only for CTR instances hosted
    in the US region.
    """
    message_id = args.get("message_id")
    if not message_id:
        raise DemistoException("Argument 'message_id' is required.")  # noqa: F405

    content = client.download_message(message_id)
    return fileResult(f"{message_id}.eml", content, file_type=EntryType.ENTRY_INFO_FILE)  # noqa: F405


# ----------------------------------------------------------------------------- #
# Incident message-upload command
# ----------------------------------------------------------------------------- #


def proofpoint_ctr_incident_upload_message_command(client: Client, args: dict[str, Any]) -> "CommandResults":  # noqa: F405,F821
    """Associate an email message with an existing CTR incident."""
    incident_id = args.get("incident_id")
    if not incident_id:
        raise DemistoException("Argument 'incident_id' is required.")  # noqa: F405
    rfc_message_id = args.get("rfc_message_id")
    if not rfc_message_id:
        raise DemistoException("Argument 'rfc_message_id' is required.")  # noqa: F405
    recipient_addresses = argToList(args.get("recipient_addresses"))  # noqa: F405
    if not recipient_addresses:
        raise DemistoException("Argument 'recipient_addresses' is required.")  # noqa: F405

    message: dict[str, Any] = {
        "rfcMessageId": rfc_message_id,
        "recipient_addresses": recipient_addresses,
    }
    if sender := args.get("sender"):
        message["sender"] = sender
    if subject := args.get("subject"):
        message["subject"] = subject
    if disposition := args.get("disposition"):
        _validate_allowed([disposition], DISPOSITION_ALLOWED, "disposition")
        message["disposition"] = disposition

    body = {"incident_id": incident_id, "message": message}
    response = client.upload_message(body)

    readable = tableToMarkdown(  # noqa: F405
        f"{INTEGRATION_NAME} Uploaded Message",
        [
            {
                "RFC Message ID": response.get("rfcMessageId") or rfc_message_id,
                "Incident ID": response.get("incident_id") or incident_id,
                "Incident Display ID": response.get("incidentDisplayId"),
                "Uploaded Recipients Count": response.get("uploadedRecipientsCount"),
            }
        ],
        headers=["RFC Message ID", "Incident ID", "Incident Display ID", "Uploaded Recipients Count"],
        removeNull=True,
    )
    return CommandResults(  # noqa: F405
        outputs_prefix=INCIDENT_MESSAGE_OUTPUT_PREFIX,
        outputs_key_field="rfcMessageId",
        outputs=response,
        readable_output=readable,
        raw_response=response,
    )


# ----------------------------------------------------------------------------- #
# Safe/Block list commands
# ----------------------------------------------------------------------------- #


def _list_entries_readable(title: str, entries: list[dict[str, Any]]) -> str:
    rows = [
        {
            "Attribute": entry.get("attribute"),
            "Operator": entry.get("operator"),
            "Value": entry.get("value"),
            "Comment": entry.get("comment"),
        }
        for entry in entries
    ]
    return tableToMarkdown(  # noqa: F405
        title,
        rows,
        headers=["Attribute", "Operator", "Value", "Comment"],
        removeNull=True,
    )


def _build_list_modify_body(action: str, args: dict[str, Any], operator_allowed: set[str]) -> dict[str, Any]:
    attribute = args.get("attribute")
    operator = args.get("operator")
    value = args.get("value")
    if not attribute or not operator or not value:
        raise DemistoException(  # noqa: F405
            "Arguments 'attribute', 'operator', and 'value' are required."
        )
    _validate_allowed([attribute], LIST_ATTRIBUTE_ALLOWED, "attribute")
    _validate_allowed([operator], operator_allowed, "operator")

    body: dict[str, Any] = {
        "action": action,
        "attribute": f"${attribute}",
        "operator": operator,
        "value": value,
    }
    if action == "add" and (comment := args.get("comment")):
        body["comment"] = comment
    return body


def proofpoint_ctr_safelist_list_command(client: Client, args: dict[str, Any]) -> "CommandResults":  # noqa: F405,F821
    """List the organizational Safe List entries."""
    cluster_id = args.get("cluster_id")
    if not cluster_id:
        raise DemistoException("Argument 'cluster_id' is required.")  # noqa: F405
    all_results = argToBoolean(args.get("all_results", False))  # noqa: F405
    limit = _coerce_int_arg(args.get("limit"), DEFAULT_LIST_LIMIT, "limit")

    response = client.get_org_safelist(cluster_id)
    entries = response.get("entries") or []
    if not all_results:
        entries = entries[:limit]

    return CommandResults(  # noqa: F405
        outputs_prefix=SAFELIST_OUTPUT_PREFIX,
        outputs_key_field="value",
        outputs=entries,
        readable_output=_list_entries_readable(f"{INTEGRATION_NAME} Safe List", entries),
        raw_response=response,
    )


def proofpoint_ctr_safelist_add_entry_command(client: Client, args: dict[str, Any]) -> "CommandResults":  # noqa: F405,F821
    """Add an entry to the organizational Safe List."""
    cluster_id = args.get("cluster_id")
    if not cluster_id:
        raise DemistoException("Argument 'cluster_id' is required.")  # noqa: F405
    body = _build_list_modify_body("add", args, SAFELIST_OPERATOR_ALLOWED)
    client.modify_org_safelist(cluster_id, body)
    return CommandResults(  # noqa: F405
        readable_output=f"The entry {args.get('value')!r} has been added to the Organizational Safe List.",
    )


def proofpoint_ctr_safelist_remove_entry_command(client: Client, args: dict[str, Any]) -> "CommandResults":  # noqa: F405,F821
    """Remove an entry from the organizational Safe List."""
    cluster_id = args.get("cluster_id")
    if not cluster_id:
        raise DemistoException("Argument 'cluster_id' is required.")  # noqa: F405
    body = _build_list_modify_body("delete", args, SAFELIST_OPERATOR_ALLOWED)
    client.modify_org_safelist(cluster_id, body)
    return CommandResults(  # noqa: F405
        readable_output=f"The entry {args.get('value')!r} has been removed from the Organizational Safe List.",
    )


def proofpoint_ctr_blocklist_list_command(client: Client, args: dict[str, Any]) -> "CommandResults":  # noqa: F405,F821
    """List the organizational Block List entries."""
    cluster_id = args.get("cluster_id")
    if not cluster_id:
        raise DemistoException("Argument 'cluster_id' is required.")  # noqa: F405
    all_results = argToBoolean(args.get("all_results", False))  # noqa: F405
    limit = _coerce_int_arg(args.get("limit"), DEFAULT_LIST_LIMIT, "limit")

    response = client.get_org_blocklist(cluster_id)
    entries = response.get("entries") or []
    if not all_results:
        entries = entries[:limit]

    return CommandResults(  # noqa: F405
        outputs_prefix=BLOCKLIST_OUTPUT_PREFIX,
        outputs_key_field="value",
        outputs=entries,
        readable_output=_list_entries_readable(f"{INTEGRATION_NAME} Block List", entries),
        raw_response=response,
    )


def proofpoint_ctr_blocklist_add_entry_command(client: Client, args: dict[str, Any]) -> "CommandResults":  # noqa: F405,F821
    """Add an entry to the organizational Block List."""
    cluster_id = args.get("cluster_id")
    if not cluster_id:
        raise DemistoException("Argument 'cluster_id' is required.")  # noqa: F405
    body = _build_list_modify_body("add", args, BLOCKLIST_OPERATOR_ALLOWED)
    client.modify_org_blocklist(cluster_id, body)
    return CommandResults(  # noqa: F405
        readable_output=f"The entry {args.get('value')!r} has been added to the Organizational Block List.",
    )


def proofpoint_ctr_blocklist_remove_entry_command(client: Client, args: dict[str, Any]) -> "CommandResults":  # noqa: F405,F821
    """Remove an entry from the organizational Block List."""
    cluster_id = args.get("cluster_id")
    if not cluster_id:
        raise DemistoException("Argument 'cluster_id' is required.")  # noqa: F405
    body = _build_list_modify_body("delete", args, BLOCKLIST_OPERATOR_ALLOWED)
    client.modify_org_blocklist(cluster_id, body)
    return CommandResults(  # noqa: F405
        readable_output=f"The entry {args.get('value')!r} has been removed from the Organizational Block List.",
    )


# ----------------------------------------------------------------------------- #
# Fetch
# ----------------------------------------------------------------------------- #


def _build_incident(enriched: dict[str, Any], list_entry: dict[str, Any]) -> dict[str, Any]:
    """Construct an XSOAR incident dict from a CTR incident payload.

    The incoming mapper references both top-level fields (``id``, ``title``,
    ``state``, ``createdAt``, ``updatedAt``, ``assignedTeamName``,
    ``sourcesData``, ``dispositions``, ``clearConfidences``) and nested paths
    (``summary.id``, ``summary.state``, ``summary.priority``,
    ``summary.assignedApplicationUserName``, ``activities[].updated_at``, etc.).

    To keep the mapper compatible regardless of whether ``fetch_enrich`` is
    enabled, this function always ensures:

    * A ``summary`` key is present in ``rawJSON`` — populated from the GET
      response when enrichment ran, or synthesised from the list-entry fields
      when it did not.
    * An ``activities`` key is present — populated from the GET response when
      enrichment ran, or an empty list otherwise (the mapper handles missing
      activity data gracefully).
    """
    # When enrichment ran, the GET response contains a nested ``summary`` dict
    # and an ``activities`` list.  When it did not, we synthesise equivalents
    # from the flat list-entry so the mapper always finds the same paths.
    if enriched:
        summary = enriched.get("summary") or {}
        activities = enriched.get("activities") or []
    else:
        # Build a synthetic summary from the list-entry fields that the mapper
        # references via ``summary.*``.
        summary = {
            "id": list_entry.get("id"),
            "displayId": list_entry.get("displayId"),
            "state": list_entry.get("state"),
            "priority": list_entry.get("priority"),
            "assignedApplicationUserName": list_entry.get("assignedUserName"),
            "assignedTeamName": list_entry.get("assignedTeamName"),
            "createdAt": list_entry.get("createdAt"),
            "updatedAt": list_entry.get("updatedAt"),
            "closedAt": list_entry.get("closedAt"),
            "title": list_entry.get("title"),
            "messageCount": list_entry.get("messageCount"),
        }
        activities = []

    occurred_raw = summary.get("createdAt") or list_entry.get("createdAt")
    occurred = occurred_raw
    parsed_occurred = parse_ctr_date(occurred_raw) if occurred_raw else None
    if parsed_occurred is not None:
        occurred = parsed_occurred.strftime("%Y-%m-%dT%H:%M:%SZ")
    incident_id = list_entry.get("id") or summary.get("id") or ""
    display_id = list_entry.get("displayId") or summary.get("displayId")

    raw: dict[str, Any] = {
        **list_entry,
        **enriched,
        # Always guarantee these keys exist so the mapper finds them.
        "summary": summary,
        "activities": activities,
    }
    return {
        "name": f"Proofpoint CTR Incident {display_id or incident_id}",
        "occurred": occurred,
        "rawJSON": json.dumps(raw),  # noqa: F405
        "dbotMirrorId": str(incident_id),
    }


def _filter_new_incidents(
    incidents: list[dict[str, Any]],
    last_fetched_ids: Iterable[str],
) -> list[dict[str, Any]]:
    """Drop incidents whose ``id`` was already ingested in the previous run."""
    seen = set(last_fetched_ids)
    return [inc for inc in incidents if inc.get("id") not in seen]


def fetch_incidents(
    client: Client,
    params: dict[str, Any],
    last_run: dict[str, Any],
) -> "tuple[dict[str, Any], list[dict[str, Any]]]":
    """Fetch CTR incidents using a sliding time window.

    The function returns a tuple ``(next_last_run, incidents)``. ``incidents``
    is the list of XSOAR incident dicts to pass to :func:`demisto.incidents`.

    When ``fetch_enrich`` is enabled in the integration parameters each fetched
    incident is enriched with full details (activities, comments, message source
    data) via an additional ``GET /api/v1/tric/incidents/{id}`` call.  This
    provides richer raw JSON immediately but multiplies API call volume by the
    number of incidents per fetch cycle.  Disable it when ingesting large
    volumes to avoid rate limits; individual incidents can always be enriched
    on demand with the ``proofpoint-ctr-incident-get`` command.
    """
    fetch_delta_minutes = _coerce_int_arg(params.get("fetch_delta"), 1, "fetch_delta")
    max_fetch = _coerce_int_arg(params.get("max_fetch"), DEFAULT_FETCH_LIMIT, "max_fetch")
    if max_fetch < 1:
        raise DemistoException("Argument 'max_fetch' must be a positive integer.")  # noqa: F405
    max_fetch = min(max_fetch, MAX_PAGE_SIZE)
    fetch_enrich = argToBoolean(params.get("fetch_enrich", False))  # noqa: F405
    fetch_states = argToList(params.get("fetch_states") or [])  # noqa: F405
    if "open_incidents" in fetch_states and "closed_incidents" in fetch_states:
        raise DemistoException(  # noqa: F405
            "Selecting both 'open_incidents' and 'closed_incidents' in 'Fetch incidents "
            "with specific states' returns an empty result from the Proofpoint API."
        )

    now = datetime.now(tz=UTC)  # noqa: F405
    last_fetch_iso = last_run.get("last_fetch")
    demisto.debug(f"Proofpoint CTR: {fetch_delta_minutes=} {max_fetch=} {fetch_states=} {last_fetch_iso=} ")

    if last_fetch_iso:
        parsed = parse_ctr_date(last_fetch_iso)
        start = parsed.replace(tzinfo=timezone.utc) if parsed and parsed.tzinfo is None else (parsed or now)
    else:
        first_fetch_param = params.get("first_fetch") or "3 days"
        first_fetch = dateparser.parse(  # noqa: F405
            first_fetch_param,
            settings={"TIMEZONE": "UTC", "RETURN_AS_TIMEZONE_AWARE": False},
        )
        if not first_fetch:
            raise DemistoException(  # noqa: F405
                f"Invalid 'First fetch timestamp' value: {first_fetch_param!r}"
            )
        start = first_fetch.replace(tzinfo=timezone.utc)

    # Apply the configured delta buffer to mitigate clock drift.
    start = start - timedelta(minutes=fetch_delta_minutes)  # noqa: F405
    if start >= now:
        start = now - timedelta(minutes=fetch_delta_minutes)  # noqa: F405
    demisto.debug(f"Proofpoint CTR: fetching incidents from {start.isoformat()} to {now.isoformat()}")

    body = build_filters_body(
        start_time=start,
        end_time=now,
        other_filters=fetch_states or None,
        start_row=0,
        end_row=max_fetch,
        sort_dir="asc",
    )
    demisto.debug(f"Proofpoint CTR: request body for list_incidents: {json.dumps(body)}")

    response = client.list_incidents(body)
    raw_incidents: list[dict[str, Any]] = response.get("incidents") or []
    demisto.debug(f"Proofpoint CTR: fetched {len(raw_incidents)} incidents from API")

    last_fetched_ids = last_run.get("last_fetched_ids") or []
    demisto.debug(f"Proofpoint CTR: last fetched incident IDs: {last_fetched_ids}")
    new_incidents = _filter_new_incidents(raw_incidents, last_fetched_ids)
    demisto.debug(f"Proofpoint CTR: {len(new_incidents)} new incidents after filtering by ID")

    xsoar_incidents: list[dict[str, Any]] = []
    processed_ids: list[str] = list(last_fetched_ids)
    latest_created_at: datetime | None = (  # noqa: F821
        parse_ctr_date(last_fetch_iso) if last_fetch_iso else None
    )

    demisto.debug(f"Proofpoint CTR: {fetch_enrich=}")
    for inc in new_incidents[:max_fetch]:
        inc_id = inc.get("id")
        if not inc_id:
            continue
        enriched: dict[str, Any] = {}
        if fetch_enrich:
            try:
                enriched = client.get_incident(inc_id)
                demisto.debug(f"Proofpoint CTR: enriched incident {inc_id} via GET /api/v1/tric/incidents/{inc_id}")
            except Exception as exc:  # noqa: BLE001
                demisto.error(f"Proofpoint CTR: failed to enrich incident {inc_id}: {exc}")
        else:
            demisto.debug(f"Proofpoint CTR: skipping enrichment for incident {inc_id} (fetch_enrich=False)")
        xsoar_incidents.append(_build_incident(enriched, inc))
        processed_ids.append(inc_id)
        created_at = parse_ctr_date(inc.get("createdAt"))
        if created_at and (latest_created_at is None or created_at > latest_created_at):
            latest_created_at = created_at

    if latest_created_at:
        # Ensure timezone-aware for consistent formatting.
        if not latest_created_at.tzinfo:
            latest_created_at = latest_created_at.replace(tzinfo=timezone.utc)
        next_last_fetch = format_ctr_date(latest_created_at)
    else:
        demisto.debug(f"Proofpoint CTR: no incidents fetched, using current time: {now} as next last_fetch")
        next_last_fetch = format_ctr_date(now)

    # Persist all fetched IDs to ensure correct deduplication across the fetch_delta overlap window.
    next_last_fetched_ids: list[str] = list({str(inc_id) for inc in raw_incidents if (inc_id := inc.get("id"))})
    if not next_last_fetched_ids:
        next_last_fetched_ids = list(processed_ids[-MAX_PAGE_SIZE:])

    next_last_run = {
        "last_fetch": next_last_fetch,
        "last_fetched_ids": next_last_fetched_ids,
    }
    demisto.debug(f"Proofpoint CTR: next last run: {next_last_run}")

    return next_last_run, xsoar_incidents


# ----------------------------------------------------------------------------- #
# Entrypoint
# ----------------------------------------------------------------------------- #


def main() -> None:  # pragma: no cover - exercised indirectly by tests
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    credentials = params.get("credentials") or {}
    client_id = credentials.get("identifier") or ""
    client_secret = credentials.get("password") or ""
    base_url = (params.get("url") or BASE_URL).rstrip("/")
    verify = not argToBoolean(params.get("insecure", False))  # noqa: F405
    proxy = argToBoolean(params.get("proxy", False))  # noqa: F405

    demisto.debug(f"Proofpoint CTR: command={command}")
    try:
        if not client_id or not client_secret:
            raise ValueError("Client ID and Client Secret must be provided.")

        client = Client(
            base_url=base_url,
            client_id=client_id,
            client_secret=client_secret,
            verify=verify,
            proxy=proxy,
        )

        if command == "test-module":
            return_results(run_test_module(client, params))  # noqa: F405
        elif command == "fetch-incidents":
            next_last_run, incidents = fetch_incidents(client, params, demisto.getLastRun() or {})
            demisto.setLastRun(next_last_run)
            demisto.incidents(incidents)
        elif command == "proofpoint-ctr-incidents-list":
            return_results(proofpoint_ctr_incidents_list_command(client, args))  # noqa: F405
        elif command == "proofpoint-ctr-incident-get":
            return_results(proofpoint_ctr_incident_get_command(client, args))  # noqa: F405
        elif command == "proofpoint-ctr-incident-messages-list":
            return_results(proofpoint_ctr_incident_messages_list_command(client, args))  # noqa: F405
        elif command == "proofpoint-ctr-workflows-list":
            return_results(proofpoint_ctr_workflows_list_command(client, args))  # noqa: F405
        elif command == "proofpoint-ctr-run-workflow":
            return_results(proofpoint_ctr_run_workflow_command(args, client=client))  # noqa: F405
        elif command == "proofpoint-ctr-message-list":
            return_results(proofpoint_ctr_message_list_command(client, args))  # noqa: F405
        elif command == "proofpoint-ctr-message-download":
            return_results(proofpoint_ctr_message_download_command(client, args))  # noqa: F405
        elif command == "proofpoint-ctr-incident-upload-message":
            return_results(proofpoint_ctr_incident_upload_message_command(client, args))  # noqa: F405
        elif command == "proofpoint-ctr-safelist-list":
            return_results(proofpoint_ctr_safelist_list_command(client, args))  # noqa: F405
        elif command == "proofpoint-ctr-safelist-add-entry":
            return_results(proofpoint_ctr_safelist_add_entry_command(client, args))  # noqa: F405
        elif command == "proofpoint-ctr-safelist-remove-entry":
            return_results(proofpoint_ctr_safelist_remove_entry_command(client, args))  # noqa: F405
        elif command == "proofpoint-ctr-blocklist-list":
            return_results(proofpoint_ctr_blocklist_list_command(client, args))  # noqa: F405
        elif command == "proofpoint-ctr-blocklist-add-entry":
            return_results(proofpoint_ctr_blocklist_add_entry_command(client, args))  # noqa: F405
        elif command == "proofpoint-ctr-blocklist-remove-entry":
            return_results(proofpoint_ctr_blocklist_remove_entry_command(client, args))  # noqa: F405
        else:
            raise NotImplementedError(f"Command {command!r} is not implemented.")
    except Exception as exc:  # noqa: BLE001
        demisto.error(traceback.format_exc())
        return_error(f"Failed to execute {command!r}. Error: {exc}")  # noqa: F405


if __name__ in ("__main__", "__builtin__", "builtins"):  # pragma: no cover
    main()
