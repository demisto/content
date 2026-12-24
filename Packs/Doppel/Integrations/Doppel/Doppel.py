import demistomock as demisto
from CommonServerPython import *
from CommonServerUserPython import *

import json
import time
import traceback
from datetime import datetime, timedelta, UTC

"""Doppel for Cortex XSOAR (aka Demisto)

This integration contains features to mirror the alerts from Doppel to create incidents in XSOAR
and the commands to perform different updates on the alerts
"""

import urllib3
from typing import Any, Callable  # noqa: UP035
from urllib.parse import urlsplit

# Disable insecure warnings
urllib3.disable_warnings()

""" CONSTANTS """
XSOAR_DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
DOPPEL_API_DATE_FORMAT = "%Y-%m-%dT%H:%M:%S"
DOPPEL_PAYLOAD_DATE_FORMAT = "%Y-%m-%dT%H:%M:%S.%f"
MIRROR_DIRECTION = {
    "None": None,
    "Incoming": "In",
    "Outgoing": "Out",
    "Incoming And Outgoing": "Both",
}
DOPPEL_ALERT = "Doppel Alert"
DOPPEL_INCIDENT = "Doppel Incident"
DEFAULT_RETRY_TOTAL = 3
DEFAULT_RETRY_BACKOFF_FACTOR = 2
DEFAULT_RETRY_STATUS_LIST = [429, 500, 502, 503, 504]
# Doppel's get-alerts API caps a page at 200 results; request the max to drain backlogs in fewer calls.
DOPPEL_MAX_PAGE_SIZE = 200
# Fallback when max_fetch is blank/invalid.
DEFAULT_MAX_FETCH = 10
# Hard ceiling on pages pulled in a single fetch run, so a misbehaving API can never spin forever.
MAX_FETCH_PAGES_PER_RUN = 1000
# Map Doppel alert severities to XSOAR incident severities (0 = Unknown).
SEVERITY_MAP = {"low": 1, "medium": 2, "high": 3, "critical": 4}
# Doppel products selectable in the "Select products to fetch" parameter (keep in sync with Doppel.yml).
FETCH_PRODUCTS = ("domains", "social_media", "mobile_apps", "ecommerce", "crypto", "email", "paid_ads", "telco", "darkweb")
# Doppel pages through at most the first 50,000 results of an alert search. It refuses a larger
# search (a time-filtered search that matches more alerts, or a page offset that reaches the
# limit) with HTTP 422 and this code in the response body.
RESULT_WINDOW_EXCEEDED_CODE = "result_window_exceeded"
# lastRun key that holds the upper time limit of a fetch range while a refused backlog is read.
# It is written only after Doppel refused a fetch search, and removed once that range is read.
FETCH_WINDOW_END_KEY = "fetch_window_end"
# Last four digits of a leaked card in a dark web alert's entity_content. The alert list names
# the key card_last_4 and a single alert names it card_last4; the incoming mapper reads the first.
CARD_LAST_FOUR_KEY = "card_last_4"
CARD_LAST_FOUR_ALIAS = "card_last4"

# Queue states that mean the alert needs attention again. When Doppel's Revival
# Monitoring reopens an alert (same alert id, no new row), it lands in doppel_review
# or actioned; needs_confirmation is included because it also requires customer action.
ACTIVE_QUEUE_STATES = {"doppel_review", "actioned", "needs_confirmation"}

# Client attribution sent with every Doppel API request (usage attribution only; the header
# is optional server-side and never affects request handling). The version is the pack
# version and must be bumped on each release (pack_metadata.json is not readable at runtime).
PACK_VERSION = "1.6.0"
CLIENT_ATTRIBUTION = f"xsoar/{PACK_VERSION}"

# --- API V2 (OAuth 2.0 client credentials) constants ---
API_VERSION_V1 = "v1"
API_VERSION_V2 = "v2"
OAUTH_TOKEN_PATH = "/oauth/token"
OAUTH_AUDIENCE = "doppel-external"
# Key under which the minted token is cached in the integration context.
OAUTH_CONTEXT_KEY = "oauth_token"
# Tracks which screenshot version (GCS blob path) was last attached per alert, so
# re-signed URLs for an unchanged screenshot never produce duplicate file entries.
SCREENSHOT_VERSIONS_CONTEXT_KEY = "screenshot_versions"
SCREENSHOT_VERSIONS_MAX_TRACKED = 5000
# Tokens are valid for 24h; refresh a bit early so a token never expires mid-request.
OAUTH_EXPIRY_SAFETY_MARGIN_SECONDS = 300
# Fallback if the token response omits expires_in (documented value: 86400 = 24h).
OAUTH_DEFAULT_EXPIRES_IN_SECONDS = 86400


""" CLIENT CLASS """


class Client(BaseClient):
    """Client class to interact with the service API

    This Client implements API calls, and does not contain any XSOAR logic.
    Should only do requests and return data.
    It inherits from BaseClient defined in CommonServer Python.
    Most calls use _http_request() that handles proxy, SSL verification, etc.
    For this  implementation, no special attributes defined
    """

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        user_api_key: str | None = None,
        organization_code: str | None = None,
        verify: bool | None = None,
        proxy: bool | None = None,
        retry_total: int = DEFAULT_RETRY_TOTAL,
        retry_backoff_factor: int = DEFAULT_RETRY_BACKOFF_FACTOR,
        retry_status_list: list[int] = DEFAULT_RETRY_STATUS_LIST,
        api_version: str = API_VERSION_V1,
        oauth_client_id: str | None = None,
        oauth_client_secret: str | None = None,
        token_url: str | None = None,
    ) -> None:
        super().__init__(base_url, verify=verify, proxy=proxy)

        self._api_version = api_version
        self._oauth_client_id = oauth_client_id
        self._oauth_client_secret = oauth_client_secret
        self._token_url = token_url

        self._headers = {
            "accept": "application/json",
            "x-doppel-client": CLIENT_ATTRIBUTION,
            "User-Agent": f"doppel-{CLIENT_ATTRIBUTION}",
        }
        if api_version == API_VERSION_V2:
            # The Authorization: Bearer header is attached lazily per request
            # (see _http_request) so the token is only minted when needed.
            pass
        else:
            self._headers["x-api-key"] = api_key
            if user_api_key:
                self._headers["x-user-api-key"] = user_api_key
            if organization_code:
                self._headers["x-organization-code"] = organization_code

        # Store retry configuration on the client and leverage BaseClient._http_request parameters
        self._retries = retry_total
        self._backoff_factor = retry_backoff_factor
        self._status_list_to_retry = retry_status_list

        demisto.debug(
            f"Initialized HTTP client (api_version={api_version}) using BaseClient._http_request retry params: "
            f"total={retry_total}, backoff_factor={retry_backoff_factor}, status_list={retry_status_list}"
        )

    def _http_request(self, *args: Any, **kwargs: Any) -> Any:
        """Wrap BaseClient._http_request with V2 bearer-token handling.

        For V1 this is a pass-through. For V2, a valid cached token is attached
        as a Bearer header; on a 401 (token revoked or expired early) the cache
        is invalidated and the request is retried exactly once with a fresh token.
        """
        if self._api_version != API_VERSION_V2:
            return super()._http_request(*args, **kwargs)

        self._headers["Authorization"] = f"Bearer {self._get_oauth_token()}"
        try:
            return super()._http_request(*args, **kwargs)
        except DemistoException as e:
            status_code = getattr(getattr(e, "res", None), "status_code", None)
            if status_code != 401:
                raise
            demisto.debug("Received 401 with cached OAuth token; minting a fresh token and retrying once.")
            self._invalidate_cached_token()
            self._headers["Authorization"] = f"Bearer {self._mint_oauth_token()}"
            return super()._http_request(*args, **kwargs)

    def _get_oauth_token(self) -> str:
        """Return a valid access token, reusing the integration-context cache when possible.

        Token caching is NOT an optimization: Doppel's token endpoint allows only a
        handful of successful mints per client per hour, so every code path must go
        through this cache. Do not replace this with a mint-per-request call.
        """
        cached = (get_integration_context() or {}).get(OAUTH_CONTEXT_KEY) or {}
        access_token = cached.get("access_token")
        expiry_epoch = arg_to_number(cached.get("expiry_epoch")) or 0
        if access_token and int(time.time()) < expiry_epoch:
            return access_token
        return self._mint_oauth_token()

    def _mint_oauth_token(self) -> str:
        """Mint a new access token via the client-credentials flow and cache it."""

        def _token_error_handler(response: requests.Response) -> None:
            if response.status_code == 429:
                retry_after = response.headers.get("Retry-After", "3600")
                raise DemistoException(
                    f"Doppel token request limit reached (a few successful token requests are allowed per hour "
                    f"per Client ID). Retry after {retry_after} seconds. If this recurs, check whether other "
                    f"tools share this Client ID and mint tokens aggressively."
                )
            if response.status_code in (401, 403):
                raise DemistoException(
                    "Authorization Error while requesting an OAuth token: make sure the Client ID and "
                    "Client Secret are correctly set."
                )
            raise DemistoException(f"Failed to obtain an OAuth token: {response.status_code} {response.text}")

        # Call super() directly: going through self._http_request would try to
        # attach a Bearer token and recurse back into this method.
        response = super()._http_request(
            method="POST",
            full_url=self._token_url,
            headers={
                "accept": "application/json",
                "Content-Type": "application/json",
                "x-doppel-client": CLIENT_ATTRIBUTION,
                "User-Agent": f"doppel-{CLIENT_ATTRIBUTION}",
            },
            json_data={
                "client_id": self._oauth_client_id,
                "client_secret": self._oauth_client_secret,
                "audience": OAUTH_AUDIENCE,
                "grant_type": "client_credentials",
            },
            resp_type="response",
            ok_codes=(200,),
            error_handler=_token_error_handler,
        )
        token_data = response.json()
        access_token = token_data.get("access_token")
        if not access_token:
            raise DemistoException("The Doppel token endpoint returned a response without an access_token.")

        expires_in = arg_to_number(token_data.get("expires_in")) or OAUTH_DEFAULT_EXPIRES_IN_SECONDS
        expiry_epoch = int(time.time()) + expires_in - OAUTH_EXPIRY_SAFETY_MARGIN_SECONDS
        context = get_integration_context() or {}
        context[OAUTH_CONTEXT_KEY] = {"access_token": access_token, "expiry_epoch": expiry_epoch}
        set_integration_context(context)
        demisto.debug(f"Minted a new OAuth token; cached until epoch {expiry_epoch}.")
        return access_token

    def _invalidate_cached_token(self) -> None:
        context = get_integration_context() or {}
        if context.pop(OAUTH_CONTEXT_KEY, None) is not None:
            set_integration_context(context)

    def get_alert(self, id: str, entity: str) -> dict[str, Any]:
        """Return the alert's details when provided the Alert ID or Entity as input

        :type id: ``str``
        :param id: Alert id for which we need to fetch details

        :type entity: ``str``
        :param entity: Alert id for which we need to fetch details

        :return: dict as with alert's details
        :rtype: ``dict``
        """
        params: dict = {}
        if id:
            params["id"] = id
        if entity:
            params["entity"] = entity

        response_content = self._http_request(
            method="GET",
            url_suffix="alert",
            params=params,
            retries=self._retries,
            backoff_factor=self._backoff_factor,
            status_list_to_retry=self._status_list_to_retry,
        )
        return response_content

    def download_screenshot(self, signed_url: str) -> bytes:
        """Download the alert screenshot binary from its pre-signed GCS URL.

        The URL is authenticated by its own signature, so this call deliberately goes
        through ``super()._http_request`` (bypassing the V2 bearer-token wrapper) with
        explicit minimal headers: Doppel API keys or OAuth tokens must never be sent
        to the storage host.

        :type signed_url: ``str``
        :param signed_url: The pre-signed screenshot URL from an alert payload.

        :return: The raw image bytes.
        :rtype: ``bytes``
        """
        if urlsplit(signed_url).scheme != "https":
            raise DemistoException(f"Refusing to download screenshot over a non-HTTPS URL: {signed_url}")
        return super()._http_request(
            method="GET",
            full_url=signed_url,
            headers={"Accept": "*/*"},
            resp_type="content",
            retries=self._retries,
            backoff_factor=self._backoff_factor,
            status_list_to_retry=self._status_list_to_retry,
        )

    def update_alert(
        self,
        queue_state: str,
        entity_state: str,
        alert_id: str | None = None,
        entity: str | None = None,
        comment: str | None = None,
    ) -> dict[str, Any]:
        """
        Updates an existing alert using either the alert ID or the entity.

        :param queue_state: The queue state to update to.
        :param entity_state: The entity state to update to.
        :param alert_id: The alert ID (optional).
        :param entity: The entity (optional).
        :param comment: The comment (optional).
        :return: JSON response containing the updated alert.
        """
        if alert_id and entity:
            raise ValueError("Only one of 'alert_id' or 'entity' can be specified, not both.")
        if not alert_id and not entity:
            raise ValueError("Either 'alert_id' or 'entity' must be specified.")

        api_name = "alert"
        api_url = f"{self._base_url}/{api_name}"
        params = {}
        if alert_id:
            params["id"] = alert_id
        elif entity:
            params["entity"] = entity
        payload = {"queue_state": queue_state, "entity_state": entity_state, "comment": comment}

        response_content = self._http_request(
            method="PUT",
            full_url=api_url,
            params=params,
            json_data=payload,
            retries=self._retries,
            backoff_factor=self._backoff_factor,
            status_list_to_retry=self._status_list_to_retry,
        )
        return response_content

    def get_alerts(self, params: dict[str, Any]) -> dict[str, Any]:
        """
        Fetches multiple alerts based on query parameters.

        :param params: A dictionary of query parameters to apply to the request.
        :return: A list of dictionaries containing alert details.
        """
        api_name = "alerts"
        api_url = f"{self._base_url}/{api_name}"
        # Filter out None values
        filtered_params = {k: v for k, v in params.items() if v is not None}

        demisto.debug(f"API Request Params: {filtered_params}")

        response_content = self._http_request(
            method="GET",
            full_url=api_url,
            params=filtered_params,
            retries=self._retries,
            backoff_factor=self._backoff_factor,
            status_list_to_retry=self._status_list_to_retry,
        )
        return response_content

    def create_alert(self, entity: str) -> dict[str, Any]:
        api_name = "alert"
        api_url = f"{self._base_url}/{api_name}"
        response_content = self._http_request(
            method="POST",
            full_url=api_url,
            json_data={"entity": entity},
            retries=self._retries,
            backoff_factor=self._backoff_factor,
            status_list_to_retry=self._status_list_to_retry,
        )
        return response_content

    def create_abuse_alert(self, entity: str) -> dict[str, Any]:
        api_name = "alert/abuse"
        api_url = f"{self._base_url}/{api_name}"
        response_content = self._http_request(
            method="POST",
            full_url=api_url,
            json_data={"entity": entity},
            retries=self._retries,
            backoff_factor=self._backoff_factor,
            status_list_to_retry=self._status_list_to_retry,
        )
        return response_content


""" HELPER FUNCTIONS """


def _align_card_last_four(row: dict[str, Any]) -> dict[str, Any]:
    """
    Give a credit card leak row the ``card_last_4`` key the incoming mapper reads.

    Doppel names the last four digits ``card_last_4`` in the alert list (fetch) and ``card_last4``
    on a single alert (incoming mirroring). The original key is kept.
    """
    if CARD_LAST_FOUR_ALIAS in row and CARD_LAST_FOUR_KEY not in row:
        return {**row, CARD_LAST_FOUR_KEY: row[CARD_LAST_FOUR_ALIAS]}
    return row


def _normalize_entity_content_for_grid(entity_content: Any) -> list[dict[str, Any]]:
    """
    Convert Doppel entity_content into a list of row dicts for the incident fields.

    Domains alerts nest fields under ``root_domain``; the XSOAR grid field expects a list of
    flat objects whose keys match the grid columns (domain, registrar, ip_address, ...).
    Dark web alerts nest the leak under ``cred_leaks`` or ``credit_card_leaks``; the incoming
    mapper reads the leak fields from the first row.
    """
    return [_align_card_last_four(row) for row in _entity_content_rows(entity_content)]


def _entity_content_rows(entity_content: Any) -> list[dict[str, Any]]:
    """Return Doppel entity_content as a list of flat row dicts."""
    if not entity_content:
        return []
    if isinstance(entity_content, list):
        return [row for row in entity_content if isinstance(row, dict)]
    if not isinstance(entity_content, dict):
        return []

    root_domain = entity_content.get("root_domain")
    if isinstance(root_domain, dict):
        return [root_domain]
    # Other product shapes: unwrap a single nested dict when present
    nested_dicts = [value for value in entity_content.values() if isinstance(value, dict)]
    if len(nested_dicts) == 1:
        return [nested_dicts[0]]
    # Already a flat row (no nested objects): use it as-is so no data is dropped
    if not nested_dicts:
        return [entity_content]
    return []


def _normalize_queue_state(value: Any) -> str:
    """Normalize a queue-state-ish string ("Doppel Review" / "doppel_review") for comparison."""
    return str(value or "").strip().lower().replace(" ", "_")


def _ensure_aware(dt):
    """Treat naive datetimes as UTC so aware/naive comparisons cannot raise."""
    if dt and dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


def _reopen_entry_if_revived(updated_doppel_alert: dict, audit_logs: Any, last_update) -> dict | None:
    """Return a dbotIncidentReopen entry when the alert re-entered an active queue after last_update.

    Doppel's Revival Monitoring reopens the same alert (e.g. a parked domain going live, or a
    taken-down domain coming back) by moving it into an active queue. Without this entry, a
    closed XSOAR incident would only get silent field updates and the revival would be missed.
    The reopen fires only on a transition observed in the audit trail *after* the incident's
    last sync, so an incident closed by an analyst while the alert simply stays active is not
    reopened on every mirror cycle.
    """
    queue_state = _normalize_queue_state(updated_doppel_alert.get("queue_state"))
    if queue_state not in ACTIVE_QUEUE_STATES or not last_update or not isinstance(audit_logs, list):
        return None

    last_update = _ensure_aware(last_update)
    for audit_log in audit_logs:
        if not isinstance(audit_log, dict) or _normalize_queue_state(audit_log.get("value")) != queue_state:
            continue
        try:
            log_time = _ensure_aware(arg_to_datetime(str(audit_log.get("timestamp")), required=False))
        except ValueError:
            continue
        if log_time and log_time > last_update:
            demisto.debug(
                f"Doppel - Alert moved into active queue {queue_state!r} at {audit_log.get('timestamp')}; sending reopen entry."
            )
            return {"Type": EntryType.NOTE, "Contents": {"dbotIncidentReopen": True}, "ContentsFormat": EntryFormat.JSON}
    return None


def _screenshot_blob_path(screenshot_url: str) -> str:
    """Return the stable identity of a screenshot: host + object path, without the signature.

    Doppel signs screenshot URLs fresh on every API response (the signature and expiry
    live in the query string), while the underlying GCS object path only changes when a
    genuinely new screenshot version is captured. Stripping the query string therefore
    yields a stable dedup key across re-signed URLs.
    """
    parts = urlsplit(screenshot_url)
    return f"{parts.netloc}{parts.path}"


def _screenshot_version_label(blob_path: str) -> str:
    """Short human-readable version label: the GCS object basename."""
    return blob_path.rsplit("/", 1)[-1] or blob_path


def _screenshot_file_name(alert_id: str, blob_path: str) -> str:
    """Version-stamped file name so successive screenshot versions coexist in the War Room."""
    base = _screenshot_version_label(blob_path)
    if "." not in base:
        base = f"{base}.png"
    return f"{alert_id}-screenshot-{base}"


def _get_tracked_screenshot_versions() -> dict[str, str]:
    return (get_integration_context() or {}).get(SCREENSHOT_VERSIONS_CONTEXT_KEY) or {}


def _track_screenshot_version(alert_id: str, blob_path: str) -> None:
    """Record the attached screenshot version, pruning the oldest entries beyond the cap."""
    context = get_integration_context() or {}
    versions: dict[str, str] = context.get(SCREENSHOT_VERSIONS_CONTEXT_KEY) or {}
    versions.pop(alert_id, None)  # re-insert to refresh recency (dicts keep insertion order)
    versions[alert_id] = blob_path
    while len(versions) > SCREENSHOT_VERSIONS_MAX_TRACKED:
        versions.pop(next(iter(versions)))
    context[SCREENSHOT_VERSIONS_CONTEXT_KEY] = versions
    set_integration_context(context)


def _attach_screenshot_if_new(
    client: Client, alert_id: str, screenshot_url: str | None, force: bool = False
) -> tuple[dict[str, Any] | None, str | None, str]:
    """Download and build a file entry when the alert's screenshot version is new.

    Shared by the ``doppel-get-alert-screenshot`` command (manual/playbook trigger) and
    incoming mirroring (opt-in auto-attach): fetch happens seconds after the URL is
    signed, so the 60-minute signed-URL expiry can never bite, and the file bytes are
    stored durably in XSOAR itself.

    :return: (file entry or None, blob path or None, human-readable message)
    """
    if not screenshot_url:
        return None, None, f"Alert {alert_id} has no screenshot available."
    blob_path = _screenshot_blob_path(screenshot_url)
    version = _screenshot_version_label(blob_path)
    if not force and _get_tracked_screenshot_versions().get(alert_id) == blob_path:
        return None, blob_path, f"Screenshot for alert {alert_id} is already current (version {version}); nothing attached."
    image_bytes = client.download_screenshot(screenshot_url)
    file_entry = fileResult(_screenshot_file_name(alert_id, blob_path), image_bytes)
    _track_screenshot_version(alert_id, blob_path)
    return file_entry, blob_path, f"Attached screenshot version {version} for alert {alert_id}."


def _get_remote_updated_incident_data_with_entry(
    client: Client, doppel_alert_id: str, last_update_str: str, attach_screenshots: bool = False
):
    """
    Retrieves updated incident data from the remote system based on the given alert ID and last update timestamp.

    Args:
        client (Client):
            An instance of the Client class used to interact with the remote Doppel API.
        doppel_alert_id (str):
            The unique identifier of the alert in the remote system.
        last_update_str (str):
            A string representing the last update timestamp in ISO 8601 format (e.g., "2025-01-19T08:44:52Z").

    Returns:
        dict[str, Any]:
            A dictionary containing the updated incident details, including entries related to the alert.
    """

    # A never-synced incident carries "0001-01-01T00:00:00Z" (no microseconds), which the
    # previous strict strptime call could not parse, so the first sync never completed.
    # The timestamp is only informational here (the server already filtered this incident as
    # modified via get-modified-remote-data), so a parse failure must not block the sync.
    try:
        last_update = arg_to_datetime(last_update_str, required=False)
    except ValueError:
        last_update = None
    if not last_update:
        demisto.debug(f"Doppel - Could not parse lastUpdate timestamp {last_update_str!r}; syncing anyway.")

    demisto.debug(f"Getting Remote Data for {doppel_alert_id} which was last updated on: {last_update}")
    updated_doppel_alert = client.get_alert(id=doppel_alert_id, entity="")
    demisto.debug(f"Received alert data for {doppel_alert_id}")
    if not updated_doppel_alert:
        demisto.debug(f"Doppel - No alert data returned for {doppel_alert_id}.")
        return None, []
    updated_doppel_alert["id"] = doppel_alert_id

    # Shape entity_content for the grid incident field (mapper expects a list of row dicts).
    if "entity_content" in updated_doppel_alert:
        updated_doppel_alert["entity_content"] = _normalize_entity_content_for_grid(updated_doppel_alert.get("entity_content"))

    # Attach the most recent audit-log event as a War Room note when available, but never
    # let a missing/empty audit trail discard the field updates themselves.
    entries: list = []
    audit_logs = updated_doppel_alert.get("audit_logs")
    demisto.debug(f"The alert contains {len(audit_logs) if isinstance(audit_logs, list) else 0} audit logs")
    if isinstance(audit_logs, list) and audit_logs and all(isinstance(log, dict) for log in audit_logs):
        # ISO-8601 timestamps sort lexicographically, so string comparison is safe and avoids
        # strptime failures on entries without microseconds.
        most_recent_audit_log = max(audit_logs, key=lambda audit_log: str(audit_log.get("timestamp") or ""))
        demisto.debug(f"Most recent audit log is {most_recent_audit_log}")
        entries = [{"Type": EntryType.NOTE, "Contents": most_recent_audit_log, "ContentsFormat": EntryFormat.JSON, "Note": True}]

    # Revived alerts (Revival Monitoring moved the alert back into an active queue) must
    # reopen a closed incident instead of silently updating its fields.
    reopen_entry = _reopen_entry_if_revived(updated_doppel_alert, audit_logs, last_update)
    if reopen_entry:
        entries.append(reopen_entry)

    # Opt-in: attach the alert screenshot as a durable file entry when its version changed.
    # A failed download must never block the field sync itself.
    if attach_screenshots:
        try:
            screenshot_entry, _, message = _attach_screenshot_if_new(
                client, doppel_alert_id, updated_doppel_alert.get("screenshot_url")
            )
            demisto.debug(f"Doppel - {message}")
            if screenshot_entry:
                entries.append(screenshot_entry)
        except Exception as e:
            demisto.debug(f"Doppel - Failed to attach screenshot for {doppel_alert_id}: {e}")

    # Log only the alert id and the entry count: the alert can hold leaked credentials.
    demisto.debug(f"Successfully returning the updated alert {doppel_alert_id} with {len(entries)} entries.")
    return updated_doppel_alert, entries


def _get_mirroring_fields():
    """
    Get tickets mirroring.
    """
    mirror_direction: str = demisto.params().get("mirror_direction", "None")
    return {
        "mirror_direction": MIRROR_DIRECTION.get(mirror_direction),
        "mirror_instance": demisto.integrationInstance(),
        "incident_type": "Doppel_Incident",
    }


def _get_last_fetch_datetime(last_run):
    # Fetch the last run (time of the last fetch)
    last_fetch_datetime: datetime = datetime.now()
    if last_run:
        last_fetch_datetime = datetime.strptime(last_run, "%Y-%m-%dT%H:%M:%SZ")
        demisto.debug(f"Alerts were fetched last on: {last_fetch_datetime}")
    else:
        # If no last run is found
        first_fetch_time = demisto.params().get("first_fetch", "3 days").strip()
        try:
            last_fetch_datetime = arg_to_datetime(first_fetch_time, required=False) or datetime.now()
        except ValueError:
            last_fetch_datetime = datetime.now()
        demisto.debug(f"This is the first time we are fetching the incidents. This time fetching it from: {last_fetch_datetime}")

    return last_fetch_datetime


def _is_result_window_exceeded(error: Exception) -> bool:
    """Return True only when Doppel refused an alert search as too large.

    The refusal is HTTP 422 with ``code`` equal to ``result_window_exceeded`` in the JSON body.
    Any other 422, and every other error, is not a refusal and is handled as before.
    """
    response = getattr(error, "res", None)
    if response is None or getattr(response, "status_code", None) != 422:
        return False
    try:
        body = response.json()
    except Exception:
        return False
    return isinstance(body, dict) and body.get("code") == RESULT_WINDOW_EXCEEDED_CODE


def _narrowed_window_end(start: datetime, end: datetime) -> datetime | None:
    """Return the midpoint of a refused time range in whole seconds.

    Returns None when the range is under two seconds: both ends of a range are inclusive and
    have a one-second resolution, so such a range cannot be made smaller.
    """
    span_seconds = int((end - start).total_seconds())
    if span_seconds < 2:
        return None
    return start + timedelta(seconds=span_seconds // 2)


def _window_time(value: datetime) -> datetime:
    """Return a time as it is sent to the alerts API: no time zone and a one-second resolution."""
    return value.replace(tzinfo=None, microsecond=0)


def _utc_now() -> datetime:
    """Return the current UTC time in the form used for time ranges."""
    return _window_time(datetime.now(UTC))


def _saved_fetch_window_end(last_run: dict[str, Any], last_fetch_datetime: datetime) -> datetime | None:
    """Return the upper time limit a previous run saved while reading a refused backlog, if any.

    A value at or before the cursor is ignored: the range it closed has already been read.
    """
    raw = last_run.get(FETCH_WINDOW_END_KEY)
    if not raw:
        return None
    try:
        window_end = datetime.strptime(str(raw), XSOAR_DATE_FORMAT)
    except ValueError:
        return None
    return window_end if window_end > _window_time(last_fetch_datetime) else None


def _fetch_products_to_modules(fetch_products: Any) -> str | None:
    """Turn the fetch_products param into the value of the alerts API "modules" filter.

    Returns None when no product is selected, so the request stays unfiltered.

    The API reads the products from a single comma-separated value and applies only the
    first value of a repeated parameter, so the selection is joined here and never passed
    on as a list. An unsupported value raises instead of being dropped: dropping the only
    selected value would remove the filter and fetch every product.
    """
    products = [str(product).strip().lower() for product in argToList(fetch_products)]
    products = list(dict.fromkeys(product for product in products if product))
    unsupported = [product for product in products if product not in FETCH_PRODUCTS]
    if unsupported:
        raise DemistoException(
            f"Unsupported value in the 'Select products to fetch' parameter: {', '.join(unsupported)}. "
            f"Supported values are: {', '.join(FETCH_PRODUCTS)}."
        )
    return ",".join(products) or None


def _paginated_call_to_get_alerts(
    client, page, last_fetch_datetime, modules: str | None = None, created_before: datetime | None = None
):
    """
    Set the query parameters

    created_before is sent only while a backlog that Doppel refused as too large is read in
    smaller time ranges. A fetch that is not refused never sends it.
    """
    last_fetch_str: str = last_fetch_datetime.strftime(DOPPEL_API_DATE_FORMAT)
    query_params = {
        "created_after": last_fetch_str,  # Fetch alerts after the last_fetch,
        "sort_type": "date_sourced",
        "sort_order": "asc",
        "page": page,
        "page_size": DOPPEL_MAX_PAGE_SIZE,  # Pull large pages to drain backlogs in fewer requests (API max is 200)
    }
    if modules:
        # "modules" is sent alone: the API intersects it with "product" when both are present.
        query_params["modules"] = modules
    if created_before:
        query_params["created_before"] = created_before.strftime(DOPPEL_API_DATE_FORMAT)
    get_alerts_response = client.get_alerts(params=query_params)
    alerts = get_alerts_response.get("alerts", None)
    return alerts


""" COMMAND FUNCTIONS """


def test_module(client: Client, fetch_products: Any = None) -> str:
    """Tests API connectivity and authentication'

    Returning 'ok' indicates that the integration works like it is supposed to.
    Connection to the service is successful.password
    Raises exceptions if something goes wrong.

    :type client: ``Client``
    :param Client: client to use

    :type fetch_products: ``Any``
    :param fetch_products: the "Select products to fetch" param; when set, the test request
        carries the same filter as fetch, so a filter the API rejects fails the test.

    :return: 'ok' if test passed, anything else will fail the test.
    :rtype: ``str``
    """
    modules = _fetch_products_to_modules(fetch_products)

    try:
        # Using the same dates so that we do not fetch any data for testing,
        # but still get the response as 200
        current_datetime_str = datetime.now().strftime(DOPPEL_API_DATE_FORMAT)
        query_params = {"created_before": current_datetime_str, "created_after": current_datetime_str}
        if modules:
            query_params["modules"] = modules

        # Call the client's `get_alerts` method to test the connection
        client.get_alerts(params=query_params)
        message: str = "ok"

    except DemistoException as e:
        if "Forbidden" in str(e) or "Authorization" in str(e):
            message = "Authorization Error: make sure the API Key (V1) or the Client ID and Client Secret (V2) are correctly set"
        else:
            raise e
    return message


def doppel_get_alert_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """
    Comand to get a specific alert in the Doppel client using the provided arguments.

    :param client: Client instance to interact with the API.
    :param args: Command arguments containing the query parameters as key-value pairs.
    :return: CommandResults object including alert details.

    """

    id: str = args.get("id", "")
    entity: str = args.get("entity", "")
    if not id and not entity:
        raise ValueError("Neither id nor the entity is specified. We need exactly single input for this command")
    if id and entity:
        raise ValueError("Both id and entity is specified. We need exactly single input for this command")

    try:
        result = client.get_alert(id=id, entity=entity)
    except Exception as exception:
        raise Exception(f"No alert found with the given parameters :- {str(exception)}")

    title = "Alert Summary"
    human_readable = tableToMarkdown(title, result, removeNull=True)
    return CommandResults(
        outputs_prefix="Doppel.Alert",
        outputs_key_field="id",
        outputs=result,
        readable_output=human_readable,
        raw_response=result,
    )


def doppel_update_alert_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """
    Executes the update alert command.

    :param client: The Client instance.
    :param args: Command arguments.
    :return: CommandResults object.
    """
    demisto.debug(f"Update Alert cmd params: {args}")
    alert_id = args.get("alert_id", "")
    entity = args.get("entity", "")
    queue_state = args.get("queue_state", "")
    entity_state = args.get("entity_state", "")
    comment = args.get("comment", "")

    if alert_id and entity:
        raise ValueError("Only one of 'alert_id' or 'entity' can be specified.")

    if not any([queue_state, entity_state, comment]):
        raise ValueError("At least one of 'queue_state', 'entity_state', or 'comment' must be provided.")

    try:
        result = client.update_alert(
            queue_state=queue_state, entity_state=entity_state, alert_id=alert_id, entity=entity, comment=comment
        )
    except Exception as exception:
        raise Exception(f"Failed to update the alert with the given parameters :- {str(exception)}.")

    title = "Alert Summary"
    human_readable = tableToMarkdown(title, result, removeNull=True)
    return CommandResults(
        outputs_prefix="Doppel.UpdatedAlert",
        outputs_key_field="id",
        outputs=result,
        readable_output=human_readable,
        raw_response=result,
    )


def format_datetime(timestamp_str):
    """
    Formats a given timestamp string into ISO 8601 format.

    :param timestamp_str: A string representing the datetime, which may or may not be in ISO 8601 format.
    :return: A formatted datetime string in ISO 8601 format (YYYY-MM-DDTHH:MM:SS).
    """
    if not timestamp_str:
        return None  # Return None if no timestamp is provided

    try:
        # Replace 'Z' with '+00:00' to make it compatible with fromisoformat()
        if timestamp_str.endswith("Z"):
            timestamp_str = timestamp_str.replace("Z", "+00:00")

        # Attempt to parse the string in ISO 8601 format
        datetime.fromisoformat(timestamp_str)
        return timestamp_str  # Already in ISO format
    except ValueError:
        datetime_obj = arg_to_datetime(timestamp_str)

        # Convert to standard ISO 8601 format without microseconds and timezone
        iso_format_truncated = datetime_obj.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if datetime_obj else None
        return iso_format_truncated


def doppel_get_alerts_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """
    Command to fetch multiple alerts based on query parameters.

    :param client: Client instance to interact with the API.
    :param args: Command arguments containing the query parameters as key-value pairs.
    :return: CommandResults object with the retrieved alerts.
    """

    created_before = format_datetime(args.get("created_before"))
    created_after = format_datetime(args.get("created_after"))
    last_activity_timestamp = format_datetime(args.get("last_activity_timestamp"))
    last_activity_before = format_datetime(args.get("last_activity_before"))

    # Extract query parameters directly from arguments
    query_params = {
        "search_key": args.get("search_key"),
        "queue_state": args.get("queue_state"),
        "product": args.get("product"),
        "created_before": created_before,
        "created_after": created_after,
        "last_activity_timestamp": last_activity_timestamp,
        "last_activity_before": last_activity_before,
        "sort_type": args.get("sort_type"),
        "sort_order": args.get("sort_order"),
        "page": args.get("page"),
        "page_size": args.get("page_size"),
        "tags": argToList(args.get("tags"), separator=",", transform=None),
    }

    # Call the client's `get_alerts` method to fetch data
    demisto.debug(f"Query parameters before sending to client: {query_params}")

    try:
        results = client.get_alerts(params=query_params)
    except Exception as exception:
        if _is_result_window_exceeded(exception):
            # Callers (for example a script that pages through this command) look for the code in the text.
            raise DemistoException(
                f"Doppel refused this alert search as too large ({RESULT_WINDOW_EXCEEDED_CODE}): the search matches "
                "more than 50,000 alerts, or the requested page is beyond the first 50,000 results. Narrow the search "
                "with created_after and created_before, or with last_activity_timestamp and last_activity_before, "
                f"and run the command again. Doppel API response: {str(exception)}"
            )
        raise Exception(f"No alerts were found with the given parameters :- {str(exception)}.")
    # Log only the alert count: the alerts can hold leaked credentials.
    demisto.debug(f"Results received: {len(results.get('alerts') or [])} alert(s).")

    alerts = results.get("alerts")
    title = "Alert Summary"
    human_readable = tableToMarkdown(title, alerts, removeNull=True)
    return CommandResults(
        outputs_prefix="Doppel.GetAlerts",
        outputs_key_field="id",
        outputs=results,
        readable_output=human_readable,
        raw_response=results,
    )


def doppel_create_alert_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """
    Comand to create an alert in the Doppel client using the provided arguments.

    :param client: Client instance to interact with the API.
    :param args: Command arguments containing the query parameters as key-value pairs.
    :return: CommandResults object including details of the created alert.
    """

    entity = args.get("entity")
    if not entity:
        raise ValueError("Entity must be specified to create an alert.")

    try:
        result = client.create_alert(entity=entity)
    except Exception as exception:
        raise Exception(f"Failed to create the alert with the given parameters:- {str(exception)}.")

    title = "Alert Summary"
    human_readable = tableToMarkdown(title, result, removeNull=True)
    return CommandResults(
        outputs_prefix="Doppel.CreatedAlert",
        outputs_key_field="id",
        outputs=result,
        readable_output=human_readable,
        raw_response=result,
    )


def doppel_create_abuse_alert_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """
    Comand to create an abuse alert in the Doppel client using the provided arguments.

    :param client: Client instance to interact with the API.
    :param args: Command arguments containing the query parameters as key-value pairs.
    :return: CommandResults object including details of the created abuse alert.

    """

    entity = args.get("entity")
    if not entity:
        raise ValueError("Entity must be specified to create an abuse alert.")

    try:
        result = client.create_abuse_alert(entity=entity)
    except Exception as exception:
        raise Exception(f"Failed to create the abuse alert with the given parameters:- {str(exception)}.")

    title = "Alert Summary"
    human_readable = tableToMarkdown(title, result, removeNull=True)
    return CommandResults(
        outputs_prefix="Doppel.AbuseAlert",
        outputs_key_field="id",
        outputs=result,
        readable_output=human_readable,
        raw_response=result,
    )


def doppel_get_alert_screenshot_command(client: Client, args: dict[str, Any]) -> list:
    """Fetch the alert's current screenshot and attach it to the incident as a file entry.

    Re-fetches the alert from Doppel (which signs a fresh screenshot URL), then attaches
    the image only when its version differs from the one already attached — so analysts
    can safely re-run this on stale incidents to confirm they hold the latest evidence.

    :param client: Client instance to interact with the API.
    :param args: ``id`` (required) the Doppel alert ID; ``force`` re-attach even when current.
    :return: list of results — a file entry when attached, plus a summary CommandResults.
    """
    alert_id = args.get("id")
    if not alert_id:
        raise ValueError("id must be specified to fetch the alert screenshot.")
    force = argToBoolean(args.get("force", False))

    alert = client.get_alert(id=alert_id, entity="")
    if not alert:
        raise Exception(f"Failed to fetch the alert {alert_id} to retrieve its screenshot.")

    file_entry, blob_path, message = _attach_screenshot_if_new(client, alert_id, alert.get("screenshot_url"), force=force)

    results: list = []
    if file_entry:
        results.append(file_entry)
    results.append(
        CommandResults(
            readable_output=message,
            outputs_prefix="Doppel.AlertScreenshot",
            outputs_key_field="id",
            outputs={
                "id": alert_id,
                "version": _screenshot_version_label(blob_path) if blob_path else None,
                "attached": bool(file_entry),
            },
        )
    )
    return results


def _parse_fetch_timeout():
    """Parse the fetch_timeout param. Blank or invalid means no timeout limit."""
    raw = demisto.params().get("fetch_timeout")
    if raw is None or str(raw).strip() == "":
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


def _parse_max_fetch():
    """Parse the max_fetch param, falling back to a safe default when blank/invalid."""
    raw = demisto.params().get("max_fetch")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_MAX_FETCH
    return value if value > 0 else DEFAULT_MAX_FETCH


def _incident_alert_id(incident):
    """Return the Doppel alert id for a queued/created incident (dbotMirrorId, else rawJSON id)."""
    alert_id = str(incident.get("dbotMirrorId") or "")
    if alert_id:
        return alert_id
    raw = incident.get("rawJSON")
    if raw:
        try:
            return str(json.loads(raw).get("id") or "")
        except Exception:
            return ""
    return ""


def _xsoar_severity(alert):
    """Map a Doppel alert severity string to an XSOAR incident severity (0 = Unknown)."""
    return SEVERITY_MAP.get(str(alert.get("severity") or "").strip().lower(), 0)


def _alert_to_incident(alert, mirroring_object):
    """Build an XSOAR incident dict from a single Doppel alert."""
    alert_id = str(alert.get("id") or "")
    created_at_str = alert.get("created_at")
    created_at_datetime = None
    if created_at_str:
        for date_format in (DOPPEL_PAYLOAD_DATE_FORMAT, DOPPEL_API_DATE_FORMAT):
            try:
                created_at_datetime = datetime.strptime(created_at_str, date_format).replace(tzinfo=UTC)
                break
            except (ValueError, TypeError):
                continue
    if created_at_datetime is None:
        created_at_datetime = datetime.now(UTC)
    severity = _xsoar_severity(alert)

    # Shape entity_content for the grid incident field before it is mapped from rawJSON.
    if "entity_content" in alert:
        alert["entity_content"] = _normalize_entity_content_for_grid(alert.get("entity_content"))

    alert.update(mirroring_object)
    # Use the external Doppel alert id (e.g. TET-1953421) as the incident name so it
    # is human-meaningful and duplicates are visually obvious.
    incident_name = f"Doppel Alert {alert_id}" if alert_id else "Doppel Alert"
    return {
        "name": incident_name,
        "type": DOPPEL_ALERT,
        "occurred": created_at_datetime.strftime(XSOAR_DATE_FORMAT),
        "severity": severity,
        "dbotMirrorId": alert_id,
        "rawJSON": json.dumps(alert),
    }


def fetch_incidents_command(client: Client, args: dict[str, Any], fetch_products: Any = None) -> None:
    """
    Fetch incidents from Doppel alerts and create XSOAR incidents.

    Alerts are pulled page by page from the last-run cursor in ascending order and
    de-duplicated by their Doppel alert id (both within a single run and across runs
    via a small boundary set), so a large multi-page backlog is drained safely over
    consecutive runs without ever creating the same alert twice. Only lightweight
    cursor metadata is persisted in lastRun - never raw incident data.

    When fetch_products (the "Select products to fetch" param) is set, the API returns
    only alerts for those products; otherwise the request is unfiltered.

    When Doppel refuses the search as too large (HTTP 422, code result_window_exceeded), the
    backlog is read in smaller time ranges: created_before is added and the range is halved
    until Doppel accepts it. The cursor moves past a range only after that range was read to
    its end. A fetch that is not refused sends the same requests as before.
    """
    demisto.debug("Doppel - Fetching alerts from Doppel.")
    modules = _fetch_products_to_modules(fetch_products)
    if modules:
        demisto.debug(f"Doppel - Fetch is limited to products: {modules}.")
    start_time = time.time()
    timeout = _parse_fetch_timeout()
    fetch_limit = _parse_max_fetch()
    last_run = demisto.getLastRun() or {}
    demisto.debug(f"Doppel - Last run details: {last_run}")
    recently_seen_ids = last_run.get("recently_seen_ids", [])
    last_run_time = last_run.get("last_run", None)
    last_fetch_datetime = _get_last_fetch_datetime(last_run_time)
    # Seed the dedupe set with the ids persisted from the previous run's high-water-mark
    # second. Because the next run's cursor re-pull is inclusive of that second, this
    # prevents re-creating alerts that were already emitted at the boundary second.
    seen_alert_ids = {str(i) for i in recently_seen_ids if i}
    mirroring_object = _get_mirroring_fields()
    # The upper time limit of the range being read. It is None (no created_before is sent)
    # unless Doppel refused a search of this backlog as too large, in this run or an earlier one.
    window_end = _saved_fetch_window_end(last_run, last_fetch_datetime)
    run_start = _utc_now()
    # Set when a narrowed range was read to its end and the cursor moved to the end of that range.
    advanced_cursor: str | None = None

    incidents: list[dict[str, Any]] = []
    page = 0
    requests_sent = 0
    while len(incidents) < fetch_limit:
        if timeout is not None and (time.time() - start_time) > timeout:
            demisto.debug("Doppel - Fetch reached its time budget; progress saved, the next run continues.")
            break
        # Hard safeguard against an unbounded loop (e.g. a misbehaving API that never
        # returns an empty page) when no fetch timeout is configured.
        if requests_sent >= MAX_FETCH_PAGES_PER_RUN:
            demisto.debug(f"Doppel - Reached the per-run page ceiling ({MAX_FETCH_PAGES_PER_RUN}); continuing next run.")
            break
        requests_sent += 1
        try:
            alerts = _paginated_call_to_get_alerts(client, page, last_fetch_datetime, modules, window_end)
        except DemistoException as error:
            if not _is_result_window_exceeded(error):
                raise
            range_start = _window_time(last_fetch_datetime)
            range_end = window_end or run_start
            narrowed_end = _narrowed_window_end(range_start, range_end)
            if narrowed_end is None:
                if incidents or advanced_cursor:
                    # Keep what this run already read; the next run starts at this range and reports it.
                    demisto.debug(f"Doppel - The range {range_start} to {range_end} cannot be narrowed; saving progress.")
                    break
                raise DemistoException(
                    f"Doppel refused the alert search as too large ({RESULT_WINDOW_EXCEEDED_CODE}) and the time range "
                    f"{range_start} to {range_end} (UTC) is under two seconds, so it cannot be narrowed further. "
                    "More than 50,000 alerts were created in that range and the Doppel API cannot page through them."
                )
            demisto.debug(
                f"Doppel - The alert search from {range_start} to {range_end} was refused as too large "
                f"({RESULT_WINDOW_EXCEEDED_CODE}); retrying with created_before={narrowed_end}."
            )
            window_end = narrowed_end
            page = 0
            continue
        if not alerts:
            if window_end is None:
                demisto.debug("Doppel - No more alerts returned; exiting pagination loop.")
                break
            # The narrowed range is read to its end, so the cursor moves to the end of that
            # range and the rest of the backlog is requested with no upper limit again.
            demisto.debug(f"Doppel - Read the narrowed range up to {window_end}; continuing from there.")
            last_fetch_datetime = window_end
            advanced_cursor = window_end.strftime(XSOAR_DATE_FORMAT)
            window_end = None
            page = 0
            continue
        for alert in alerts:
            alert_id = str(alert.get("id") or "")
            if not alert_id or alert_id in seen_alert_ids:
                continue
            seen_alert_ids.add(alert_id)
            incidents.append(_alert_to_incident(alert, mirroring_object))
            if len(incidents) >= fetch_limit:
                break
        demisto.debug(f"Doppel - Fetched page {page}; collected {len(incidents)} new alert(s) so far.")
        page += 1

    # Advance the cursor only to the newest alert we are actually creating this run
    # (never past it), so alerts fetched-but-not-created are simply re-pulled next run
    # instead of being buffered in lastRun. We do NOT skip the boundary second; instead
    # we persist the ids emitted at that second so the inclusive re-pull on the next run
    # is de-duplicated rather than lost. The end of a narrowed range that was read to its end
    # is a cursor candidate too: without it, a range that holds no new alert would be read again.
    occurred_times = [str(inc["occurred"]) for inc in incidents if inc.get("occurred")]
    if advanced_cursor:
        occurred_times.append(advanced_cursor)
    if occurred_times:
        newest_occurred = max(occurred_times)
        next_fetch = newest_occurred
        boundary = {_incident_alert_id(inc) for inc in incidents if inc.get("occurred") == newest_occurred}
        boundary.discard("")
        # While the cursor stays on the same second across runs, carry forward the ids
        # already created on prior runs so the inclusive re-pull never re-creates them.
        if last_run_time == newest_occurred:
            boundary.update(str(i) for i in recently_seen_ids if i)
        boundary_ids = list(boundary)
    else:
        next_fetch = last_run_time
        boundary_ids = [str(i) for i in recently_seen_ids if i]

    next_run: dict[str, Any] = {
        "last_run": next_fetch,
        "recently_seen_ids": boundary_ids,
    }
    if window_end is not None:
        # A refused backlog is still being read: keep the upper limit reached so far, so the
        # next run continues from it and does not repeat the refused requests.
        window_end_str = window_end.strftime(XSOAR_DATE_FORMAT)
        if not next_fetch or window_end_str > next_fetch:
            next_run[FETCH_WINDOW_END_KEY] = window_end_str
    demisto.setLastRun(next_run)
    demisto.debug(f"Doppel - Next cursor: {next_fetch}; boundary ids: {len(boundary_ids)}.")
    # Create incidents in XSOAR (an empty list still registers the run).
    try:
        demisto.incidents(incidents)
        demisto.debug(f"Doppel - Created {len(incidents)} incident(s) in XSOAR.")
    except Exception as e:
        raise ValueError(f"Incident creation failed due to: {str(e)}")


def get_modified_remote_data_command(client: Client, args: dict[str, Any]) -> GetModifiedRemoteDataResponse:
    """
    Checks for remote modifications since the last update timestamp
    and returns a list of modified incident IDs.

    When Doppel refuses the search as too large (HTTP 422, code result_window_exceeded), the
    time range is read in parts within this call: the older part gets last_activity_before and
    is halved until Doppel accepts it, and the newest part keeps no upper limit. A part under
    two seconds that is still refused cannot be read: it is logged and skipped, and the parts
    after it are still read. A search that is not refused sends the same requests as before.
    """

    remote_args = GetModifiedRemoteDataArgs(args)
    try:
        last_update_datetime = arg_to_datetime(remote_args.last_update, required=False)
    except ValueError:
        last_update_datetime = None
    if not last_update_datetime:
        raise DemistoException(f"Doppel - Could not parse the lastUpdate timestamp: {remote_args.last_update!r}")
    last_update = last_update_datetime.strftime(DOPPEL_API_DATE_FORMAT)

    try:
        # Page through the full set of modified alerts. Taking only the first page (the
        # previous behavior) silently dropped changes on busy tenants, because the server
        # advances lastUpdate after every cycle regardless of what was returned.
        modified_incident_ids: list[str] = []
        seen_ids: set[str] = set()
        # range_end is None (no last_activity_before is sent) unless Doppel refused a search
        # in this call as too large. The server moves lastUpdate forward after this call
        # whatever it returns, so a refused range is read here, in parts, and not left for later.
        range_start = _window_time(last_update_datetime)
        range_end: datetime | None = None
        run_start = _utc_now()
        refused = False
        unread_ranges: list[str] = []
        page = 0
        requests_sent = 0
        while requests_sent < MAX_FETCH_PAGES_PER_RUN:
            query_params = {
                "last_activity_timestamp": last_update,
                "page": page,
                "page_size": DOPPEL_MAX_PAGE_SIZE,
            }
            if range_end is not None:
                query_params["last_activity_before"] = range_end.strftime(DOPPEL_API_DATE_FORMAT)
            requests_sent += 1
            try:
                results = client.get_alerts(params=query_params)
            except DemistoException as error:
                if not _is_result_window_exceeded(error):
                    raise
                refused = True
                narrowed_end = _narrowed_window_end(range_start, range_end or run_start)
                if narrowed_end is None:
                    unread_ranges.append(f"{range_start} to {range_end or run_start} (UTC), which is under two seconds")
                    if range_end is None:
                        # The range that cannot be read reaches the start of this call: nothing newer is left.
                        break
                    # Skip only this range and read the newer changes. Stopping here would lose them too,
                    # because the server moves lastUpdate forward after this call.
                    range_start = range_end
                    last_update = range_start.strftime(DOPPEL_API_DATE_FORMAT)
                    range_end = None
                    page = 0
                    continue
                demisto.debug(
                    f"Doppel - The search for modified alerts from {range_start} to {range_end or 'now'} was refused "
                    f"as too large ({RESULT_WINDOW_EXCEEDED_CODE}); retrying with last_activity_before={narrowed_end}."
                )
                range_end = narrowed_end
                page = 0
                continue
            alerts = results.get("alerts") or []
            for alert in alerts:
                alert_id = str(alert.get("id") or "")
                if alert_id and alert_id not in seen_ids:
                    seen_ids.add(alert_id)
                    modified_incident_ids.append(alert_id)
            if len(alerts) >= DOPPEL_MAX_PAGE_SIZE:
                page += 1
                continue
            if range_end is None:
                break
            # This part is read to its end. Continue from its end with no upper limit again.
            range_start = range_end
            last_update = range_start.strftime(DOPPEL_API_DATE_FORMAT)
            range_end = None
            page = 0
        else:
            if refused:
                unread_ranges.append(f"from {range_start} (UTC): the limit of {MAX_FETCH_PAGES_PER_RUN} requests was reached")

        if unread_ranges:
            demisto.error(
                f"Doppel - get-modified-remote-data could not read all modified alerts after the search was refused "
                f"as too large ({RESULT_WINDOW_EXCEEDED_CODE}). Not read: {'; '.join(unread_ranges)}. "
                f"Returning the {len(modified_incident_ids)} modified alert(s) that were read."
            )
        demisto.debug(f"Found {len(modified_incident_ids)} modified remote incidents. Incidents: {modified_incident_ids}")
        return GetModifiedRemoteDataResponse(modified_incident_ids)

    except Exception as e:
        demisto.error(f"Error in get-modified-remote-data: {e}")
        return GetModifiedRemoteDataResponse([])


def get_remote_data_command(client: Client, args: dict[str, Any], attach_screenshots: bool = False) -> GetRemoteDataResponse:
    try:
        remote_updated_incident_data: dict[str, Any] = {}
        mirrored_object: dict[str, Any] = {}
        demisto.debug(f'Calling the "get-remote-data" for {args["id"]}')
        parsed_args = GetRemoteDataArgs(args)
        remote_updated_incident_data, parsed_entries = _get_remote_updated_incident_data_with_entry(
            client, parsed_args.remote_incident_id, parsed_args.last_update, attach_screenshots=attach_screenshots
        )
        if remote_updated_incident_data:
            demisto.debug(f"Found updates in the alert with id: {args['id']}")
            return GetRemoteDataResponse(remote_updated_incident_data, parsed_entries)
        else:
            demisto.debug(f"Nothing new in the incident {parsed_args.remote_incident_id}")
            return GetRemoteDataResponse(mirrored_object, entries=[{}])

    except Exception as e:
        demisto.error(f"Error while running get_remote_data_command: {e}")
        if "Rate limit exceeded" in str(e):
            demisto.debug("API rate limit")
        if not remote_updated_incident_data:
            remote_updated_incident_data = {"id": parsed_args.remote_incident_id}
        mirrored_object["in_mirror_error"] = str(e)
        return GetRemoteDataResponse(mirrored_object, entries=[])


def update_remote_system_command(client: Client, args: dict[str, Any]) -> str:
    """update-remote-system command: pushes local changes to the remote system

    Outgoing mirroring only archives the Doppel alert when the XSOAR incident is closed.
    ``entity_state`` is always read from the live Doppel alert so it is preserved even when
    the outgoing mapper does not include it. Close notes from XSOAR are sent as the comment.

    :type client: ``Client``
    :param client: XSOAR client to use

    :type args: ``dict[str, Any]``
    :param args:
        all command arguments, usually passed from ``demisto.args()``.
        ``args['data']`` the data to send to the remote system
        ``args['entries']`` the entries to send to the remote system
        ``args['incidentChanged']`` boolean telling us if the local incident indeed changed or not
        ``args['remoteId']`` the remote incident id

    :return:
        ``str`` containing the remote incident id - really important if the incident is newly created remotely

    :rtype: ``str``
    """
    parsed_args = UpdateRemoteSystemArgs(args)
    remote_incident_id = parsed_args.remote_incident_id

    # Only update Doppel when the XSOAR incident is closed (status DONE).
    # This command is event-driven on local incident changes; it is not polled every minute.
    if parsed_args.inc_status != IncidentStatus.DONE:
        demisto.debug(f"Incident not closed. Skipping update for remote ID [{remote_incident_id}].")
        return remote_incident_id

    if not remote_incident_id:
        demisto.debug("Doppel - No remote incident id; skipping outgoing update.")
        return remote_incident_id

    demisto.debug(f"Closing remote Doppel alert [{remote_incident_id}] (XSOAR incident closed).")
    try:
        # Always fetch the live alert so entity_state comes from Doppel, not from the
        # outgoing mapper (which currently only maps queue_state).
        current_alert = client.get_alert(id=remote_incident_id, entity="") or {}
        entity_state = current_alert.get("entity_state") or ""
        delta = parsed_args.delta or {}
        data = parsed_args.data or {}
        comment = delta.get("closeNotes") or data.get("closeNotes") or ""

        already_archived = current_alert.get("queue_state") == "archived"
        if already_archived and not comment:
            demisto.debug(f"Doppel alert [{remote_incident_id}] already archived with no close notes; skipping.")
            return remote_incident_id

        client.update_alert(
            queue_state="archived",
            entity_state=entity_state,
            comment=comment,
            alert_id=remote_incident_id,
        )
        # Log only whether close notes were sent, not their content (analyst-authored text).
        demisto.debug(
            f"Doppel - Archived remote alert [{remote_incident_id}] "
            f"with entity_state={entity_state!r} comment_sent={bool(comment)}."
        )
    except Exception as e:
        demisto.error(
            f"Doppel - Error in outgoing mirror for incident {remote_incident_id} "
            f"\nError message: {str(e)}\n{traceback.format_exc()}"
        )

    return remote_incident_id


def get_mapping_fields_command(client: Client, args: dict[str, Any]) -> GetMappingFieldsResponse:
    """
    Retrieves the mapping fields for Doppel alerts in XSOAR.

    This function defines a custom mapping for Doppel alerts, adding specific fields that
    can be used for incident mirroring and enrichment in Cortex XSOAR.

    Args:
        client (Client): The API client used to communicate with Doppel.
        args (dict[str, Any]): Command arguments (not used in this function).

    Returns:
        GetMappingFieldsResponse: The mapping response containing field definitions.
    """

    xdr_incident_type_scheme = SchemeTypeMapping(type_name=DOPPEL_ALERT)
    doppel_fields = {
        "id": "Unique identifier of the alert",
        "entity": "URL or profile link related to the alert",
        "brand": "Brand associated with the alert",
        "queue_state": "Queue State of the Doppel Alert",
        "entity_state": "Current state of the alert entity",
        "severity": "Severity level of the alert",
        "product": "Product category associated with the alert",
        "platform": "Platform on which the alert was generated",
        "source": "Source from which the alert was generated",
        "notes": "Additional notes related to the alert",
        "created_at": "Timestamp when the alert was created",
        "screenshot_url": "URL of the alert screenshot when available",
        "last_activity": "Timestamp of the last activity on the alert",
        "score": "Score assigned to the alert",
        "message": "Message associated with the alert",
        "assignee": "User assigned to the alert",
        "doppel_link": "Link to the alert in the Doppel platform",
        "uploaded_by": "User who uploaded the alert",
        "entity_content": "Additional content related to the alert entity",
        "audit_logs": "Audit log entries for the alert",
        "tags": "Tags associated with the alert",
        "alert_summary": "Summary of the alert",
    }

    for field_name, description in doppel_fields.items():
        xdr_incident_type_scheme.add_field(name=field_name, description=description)

    mapping_response = GetMappingFieldsResponse()
    mapping_response.add_scheme_type(xdr_incident_type_scheme)

    demisto.debug(f"Mapping fields response created: {mapping_response}")
    return mapping_response


""" MAIN FUNCTION """


def main() -> None:
    """Main function, parses params and runs command functions."""
    params = demisto.params()
    api_key = (params.get("credentials") or {}).get("password")
    user_api_key = (params.get("user_credentials") or {}).get("password")
    organization_code = params.get("organization_code")
    oauth_client_id = (params.get("client_credentials") or {}).get("identifier")
    oauth_client_secret = (params.get("client_credentials") or {}).get("password")
    verify = not params.get("insecure")
    proxy = params.get("proxy")

    # The dropdown values are display-friendly (e.g. "V2 (OAuth 2.0 Client Credentials)");
    # anything that does not start with V2 falls back to V1 for backwards compatibility.
    api_version = API_VERSION_V2 if (params.get("api_version") or "").lower().startswith(API_VERSION_V2) else API_VERSION_V1

    demisto.debug(f"Verify SSL: {verify} and Proxy: {proxy} and API Version: {api_version}")

    # Get the service API URL
    server_url = params["url"]
    base_url = urljoin(server_url, f"/{api_version}")
    token_url = urljoin(server_url, OAUTH_TOKEN_PATH)

    # Read once here and pass down: functions below must not reach for demisto.params() themselves.
    attach_screenshots: bool = argToBoolean(params.get("attach_screenshots", False))
    fetch_products = params.get("fetch_products")

    # Explicitly define the type for the command function dictionary
    supported_commands: dict[str, Callable[[Client, dict[str, Any]], Any]] = {
        "fetch-incidents": lambda client, args: fetch_incidents_command(client, args, fetch_products=fetch_products),
        "get-modified-remote-data": get_modified_remote_data_command,
        "get-remote-data": lambda client, args: get_remote_data_command(client, args, attach_screenshots=attach_screenshots),
        "update-remote-system": update_remote_system_command,
        "get-mapping-fields": get_mapping_fields_command,
        "doppel-get-alert": doppel_get_alert_command,
        "doppel-update-alert": doppel_update_alert_command,
        "doppel-get-alerts": doppel_get_alerts_command,
        "doppel-create-alert": doppel_create_alert_command,
        "doppel-create-abuse-alert": doppel_create_abuse_alert_command,
        "doppel-get-alert-screenshot": doppel_get_alert_screenshot_command,
    }

    # Special case for 'test-module' which does not take args
    supported_commands_test_module: dict[str, Callable[[Client], Any]] = {
        "test-module": lambda client: test_module(client, fetch_products=fetch_products)
    }

    current_command: str = demisto.command()
    demisto.info(f"Command being called is {current_command}")

    try:
        if api_version == API_VERSION_V2:
            if not (oauth_client_id and oauth_client_secret):
                raise DemistoException("API Version V2 requires both a Client ID and a Client Secret.")
        elif not api_key:
            raise DemistoException("API Version V1 requires an API Key.")

        client = Client(
            base_url=base_url,
            api_key=api_key,
            user_api_key=user_api_key,
            organization_code=organization_code,
            verify=verify,
            proxy=proxy,
            api_version=api_version,
            oauth_client_id=oauth_client_id,
            oauth_client_secret=oauth_client_secret,
            token_url=token_url,
        )

        if current_command in supported_commands_test_module:
            # Calls test_module(client) without args
            result = supported_commands_test_module[current_command](client)
        elif current_command in supported_commands:
            # Calls command_function(client, demisto.args())
            result = supported_commands[current_command](client, demisto.args())
        else:
            demisto.error(f"Command is not implemented: {current_command}")
            raise NotImplementedError(f"The {current_command} command is not supported")

        demisto.info(f"Command run successful: {current_command}")
        return_results(result)

    except Exception as e:
        return_error(f"Failed to execute {current_command} command.\nError:\n{str(e)}")


""" ENTRY POINT """


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
