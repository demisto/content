import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

from typing import Any
from urllib.parse import quote, urlparse
from urllib.parse import urljoin as url_join

import urllib3

urllib3.disable_warnings()

""" CONSTANTS """

VENDOR = "dersec"
PRODUCT = "sentry"
INTEGRATION_NAME = "DERSec Sentry"
CONTEXT_PREFIX = "DERSecSentry"

AUTH_ACCESS_TOKEN = "Access token"
AUTH_CLIENT_CREDENTIALS = "OAuth 2.0 client credentials"

FEED_PAGE_MAX = 500
DEFAULT_FEED_PAGE_SIZE = 100
DEFAULT_MAX_EVENTS = 1000
DEFAULT_MAX_INCIDENTS = 50
DEFAULT_FIRST_FETCH = "24 hours"
# Finding ids kept per Sentry deployment to drop a finding that is read twice.
SEEN_UID_LIMIT = 1000

# Last run keys that hold the feed state of each fetch type.
EVENTS_STATE_KEY = "events"
INCIDENTS_STATE_KEY = "incidents"
FETCH_STATE_KEYS = frozenset((EVENTS_STATE_KEY, INCIDENTS_STATE_KEY))
# Longest wait honored from a Retry-After header before the next fetch.
MAX_RETRY_AFTER_SECONDS = 3600
DEFAULT_RETRY_AFTER_SECONDS = 60

SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
INCIDENT_SEVERITY = {
    "informational": IncidentSeverity.INFO,
    "low": IncidentSeverity.LOW,
    "medium": IncidentSeverity.MEDIUM,
    "high": IncidentSeverity.HIGH,
    "critical": IncidentSeverity.CRITICAL,
}

""" ERRORS """


class RateLimitError(DemistoException):
    """The API refused the request because the rate limit is spent."""

    def __init__(self, retry_after: int):
        super().__init__(f"The {INTEGRATION_NAME} API rate limit is reached. Retry after {retry_after} seconds.")
        self.retry_after = retry_after


class CursorRejectedError(DemistoException):
    """The findings feed refused the stored cursor."""


class NotFoundError(DemistoException):
    """The API answered 404 for the path."""


""" CLIENT CLASS """


class Client(BaseClient):
    """Call the DERSec Sentry API with an access token or an OAuth 2.0 client credentials token."""

    def __init__(
        self,
        base_url: str,
        verify: bool,
        proxy: bool,
        access_token: str | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        token_url: str | None = None,
        scope: str | None = None,
    ):
        super().__init__(base_url=base_url, verify=verify, proxy=proxy)
        self._access_token = access_token
        self._client_id = client_id
        self._client_secret = client_secret
        self._token_url = token_url
        self._scope = scope

    def bearer_token(self) -> str:
        """Return the bearer token for API requests.

        A client credentials token is requested at most once per run and is kept in memory only.
        """
        if not self._access_token:
            self._access_token = self._request_client_credentials_token()
            add_sensitive_log_strs(self._access_token)
        return self._access_token

    def _request_client_credentials_token(self) -> str:
        """Exchange the client id and secret for an access token (RFC 6749 section 4.4)."""
        data = {"grant_type": "client_credentials"}
        if self._scope:
            data["scope"] = self._scope
        response = self._http_request(
            "POST",
            full_url=self._token_url,
            data=data,
            auth=(self._client_id or "", self._client_secret or ""),
            headers={"Accept": "application/json"},
            resp_type="response",
            ok_codes=(200, 400, 401, 403, 404, 429),
        )
        if response.status_code == 429:
            raise RateLimitError(retry_after_seconds(response))
        if response.status_code != 200:
            raise DemistoException(
                f"The token endpoint refused the client credentials (HTTP {response.status_code}). "
                "Check the client ID, client secret, token endpoint and scope."
            )
        try:
            body = response.json()
        except ValueError as error:
            raise DemistoException("The token endpoint did not return JSON.") from error
        token = body.get("access_token") if isinstance(body, dict) else None
        token_type = str(body.get("token_type", "bearer")) if isinstance(body, dict) else ""
        if not token or token_type.lower() != "bearer":
            raise DemistoException("The token endpoint did not return a bearer access token.")
        return token

    def api_get(self, path: str, params: dict | None = None, allow_not_found: bool = False) -> Any:
        """Send an authenticated GET request and return the JSON body.

        Raise RateLimitError for 429, CursorRejectedError for 422 on the findings feed,
        NotFoundError for 404 when allow_not_found is set, and DemistoException otherwise.
        """
        response = self._http_request(
            "GET",
            url_suffix=path,
            params={key: value for key, value in (params or {}).items() if value is not None},
            headers={"Authorization": f"Bearer {self.bearer_token()}", "Accept": "application/json"},
            resp_type="response",
            ok_codes=(200, 400, 401, 403, 404, 422, 429, 502, 503),
        )
        status = response.status_code
        if status == 200:
            return response.json()
        if status == 429:
            raise RateLimitError(retry_after_seconds(response))
        if status == 404 and allow_not_found:
            raise NotFoundError(f"Not found: {path}")
        if status == 422 and path.endswith("/ocsf/findings/feed"):
            raise CursorRejectedError(f"The findings feed refused the request: {error_detail(response)}")
        if status == 401:
            raise DemistoException("The API refused the request because no credential was sent (HTTP 401).")
        if status == 403:
            raise DemistoException(
                "The API refused the credential or its access (HTTP 403). "
                f"Check the token, its scopes and the Sentry deployments it can reach. {error_detail(response)}".strip()
            )
        if status in (502, 503):
            raise DemistoException(
                f"The Sentry deployment did not answer in time (HTTP {status}). Retry with a narrower request. "
                f"{error_detail(response)}".strip()
            )
        raise DemistoException(f"The API refused the request (HTTP {status}). {error_detail(response)}".strip())

    def whoami(self) -> dict | None:
        """Return what the credential may do, or None when the API has no whoami endpoint."""
        try:
            return self.api_get("/whoami", allow_not_found=True)
        except NotFoundError:
            return None

    def findings_feed(self, sentry_id: str, cursor: str | None, since: str | None, limit: int) -> dict:
        """Return one page of the OCSF findings feed of a Sentry deployment."""
        params: dict[str, Any] = {"limit": limit}
        if cursor:
            params["cursor"] = cursor
        elif since:
            params["since"] = since
        return self.api_get(f"{sentry_path(sentry_id)}/ocsf/findings/feed", params=params)

    def list_alerts(self, sentry_id: str, params: dict) -> dict:
        """Return a page of alerts from a Sentry deployment."""
        return self.api_get(f"{sentry_path(sentry_id)}/alerts", params=params)

    def list_findings(self, sentry_id: str, params: dict) -> dict:
        """Return OCSF findings from a Sentry deployment."""
        return self.api_get(f"{sentry_path(sentry_id)}/ocsf/findings", params=params)

    def list_sites(self, sentry_id: str) -> dict:
        """Return the sites of a Sentry deployment."""
        return self.api_get(f"{sentry_path(sentry_id)}/sites")

    def list_devices(self, sentry_id: str, params: dict) -> dict:
        """Return a page of devices from a Sentry deployment."""
        return self.api_get(f"{sentry_path(sentry_id)}/devices", params=params)

    def get_device(self, sentry_id: str, site_id: str, device_id: str) -> dict:
        """Return the detail of one device."""
        return self.api_get(f"{sentry_path(sentry_id)}/sites/{quote(site_id, safe='')}/devices/{quote(device_id, safe='')}")

    def list_cve_findings(self, sentry_id: str, params: dict) -> dict:
        """Return the CVE findings of a Sentry deployment."""
        return self.api_get(f"{sentry_path(sentry_id)}/cve-findings", params=params)


""" HELPER FUNCTIONS """


def sentry_path(sentry_id: str) -> str:
    """Return the API path prefix of one Sentry deployment."""
    if not sentry_id:
        raise DemistoException("A Sentry deployment ID is required.")
    return f"/sentries/{quote(sentry_id, safe='')}"


def retry_after_seconds(response: Any) -> int:
    """Return the wait from a Retry-After header, bounded, or a default when it is missing."""
    value = response.headers.get("Retry-After", "") if response is not None else ""
    try:
        seconds = int(float(value))
    except (TypeError, ValueError):
        seconds = DEFAULT_RETRY_AFTER_SECONDS
    return max(1, min(seconds, MAX_RETRY_AFTER_SECONDS))


def error_detail(response: Any) -> str:
    """Return the error message of an API response body, if any."""
    try:
        body = response.json()
    except ValueError:
        return ""
    if isinstance(body, dict):
        detail = body.get("message") or body.get("detail")
        if isinstance(detail, str):
            return detail[:300]
        if detail:
            return json.dumps(detail)[:300]
    return ""


def resolve_token_url(base_url: str, token_url: str) -> str:
    """Return the absolute token endpoint URL.

    A value that starts with "/" is a path on the host of the API base URL.
    """
    token_url = (token_url or "").strip()
    if not token_url:
        raise DemistoException("Set the token endpoint to use OAuth 2.0 client credentials.")
    if token_url.startswith("/"):
        parsed = urlparse(base_url)
        token_url = url_join(f"{parsed.scheme}://{parsed.netloc}", token_url)
    if urlparse(token_url).scheme != "https":
        raise DemistoException("The token endpoint must use HTTPS.")
    return token_url


def parse_sentry_ids(value: Any) -> list[str]:
    """Return the configured Sentry deployment IDs, without blanks or duplicates."""
    return list(dict.fromkeys(argToList(value)))


def resolve_sentry_ids(client: Client, configured: list[str]) -> list[str]:
    """Return the Sentry deployments to read: the configured ones, else every one the credential reaches."""
    if configured:
        return configured
    identity = client.whoami()
    if identity is None:
        raise DemistoException(
            "This API does not report which Sentry deployments the credential reaches. Set the Sentry deployment IDs parameter."
        )
    sentries = [str(sentry) for sentry in identity.get("sentries") or []]
    if not sentries:
        raise DemistoException("The credential reaches no Sentry deployment.")
    return sentries


def pick_sentry_id(client: Client, args: dict, configured: list[str]) -> str:
    """Return the Sentry deployment a command reads: the argument, else the only one available."""
    sentry_id = args.get("sentry_id")
    if sentry_id:
        return str(sentry_id)
    sentries = resolve_sentry_ids(client, configured)
    if len(sentries) > 1:
        raise DemistoException(
            f"The credential reaches several Sentry deployments ({', '.join(sentries)}). Set the sentry_id argument."
        )
    return sentries[0]


def finding_uid(finding: dict) -> str:
    """Return the id of a finding."""
    info = finding.get("finding_info") or {}
    return str(info.get("uid") or "")


def finding_time_ms(finding: dict) -> int | None:
    """Return a finding's time in epoch milliseconds, or None when it cannot be read."""
    value = finding.get("time")
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return int(value if value > 10**11 else value * 1000)
    parsed = arg_to_datetime(value) if value else None
    return int(parsed.timestamp() * 1000) if parsed else None


def ms_to_iso(value: int | None) -> str | None:
    """Return epoch milliseconds as an ISO 8601 UTC timestamp."""
    if value is None:
        return None
    return datetime.fromtimestamp(value / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def first_fetch_iso(first_fetch: str) -> str:
    """Return the first fetch time as an ISO 8601 UTC timestamp."""
    parsed = arg_to_datetime(first_fetch or DEFAULT_FIRST_FETCH, arg_name="First fetch time", required=True)
    if parsed is None:
        raise DemistoException("The first fetch time is not a valid time.")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def blank_to_none(value: Any) -> Any:
    """Return None for an empty string."""
    return None if value == "" else value


def signature_number(finding: dict) -> str | None:
    """Return the network signature number of a finding, or None when the finding is not a signature match."""
    analytic = (finding.get("finding_info") or {}).get("analytic") or {}
    uid = str(analytic.get("uid") or "")
    if uid.startswith("sid:") and uid[4:].isdigit():
        return uid[4:]
    return None


""" FETCH """


def collect_findings(
    client: Client,
    sentry_ids: list[str],
    last_run: dict,
    first_fetch: str,
    max_findings: int,
    page_size: int,
    now: datetime | None = None,
) -> tuple[list[tuple[str, dict]], dict]:
    """Read new findings from the feed of each Sentry deployment.

    Return the findings as (Sentry deployment ID, finding) pairs, and the next last run. The feed is read page
    by page; a whole page is taken, so a run can return up to one page more than max_findings. A finding id
    seen before is dropped. When the API answers 429, reading stops and resumes after the Retry-After wait.
    """
    now = now or datetime.now(timezone.utc)
    now_ts = int(now.timestamp())
    retry_at = int(last_run.get("retry_at") or 0)
    states: dict[str, dict] = {sid: dict(state) for sid, state in (last_run.get("sentries") or {}).items()}
    next_run: dict[str, Any] = {"sentries": states}
    if retry_at > now_ts:
        demisto.debug(f"Waiting for the rate limit until {retry_at}; no findings read this run.")
        next_run["retry_at"] = retry_at
        return [], next_run

    collected: list[tuple[str, dict]] = []
    since_default = first_fetch_iso(first_fetch)
    errors: list[str] = []
    for sentry_id in sentry_ids:
        if len(collected) >= max_findings:
            break
        state = states.setdefault(sentry_id, {})
        seen = list(state.get("seen") or [])
        seen_set = set(seen)
        cursor_reset = False
        while len(collected) < max_findings:
            since = state.get("since") or since_default
            try:
                page = client.findings_feed(sentry_id, state.get("cursor"), since, page_size)
            except RateLimitError as error:
                next_run["retry_at"] = now_ts + error.retry_after
                state["seen"] = seen[-SEEN_UID_LIMIT:]
                demisto.debug(f"Rate limit reached while reading {sentry_id}; retry after {error.retry_after} seconds.")
                return collected, next_run
            except CursorRejectedError:
                if cursor_reset or not state.get("cursor"):
                    raise
                # Start again from the last finding read; the seen ids drop what is read twice.
                cursor_reset = True
                state.pop("cursor", None)
                state["since"] = ms_to_iso(state.get("last_time")) or since_default
                demisto.debug(f"The feed refused the cursor of {sentry_id}; restarting from {state['since']}.")
                continue
            except DemistoException as error:
                errors.append(f"{sentry_id}: {error}")
                break
            for finding in page.get("findings") or []:
                uid = finding_uid(finding)
                if uid and uid in seen_set:
                    continue
                if uid:
                    seen.append(uid)
                    seen_set.add(uid)
                time_ms = finding_time_ms(finding)
                if time_ms is not None:
                    state["last_time"] = max(int(state.get("last_time") or 0), time_ms)
                collected.append((sentry_id, finding))
            if page.get("next_cursor"):
                state["cursor"] = page["next_cursor"]
                state.pop("since", None)
            if not page.get("has_more"):
                break
        state["seen"] = seen[-SEEN_UID_LIMIT:]
    if errors and len(errors) == len(sentry_ids):
        raise DemistoException("Reading the findings feed failed: " + "; ".join(errors))
    for message in errors:
        demisto.debug(f"Skipped a Sentry deployment this run: {message}")
    return collected, next_run


def finding_to_event(finding: dict) -> dict:
    """Return a finding as an event for the dersec_sentry_raw dataset."""
    event = dict(finding)
    event["_time"] = ms_to_iso(finding_time_ms(finding))
    return event


def finding_to_incident(sentry_id: str, finding: dict) -> dict:
    """Return a finding as an incident."""
    info = finding.get("finding_info") or {}
    title = blank_to_none(info.get("title")) or "DER Detection"
    severity = str(finding.get("severity") or "").lower()
    incident: dict[str, Any] = {
        "name": f"{INTEGRATION_NAME} - {title}",
        "occurred": ms_to_iso(finding_time_ms(finding)),
        "severity": INCIDENT_SEVERITY.get(severity, IncidentSeverity.UNKNOWN),
        "details": blank_to_none(info.get("desc")) or blank_to_none(finding.get("message")) or title,
        "rawJSON": json.dumps(finding),
        "labels": [{"type": "DERSec Sentry deployment", "value": sentry_id}],
    }
    signature = signature_number(finding)
    if signature:
        incident["CustomFields"] = {"dersecsentrysignatureid": signature}
    return incident


def legacy_state_key() -> str:
    """Return the fetch type that owns a last run saved before the per-type keys were added.

    Before the keys, an instance fetched events on Cortex XSIAM and issues on Cortex XSOAR, never both.
    """
    return EVENTS_STATE_KEY if is_xsiam() else INCIDENTS_STATE_KEY


def split_last_run(last_run: dict) -> dict:
    """Return the last run as the stored state of each fetch type, keyed by fetch type.

    A last run saved before the per-type keys holds one state at the top level. That state is assigned to
    the fetch type that wrote it, so a newly enabled fetch type starts fresh and the other keeps its cursor.
    """
    if FETCH_STATE_KEYS.isdisjoint(last_run) and "sentries" in last_run:
        return {legacy_state_key(): last_run}
    return {name: value for name, value in last_run.items() if name in FETCH_STATE_KEYS}


def fetch_state(last_run: dict, key: str) -> dict:
    """Return the feed state of one fetch type from the last run.

    Fetching events and fetching issues keep separate cursors under their own key, so enabling both on
    one instance does not make either skip findings.
    """
    return split_last_run(last_run).get(key) or {}


def next_last_run(last_run: dict, key: str, state: dict) -> dict:
    """Return the next last run with the new state of one fetch type and the stored state of the other."""
    next_run = split_last_run(last_run)
    next_run[key] = state
    return next_run


def fetch_events(client: Client, params: dict, sentry_ids: list[str], last_run: dict) -> tuple[list[dict], dict]:
    """Read new findings and return them as events with the next last run."""
    findings, state = collect_findings(
        client,
        sentry_ids,
        fetch_state(last_run, EVENTS_STATE_KEY),
        params.get("first_fetch") or DEFAULT_FIRST_FETCH,
        arg_to_number(params.get("max_events_fetch")) or DEFAULT_MAX_EVENTS,
        feed_page_size(params),
    )
    return [finding_to_event(finding) for _, finding in findings], next_last_run(last_run, EVENTS_STATE_KEY, state)


def fetch_incidents(client: Client, params: dict, sentry_ids: list[str], last_run: dict) -> tuple[list[dict], dict]:
    """Read new findings and return the ones at or above the minimum severity as incidents."""
    findings, state = collect_findings(
        client,
        sentry_ids,
        fetch_state(last_run, INCIDENTS_STATE_KEY),
        params.get("first_fetch") or DEFAULT_FIRST_FETCH,
        arg_to_number(params.get("max_fetch")) or DEFAULT_MAX_INCIDENTS,
        feed_page_size(params),
    )
    minimum = SEVERITY_RANK.get(str(params.get("min_severity") or "Low").lower(), 1)
    incidents = [
        finding_to_incident(sentry_id, finding)
        for sentry_id, finding in findings
        if SEVERITY_RANK.get(str(finding.get("severity") or "").lower(), 2) >= minimum
    ]
    return incidents, next_last_run(last_run, INCIDENTS_STATE_KEY, state)


def feed_page_size(params: dict) -> int:
    """Return the findings feed page size from the parameters, bounded to what the API accepts."""
    size = arg_to_number(params.get("feed_page_size")) or DEFAULT_FEED_PAGE_SIZE
    return max(1, min(size, FEED_PAGE_MAX))


""" COMMAND FUNCTIONS """


def test_module(client: Client, params: dict, configured: list[str]) -> str:
    """Check the credential and that each Sentry deployment to read is reachable."""
    identity = client.whoami()
    if identity is not None:
        reachable = [str(sentry) for sentry in identity.get("sentries") or []]
        missing = [sentry for sentry in configured if sentry not in reachable]
        if missing:
            return f"The credential does not reach these Sentry deployments: {', '.join(missing)}."
        if not (configured or reachable):
            return "The credential reaches no Sentry deployment."
        fetching = argToBoolean(params.get("isFetch") or False) or argToBoolean(params.get("isFetchEvents") or False)
        if fetching and "alerts:read" not in (identity.get("scopes") or []):
            return "Fetching needs the alerts:read scope, which the credential does not have."
        return "ok"
    if not configured:
        return "This API does not report which Sentry deployments the credential reaches. Set the Sentry deployment IDs."
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for sentry_id in configured:
        client.findings_feed(sentry_id, None, now, 1)
    return "ok"


def alert_list_command(client: Client, args: dict, configured: list[str]) -> CommandResults:
    """List alerts of a Sentry deployment."""
    sentry_id = pick_sentry_id(client, args, configured)
    limit = arg_to_number(args.get("limit")) or 50
    params = {
        "size": max(1, min(limit, 500)),
        "from": arg_to_number(args.get("offset")) or 0,
        "sort": args.get("sort") or "desc",
        "severity_label": args.get("severity"),
        "alert_type": args.get("alert_type"),
        "rule_group": args.get("rule_group"),
        "site_id": args.get("site_id"),
        "hours": arg_to_number(args.get("hours")),
        "search": args.get("search"),
    }
    response = client.list_alerts(sentry_id, params)
    alerts = [{**alert, "sentry_id": sentry_id} for alert in response.get("alerts") or []]
    readable = tableToMarkdown(
        f"{INTEGRATION_NAME} alerts ({len(alerts)} of {response.get('total')})",
        alerts,
        headers=["id", "timestamp", "rule_name", "alert_type", "severity", "site_id", "device_id", "message"],
        removeNull=True,
        headerTransform=string_to_table_header,
    )
    return CommandResults(
        outputs_prefix=f"{CONTEXT_PREFIX}.Alert",
        outputs_key_field=["sentry_id", "id"],
        outputs=alerts,
        readable_output=readable,
        raw_response=response,
    )


def finding_list_command(client: Client, args: dict, configured: list[str]) -> CommandResults:
    """List OCSF findings of a Sentry deployment."""
    sentry_id = pick_sentry_id(client, args, configured)
    limit = arg_to_number(args.get("limit")) or 50
    params = {
        "class_uid": arg_to_number(args.get("class_uid")),
        "hours": arg_to_number(args.get("hours")),
        "size": max(1, min(limit, 500)),
    }
    response = client.list_findings(sentry_id, params)
    findings: list[dict[str, Any]] = [{**finding, "sentry_id": sentry_id} for finding in response.get("findings") or []]
    rows = [
        {
            "uid": finding_uid(finding),
            "class": finding.get("class_name") or finding.get("class_uid"),
            "time": ms_to_iso(finding_time_ms(finding)),
            "severity": finding.get("severity"),
            "title": (finding.get("finding_info") or {}).get("title"),
        }
        for finding in findings
    ]
    readable = tableToMarkdown(
        f"{INTEGRATION_NAME} OCSF findings ({len(findings)})",
        rows,
        headers=["uid", "class", "time", "severity", "title"],
        removeNull=True,
        headerTransform=string_to_table_header,
    )
    return CommandResults(
        outputs_prefix=f"{CONTEXT_PREFIX}.Finding",
        outputs_key_field=["sentry_id", "finding_info.uid"],
        outputs=findings,
        readable_output=readable,
        raw_response=response,
    )


def site_list_command(client: Client, args: dict, configured: list[str]) -> CommandResults:
    """List the sites of a Sentry deployment."""
    sentry_id = pick_sentry_id(client, args, configured)
    response = client.list_sites(sentry_id)
    sites = [{**site, "sentry_id": sentry_id} for site in response.get("sites") or []]
    readable = tableToMarkdown(
        f"{INTEGRATION_NAME} sites ({len(sites)})",
        sites,
        headers=["site_id", "site_name", "cidrs"],
        removeNull=True,
        headerTransform=string_to_table_header,
    )
    return CommandResults(
        outputs_prefix=f"{CONTEXT_PREFIX}.Site",
        outputs_key_field=["sentry_id", "site_id"],
        outputs=sites,
        readable_output=readable,
        raw_response=response,
    )


def device_list_command(client: Client, args: dict, configured: list[str]) -> CommandResults:
    """List the devices of a Sentry deployment."""
    sentry_id = pick_sentry_id(client, args, configured)
    page_size = arg_to_number(args.get("page_size")) or 50
    params = {
        "site_id": argToList(args.get("site_id")) or None,
        "page": arg_to_number(args.get("page")) or 1,
        "page_size": max(1, min(page_size, 500)),
        "search": args.get("search"),
        "device_class": argToList(args.get("device_class")) or None,
        "vendor": argToList(args.get("vendor")) or None,
        "protocol": argToList(args.get("protocol")) or None,
    }
    response = client.list_devices(sentry_id, params)
    devices = [{**device, "sentry_id": sentry_id} for device in response.get("devices") or []]
    readable = tableToMarkdown(
        f"{INTEGRATION_NAME} devices (page {response.get('page')}, {len(devices)} of {response.get('total')})",
        devices,
        headers=["id", "name", "site_id", "primary_ip", "device_type_display", "vendor", "device_class", "protocols"],
        removeNull=True,
        headerTransform=string_to_table_header,
    )
    return CommandResults(
        outputs_prefix=f"{CONTEXT_PREFIX}.Device",
        outputs_key_field=["sentry_id", "id"],
        outputs=devices,
        readable_output=readable,
        raw_response=response,
    )


def device_get_command(client: Client, args: dict, configured: list[str]) -> CommandResults:
    """Get the detail of one device."""
    sentry_id = pick_sentry_id(client, args, configured)
    site_id = args.get("site_id") or ""
    device_id = args.get("device_id") or ""
    if not site_id or not device_id:
        raise DemistoException("The site_id and device_id arguments are required.")
    device = client.get_device(sentry_id, site_id, device_id)
    output = {**device, "sentry_id": sentry_id, "site_id": site_id}
    readable = tableToMarkdown(
        f"{INTEGRATION_NAME} device {device.get('name') or device_id}",
        output,
        headers=[
            "id",
            "name",
            "site_id",
            "primary_ip",
            "device_type_display",
            "vendor",
            "product",
            "firmware_version",
            "device_class",
            "purdue_level",
            "protocols",
            "last_seen",
        ],
        removeNull=True,
        headerTransform=string_to_table_header,
    )
    return CommandResults(
        outputs_prefix=f"{CONTEXT_PREFIX}.Device",
        outputs_key_field=["sentry_id", "id"],
        outputs=output,
        readable_output=readable,
        raw_response=device,
    )


def cve_finding_list_command(client: Client, args: dict, configured: list[str]) -> CommandResults:
    """List the CVE findings of a Sentry deployment."""
    sentry_id = pick_sentry_id(client, args, configured)
    limit = arg_to_number(args.get("limit")) or 50
    params = {
        "site_id": args.get("site_id"),
        "device_id": args.get("device_id"),
        "min_cvss": arg_to_number(args.get("min_cvss")),
        "limit": max(1, min(limit, 5000)),
    }
    response = client.list_cve_findings(sentry_id, params)
    findings = [{**finding, "sentry_id": sentry_id} for finding in response.get("findings") or []]
    readable = tableToMarkdown(
        f"{INTEGRATION_NAME} CVE findings ({len(findings)})",
        findings,
        headers=["cve_id", "cvss_score", "is_kev", "epss_score", "site_id", "device_id", "ip", "tier", "last_seen_utc"],
        removeNull=True,
        headerTransform=string_to_table_header,
    )
    return CommandResults(
        outputs_prefix=f"{CONTEXT_PREFIX}.CVEFinding",
        outputs_key_field=["sentry_id", "site_id", "device_id", "cve_id"],
        outputs=findings,
        readable_output=readable,
        raw_response=response,
    )


def get_events_command(client: Client, args: dict, configured: list[str]) -> tuple[list[dict], CommandResults]:
    """Read findings from the feed of one Sentry deployment, without changing the fetch position."""
    sentry_id = pick_sentry_id(client, args, configured)
    limit = max(1, min(arg_to_number(args.get("limit")) or 10, FEED_PAGE_MAX))
    since = first_fetch_iso(args.get("since") or "1 hour")
    page = client.findings_feed(sentry_id, None, since, limit)
    events = [finding_to_event(finding) for finding in page.get("findings") or []]
    rows = [
        {
            "uid": finding_uid(event),
            "time": event.get("_time"),
            "severity": event.get("severity"),
            "title": (event.get("finding_info") or {}).get("title"),
        }
        for event in events
    ]
    readable = tableToMarkdown(
        f"{INTEGRATION_NAME} events ({len(events)})",
        rows,
        headers=["uid", "time", "severity", "title"],
        removeNull=True,
        headerTransform=string_to_table_header,
    )
    return events, CommandResults(readable_output=readable, raw_response=page)


""" MAIN FUNCTION """


def build_client(params: dict) -> Client:
    """Build the API client from the integration parameters."""
    base_url = (params.get("url") or "").strip().rstrip("/")
    if urlparse(base_url).scheme != "https":
        raise DemistoException("The API base URL must use HTTPS.")
    auth_method = params.get("auth_method") or AUTH_ACCESS_TOKEN
    verify = not argToBoolean(params.get("insecure") or False)
    proxy = argToBoolean(params.get("proxy") or False)
    if auth_method == AUTH_CLIENT_CREDENTIALS:
        credentials = params.get("client_credentials") or {}
        client_id = credentials.get("identifier") or ""
        client_secret = credentials.get("password") or ""
        if not client_id or not client_secret:
            raise DemistoException("Set the client ID and client secret to use OAuth 2.0 client credentials.")
        add_sensitive_log_strs(client_secret)
        return Client(
            base_url=base_url,
            verify=verify,
            proxy=proxy,
            client_id=client_id,
            client_secret=client_secret,
            token_url=resolve_token_url(base_url, params.get("token_url") or ""),
            scope=params.get("oauth_scope") or None,
        )
    access_token = (params.get("access_token") or {}).get("password") or ""
    if not access_token:
        raise DemistoException("Set the access token, or choose OAuth 2.0 client credentials.")
    add_sensitive_log_strs(access_token)
    return Client(base_url=base_url, verify=verify, proxy=proxy, access_token=access_token)


COMMANDS = {
    "dersec-sentry-alert-list": alert_list_command,
    "dersec-sentry-finding-list": finding_list_command,
    "dersec-sentry-site-list": site_list_command,
    "dersec-sentry-device-list": device_list_command,
    "dersec-sentry-device-get": device_get_command,
    "dersec-sentry-cve-finding-list": cve_finding_list_command,
}


def main() -> None:  # pragma: no cover
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()
    demisto.debug(f"Command being called is {command}")
    try:
        client = build_client(params)
        configured = parse_sentry_ids(params.get("sentry_ids"))
        if command == "test-module":
            return_results(test_module(client, params, configured))
        elif command == "fetch-events":
            sentry_ids = resolve_sentry_ids(client, configured)
            events, next_run = fetch_events(client, params, sentry_ids, demisto.getLastRun() or {})
            send_events_to_xsiam(events, vendor=VENDOR, product=PRODUCT)
            demisto.setLastRun(next_run)
        elif command == "fetch-incidents":
            sentry_ids = resolve_sentry_ids(client, configured)
            incidents, next_run = fetch_incidents(client, params, sentry_ids, demisto.getLastRun() or {})
            demisto.incidents(incidents)
            demisto.setLastRun(next_run)
        elif command == "dersec-sentry-get-events":
            events, results = get_events_command(client, args, configured)
            return_results(results)
            if argToBoolean(args.get("should_push_events") or False):
                send_events_to_xsiam(events, vendor=VENDOR, product=PRODUCT)
        elif command in COMMANDS:
            return_results(COMMANDS[command](client, args, configured))
        else:
            raise NotImplementedError(f"Command {command} is not implemented.")
    except Exception as error:
        return_error(f"Failed to execute {command} command.\nError:\n{error}")


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
