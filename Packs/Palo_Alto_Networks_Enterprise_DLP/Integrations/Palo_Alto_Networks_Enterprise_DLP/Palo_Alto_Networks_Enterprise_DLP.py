import base64
import bz2
import urllib.parse
from enum import Enum
from string import Template
from datetime import UTC
import demistomock as demisto
import urllib3
from CommonServerPython import *

from CommonServerUserPython import *

# Disable insecure warnings
urllib3.disable_warnings()

""" GLOBALS/PARAMS """
MAX_ATTEMPTS = 3
DEFAULT_MAX_FETCH = 50
DEFAULT_BASE_URL = "https://api.dlp.paloaltonetworks.com/v1/"
DEFAULT_AUTH_URL = "https://auth.apps.paloaltonetworks.com/auth/v1/oauth2/access_token"
REPORT_URL = "public/report/{}"
SERVICE_NAME_HEADER = "service-name"
REFRESH_TOKEN_URL = "public/oauth/refreshToken"
UPDATE_INCIDENT_URL = "public/incident-feedback"
SLEEP_TIME_URL = "public/seconds-between-incident-notifications-pull"
V4_INCIDENTS_PATH = "/v4/api/incidents"
V4_PAGE_SIZE = 1000
DEFAULT_FIRST_FETCH = "60 minutes"
ACCESS_TOKEN = "access_token"
RESET_KEY = "reset"
CREDENTIAL = "credential"
IDENTIFIER = "identifier"
PASSWORD = "password"
USE_CLIENT_CREDENTIALS = "use_client_credentials"
END_TIME_BUFFER = 30  # seconds
MAX_API_CALLS_PER_FETCH = 100

# Incident filters. Maps each instance parameter to the v4 filter field it drives.
# Field names are case-sensitive server-side. Insertion order fixes the order of the
# clauses in the generated expression.
FILTER_PARAMS = {
    "dlp_regions": "Region",
    "dlp_channels": "Channel",
    "dlp_severities": "Severity",
    "dlp_statuses": "Status",
    "dlp_priorities": "Priority",
    "dlp_data_profile_ids": "DataProfile",
    "dlp_data_pattern_ids": "DataPattern",
    "dlp_tags": "Tag",
    "dlp_report_ids": "ReportId",
    "dlp_url_domains": "UrlDomain",
    "dlp_assets": "Asset",
    "dlp_actions": "Action",
    "dlp_policy_types": "PolicyType",
    "dlp_sub_policy_types": "SubPolicyType",
}
# Fields whose column stores uppercase enum names. Status and Severity are deliberately
# absent — Status values are mixed case and Severity values are numeric.
UPPERCASE_FILTER_FIELDS = {"Region", "Channel"}
# Translation from the value configured on the instance to the value the column stores.
# Keys are lowercased; a value that is not mapped is passed through, so the stored values
# may also be configured directly.
FILTER_VALUE_MAPS = {
    # Severity is stored as a numeric string, so the readable names must be translated.
    "Severity": {"critical": "5", "high": "4", "medium": "3", "low": "2", "informational": "1"},
    # Status casing is inconsistent server-side: only "New" is capitalized. The entries
    # that look like no-ops are what normalize the casing, since Status cannot simply be
    # uppercased the way the fields in UPPERCASE_FILTER_FIELDS are.
    "Status": {
        "new": "New",
        "open": "open",
        "under_investigation": "under_investigation",
        "closed": "closed",
    },
    # Region tokens that earlier versions offered but that never matched a stored value.
    # Translated on the way out so upgraded instances keep fetching.
    "Region": {"ap": "SG", "par": "FR", "sui": "CH"},
    # Action is stored lowercase.
    "Action": {"allow": "allow", "alert": "alert", "block": "block"},
    # PolicyType is not stored on the incident; it is derived, and the API rejects any value
    # that is not one of these three display values rather than matching nothing.
    "PolicyType": {
        "data in motion": "Data in Motion",
        "data at rest": "Data at Rest",
        "peripheral control": "Peripheral Control",
    },
}
# DLP scores severity from 1 (Informational) to 5 (Critical), while XSOAR scores it from 0.5 to 4,
# so the stored value must be translated before the incoming mapper copies it into the severity field.
XSOAR_SEVERITY_BY_DLP_SEVERITY = {
    "5": IncidentSeverity.CRITICAL,
    "4": IncidentSeverity.HIGH,
    "3": IncidentSeverity.MEDIUM,
    "2": IncidentSeverity.LOW,
    "1": IncidentSeverity.INFO,
}
# Characters that could break out of a quoted filter literal.
UNSAFE_FILTER_VALUE = re.compile(r"['\\\x00-\x1f]")
# Columns of the pan-dlp-get-incident-details human-readable table, in display order.
INCIDENT_DETAILS_HEADERS = [
    "ID",
    "Status",
    "Severity",
    "Action",
    "Channel",
    "User Email",
    "User Name",
    "User Department",
    "User Manager",
    "URL",
    "Source",
    "Destination",
    "Asset Name",
    "Data Profiles",
]

# Last run
LAST_RUN_KEY = "last_run"
START_TIMESTAMP_KEY = "start_timestamp"
LAST_IDS_KEY = "last_ids"  # Legacy key (list[str]) — kept for migration only
LAST_IDS_TIMESTAMPS_KEY = "last_ids_timestamps"  # New key: dict[str, int] mapping incident_id → committedAt epoch
LOCAL_LAST_RUN: dict[str, Any] = {}  # In memory last run object during long running execution
# The incident feedback API names some regions differently from the v4 incident inventory,
# which the fetch copies into the incident region field. The other region codes match.
FEEDBACK_REGION_ALIASES = {"sg": "ap", "fr": "par", "ch": "sui", "sa": "sau"}
# Service names the incident feedback API accepts in "service_name". It rejects any other
# value, including channels the v4 fetch can return, such as "saas-api".
FEEDBACK_SERVICE_NAMES = {
    "gpcs",
    "aperture",
    "redlock",
    "prisma-cloud",
    "prisma-saas",
    "prisma-access",
    "ngfw",
    "dlp",
    "email-dlp",
    "cortex-xdr",
    "endpoint-dlp",
    "prisma-access-browser",
    "airs",
}


class FeedbackStatus(Enum):
    PENDING_RESPONSE = "PENDING_RESPONSE"
    CONFIRMED_SENSITIVE = "CONFIRMED_SENSITIVE"
    CONFIRMED_FALSE_POSITIVE = "CONFIRMED_FALSE_POSITIVE"
    EXCEPTION_REQUESTED = "EXCEPTION_REQUESTED"
    OPERATIONAL_ERROR = "OPERATIONAL_ERROR"
    EXCEPTION_GRANTED = "EXCEPTION_GRANTED"
    EXCEPTION_NOT_REQUESTED = "EXCEPTION_NOT_REQUESTED"
    SEND_NOTIFICATION_FAILURE = "SEND_NOTIFICATION_FAILURE"
    EXCEPTION_DENIED = "EXCEPTION_DENIED"


class Client(BaseClient):
    def __init__(
        self, base_url: str, auth_url: str, credentials, verify: bool, proxy: bool, use_client_credentials: bool = False
    ):
        super().__init__(base_url=base_url, headers=None, verify=verify, proxy=proxy)
        self.credentials = credentials
        self.auth_url = auth_url
        # A type 9 credentials object exposes the "credential" key (the saved-credential name) only when a
        # credential is selected from the store. Under UCP the object is reconstructed with just
        # "identifier"/"password", so read every key defensively instead of by subscript (XSUP-75518).
        # Use the client-credentials flow when a saved credential is selected from the store, or in case the
        # user selects the client credentials flow in UCP (via the Client Credentials profile).
        self.use_client_credentials = bool(credentials.get(CREDENTIAL)) or use_client_credentials
        if self.use_client_credentials:
            print_debug_msg("Using client-credentials authentication flow (client id/client secret).")
            self.access_token = ""
            self._refresh_token_with_client_credentials()
        else:
            print_debug_msg("Using access-token/refresh-token authentication flow.")
            self.access_token = credentials.get(IDENTIFIER, "")
            self.refresh_token = credentials.get(PASSWORD, "")

    def _refresh_token(self):
        """Refreshes Access Token"""
        headers = {"Authorization": "Bearer " + self.access_token, "Content-Type": "application/json"}
        params = {"refresh_token": self.refresh_token}
        print_debug_msg(f"Calling endpoint {self._base_url}{REFRESH_TOKEN_URL}")
        try:
            r = self._http_request(
                method="POST", headers=headers, url_suffix=REFRESH_TOKEN_URL, json_data=params, ok_codes=[200, 201, 204]
            )
            new_token = r.get("access_token")
            if new_token:
                self.access_token = new_token

        except Exception as e:
            print_debug_msg(str(e))
            raise

    def _refresh_token_with_client_credentials(self):
        client_id = self.credentials[IDENTIFIER]
        client_secret = self.credentials[PASSWORD]
        credentials = f"{client_id}:{client_secret}"
        auth_header = f"Basic {b64_encode(credentials)}"
        headers = {"Authorization": auth_header, "Content-Type": "application/x-www-form-urlencoded"}

        payload = "grant_type=client_credentials"
        try:
            r = self._http_request(full_url=self.auth_url, method="POST", headers=headers, data=payload, ok_codes=[200, 201, 204])
            new_token = r.get("access_token")
            if new_token:
                self.access_token = new_token

        except Exception as e:
            print_debug_msg(str(e))
            raise

    def _handle_4xx_errors(self, res):
        """
        Handles 4xx exception on get-dlp-report and tries to refresh token
        Args:
            res: Response of DLP API call
        """
        if res.status_code < 400 or res.status_code >= 500:
            return
        try:
            print_debug_msg(f"Got {res.status_code}, attempting to refresh access token")
            if self.use_client_credentials:
                print_debug_msg("Requesting access token with client id/client secret")
                self._refresh_token_with_client_credentials()
            else:
                print_debug_msg("Requesting new access token with old access token/refresh token")
                self._refresh_token()
        except Exception:
            pass

    def _get_dlp_api_call(
        self, url_suffix: str = "", full_url: str = "", extra_headers: dict[str, str] | None = None
    ) -> tuple[dict[str, Any], int]:
        """
        Makes a HTTPS Get call on the DLP API
        Args:
            url_suffix: URL suffix for dlp api call
            full_url: Absolute URL (takes precedence over url_suffix)
            extra_headers: Optional additional request headers
        """
        count = 0
        log_url = full_url or f"{self._base_url}{url_suffix}"
        print_debug_msg(f"Calling GET method on {log_url}")
        while count < MAX_ATTEMPTS:
            headers = {"Authorization": "Bearer " + self.access_token}
            if extra_headers:
                headers.update(extra_headers)
            http_kwargs: dict[str, Any] = {
                "method": "GET",
                "headers": headers,
                "ok_codes": [200, 201, 204],
                "error_handler": self._handle_4xx_errors,
                "resp_type": "",
                "return_empty_response": True,
            }
            if full_url:
                http_kwargs["full_url"] = full_url
            else:
                http_kwargs["url_suffix"] = url_suffix
            res = self._http_request(**http_kwargs)
            if res.status_code < 400 or res.status_code >= 500:
                break
            count += 1

        result_json = {}
        if res.status_code != 204:
            try:
                result_json = res.json()
            # when installing simplejson the type of exception is requests.exceptions.JSONDecodeError
            except (json.decoder.JSONDecodeError, requests.exceptions.JSONDecodeError):
                result_json = {}

        return result_json, res.status_code

    def _post_dlp_api_call(self, url_suffix: str = "", payload: dict = None, full_url: str = ""):
        """
        Makes a POST HTTP(s) call to the DLP API
        Args:
            url_suffix: URL suffix for dlp api call
            payload: Optional JSON payload
            full_url: Absolute URL (takes precedence over url_suffix)
        """
        count = 0

        while count < MAX_ATTEMPTS:
            http_kwargs: dict[str, Any] = {
                "method": "POST",
                "headers": {"Authorization": f"Bearer {self.access_token}"},
                "json_data": payload,
                "ok_codes": [200, 201, 204],
                "error_handler": self._handle_4xx_errors,
                "resp_type": "response",
                "return_empty_response": True,
            }
            if full_url:
                http_kwargs["full_url"] = full_url
            else:
                http_kwargs["url_suffix"] = url_suffix
            res = self._http_request(**http_kwargs)
            if res.status_code < 400 or res.status_code >= 500:
                break
            count += 1

        result_json = {}
        if res.status_code != 204:
            try:
                result_json = res.json()
            # when installing simplejson the type of exception is requests.exceptions.JSONDecodeError
            except (json.decoder.JSONDecodeError, requests.exceptions.JSONDecodeError):
                result_json = {}

        return result_json, res.status_code

    def set_access_token(self, access_token):
        self.access_token = access_token

    def get_dlp_report(self, report_id: str, fetch_snippets=False, service_name: str | None = None):
        """
        Fetches DLP reports
        Args:
            report_id: Report ID to fetch from DLP service
            fetch_snippets: if True, fetches the snippets
            service_name: Optional DLP service the report belongs to. When omitted, the
                service defaults to Prisma Access on the server side.

        Returns: DLP Report json
        """
        url = REPORT_URL.format(report_id)
        if fetch_snippets:
            url = url + "?fetchSnippets=true"

        extra_headers = {SERVICE_NAME_HEADER: service_name} if service_name else None
        return self._get_dlp_api_call(url, extra_headers=extra_headers)

    def _v4_incidents_url(self) -> str:
        """Build the absolute v4 incidents URL from the configured base URL's host.

        The v4 API is not versioned under the v1 base path, so only the scheme and
        host are reused. Deriving the path by string replacement on ``base_url``
        silently no-ops when the URL is customized, so it is not used here.
        """
        parsed = urllib.parse.urlparse(self._base_url)
        return f"{parsed.scheme}://{parsed.netloc}{V4_INCIDENTS_PATH}"

    def get_incidents_first_page(
        self,
        start_time_ms: int,
        end_time_ms: int,
        filter_expression: str = "",
        page_size: int = V4_PAGE_SIZE,
    ) -> tuple[dict[str, Any], int]:
        """Start a v4 incident inventory query and fetch its first page.

        Args:
            start_time_ms: Start time in epoch milliseconds (inclusive).
            end_time_ms: End time in epoch milliseconds (inclusive).
            filter_expression: Server-side filter expression. Empty = no filtering.
            page_size: Rows per page.

        Returns:
            (response_json, status_code) — response contains ``rows``, ``status``,
            ``query_token`` and ``total_rows``.
        """
        payload: dict[str, Any] = {
            "time_range": "CUSTOM",
            "start_time": start_time_ms,
            "end_time": end_time_ms,
            "sort_by": "IncidentCreatedDate",
            "sort_order": "ASC",
            "page_size": page_size,
        }
        if filter_expression:
            payload["filter"] = filter_expression

        return self._post_dlp_api_call(full_url=self._v4_incidents_url(), payload=payload)

    def get_incidents_next_page(self, token: str, offset: int, page_size: int = V4_PAGE_SIZE) -> tuple[dict[str, Any], int]:
        """Fetch a subsequent page of an already-started v4 inventory query.

        Args:
            token: Query token returned by ``get_incidents_first_page``.
            offset: Zero-indexed row offset into the query result set.
            page_size: Rows per page.

        Returns:
            (response_json, status_code)
        """
        query_string = urllib.parse.urlencode({"token": token, "offset": offset, "pageSize": page_size})
        return self._get_dlp_api_call(full_url=f"{self._v4_incidents_url()}?{query_string}")

    def get_incident_details(self, incident_id: str) -> tuple[dict[str, Any], int]:
        """Get the full details of a single incident from the v4 per-incident endpoint.

        Unlike the inventory query, this endpoint returns the full row: user, URL, network
        source and destination, asset, device, data profile and data pattern details.

        Args:
            incident_id: The DLP incident ID.

        Returns:
            (response_json, status_code) — response contains ``status`` and ``rows``.
        """
        return self._get_dlp_api_call(full_url=f"{self._v4_incidents_url()}/{urllib.parse.quote(incident_id, safe='')}")

    def update_dlp_incident(
        self,
        incident_id: str,
        feedback: FeedbackStatus,
        user_id: str,
        region: str,
        report_id: str,
        dlp_channel: str,
        error_details: str = None,
    ):
        """
        Update Incident with user provided feedback
        Args:
            incident_id: The id of the incident to update
            feedback: 'business_justified', 'true_positive' or 'false_positive'
            user_id: The user that initiated the request
            region: The DLP region
            report_id: The report ID for the incident
            dlp_channel: The DLP channel (service name)
            error_details: The error details if there is an error

        Returns: DLP Incident json
        """
        payload = {"user_id": user_id, "report_id": report_id, "service_name": dlp_channel}
        if error_details:
            payload["error_details"] = error_details

        url = f"{UPDATE_INCIDENT_URL}/{incident_id}?feedback_type={feedback.value}&region={to_feedback_region(region)}"
        return self._post_dlp_api_call(url, payload)

    def query_for_sleep_time(self):
        resp, status = self._get_dlp_api_call(SLEEP_TIME_URL)
        return resp


def parse_data_pattern_rule(report_json, verdict_field, results_field):
    """
    Parses data pattern matches from a given rule in DLP report JSON
    Args:
        report_json: DLP report json
        verdict_field: Name of the verdict field
        results_field: Name of the result field

    Returns: data pattern matches for the given rule

    """
    if report_json.get(verdict_field) != "MATCHED":
        return []
    data_patterns = []
    for dp in report_json.get("scanContentRawReport", {}).get(results_field, []):
        if (dp.get("state") == "EVALUATED") and (dp.get("unique_detection_frequency", 0) >= 1):
            data_patterns.append(
                {
                    "DataPatternName": dp.get("name"),
                    "LowConfidenceFrequency": dp.get("low_confidence_frequency"),
                    "HighConfidenceFrequency": dp.get("high_confidence_frequency"),
                    "MediumConfidenceFrequency": dp.get("medium_confidence_frequency"),
                    "MatchedConfidenceLevel": dp.get("matched_confidence_level"),
                    "Detections": dp.get("detections"),
                }
            )
    return data_patterns


def parse_data_profiles(report_json: dict) -> list:
    """
    Parses the data_profiles array from the DLP report JSON.
    Args:
        report_json: DLP report JSON

    Returns: List of parsed data profile dicts with CamelCase keys
    """
    profiles = []
    data_profiles = report_json.get("data_profiles") or []
    for profile in data_profiles:
        parsed_patterns = []
        data_patterns = profile.get("data_patterns") or []
        for pattern in data_patterns:
            parsed_patterns.append(
                {
                    "Id": pattern.get("id"),
                    "IsMatched": pattern.get("is_matched"),
                    "ConfidenceLevel": pattern.get("confidence_level"),
                    "OccurrenceCount": pattern.get("occurrence_count"),
                    "OccurrenceOperatorType": pattern.get("occurrence_operator_type"),
                    "OccurrenceLow": pattern.get("occurrence_low"),
                    "OccurrenceHigh": pattern.get("occurrence_high"),
                }
            )
        profiles.append(
            {
                "Name": profile.get("name"),
                "Id": profile.get("id"),
                "Version": profile.get("version"),
                "IsTriggered": profile.get("is_triggered"),
                "DataPatterns": parsed_patterns,
            }
        )
    return profiles


def parse_data_patterns(report_json):
    """
    Parse data pattern matches from the raw report
    Args:
        report_json: DLP report JSON

    Returns: Data pattern matches
    """
    data_patterns = []
    data_patterns.extend(parse_data_pattern_rule(report_json, "data_pattern_rule_1_verdict", "data_pattern_rule_1_results"))
    data_patterns.extend(parse_data_pattern_rule(report_json, "data_pattern_rule_2_verdict", "data_pattern_rule_2_results"))
    data_profiles = parse_data_profiles(report_json)
    result: dict = {"DataProfile": report_json.get("data_profile_name"), "DataPatternMatches": data_patterns}
    if data_profiles:
        result["DataProfiles"] = data_profiles
    return result


def convert_to_human_readable(data_patterns):
    """
    Converts the results for human readable format
    Args:
        data_patterns: Data Pattern matches

    Returns: Human Readable Format result
    """
    matches: list = []
    if not data_patterns:
        return matches
    headers = ["DataPatternName", "ConfidenceFrequency", "MatchedConfidenceLevel"]
    for k in data_patterns.get("DataPatternMatches", []):
        match = {
            "DataPatternName": k.get("DataPatternName"),
            "ConfidenceFrequency": {
                "Low": k.get("LowConfidenceFrequency"),
                "Medium": k.get("MediumConfidenceFrequency"),
                "High": k.get("HighConfidenceFrequency"),
            },
            "MatchedConfidenceLevel": k.get("MatchedConfidenceLevel"),
        }
        index = 1
        detections = k.get("Detections", [])
        if detections:
            for detection in detections:
                col = f"Detection {index}"
                if col not in headers:
                    headers.append(col)
                match[col] = detection
                index += 1
        matches.append(match)
    title = "DLP Report for profile: {}".format(data_patterns.get("DataProfile"))
    return tableToMarkdown(title, matches, headers)


def parse_dlp_report(report_json) -> CommandResults:
    """
    Parses DLP Report for display
    Args:
        report_json: DLP report json

    Returns: DLP report results
    """
    data_patterns = parse_data_patterns(report_json)
    return CommandResults(
        outputs_prefix="DLP.Report",
        outputs_key_field="DataPatternName",
        outputs=data_patterns,
        readable_output=convert_to_human_readable(data_patterns),
        raw_response=report_json,
    )


def get_dlp_report_command(client: Client, args: dict) -> CommandResults:
    """
    Retrieves a DLP report and parses it for display.
    Args:
        client: DLP client
        args: Command arguments

    Returns: DLP report results
    """
    report_id = args.get("report_id", "")
    fetch_snippets = argToBoolean(args.get("fetch_snippets"))
    service_name = args.get("service_name")
    report_json, _ = client.get_dlp_report(report_id, fetch_snippets, service_name)
    return parse_dlp_report(report_json)


def incident_details_to_human_readable(incident_id: str, incident: dict) -> str:
    """
    Build the war-room table of the main fields of a v4 incident detail row.

    Args:
        incident_id: The DLP incident ID the command was called with.
        incident: The ``rows[0]`` object of the per-incident response.

    Returns:
        str: Markdown table.
    """
    data_profiles = incident.get("data_profiles") or []
    row = {
        "ID": incident.get("id"),
        "Status": incident.get("status"),
        "Severity": incident.get("severity"),
        "Action": incident.get("action"),
        "Channel": incident.get("control_point"),
        "User Email": incident.get("user_email"),
        "User Name": incident.get("user_name"),
        "User Department": incident.get("user_department"),
        "User Manager": incident.get("user_manager"),
        "URL": incident.get("url"),
        "Source": incident.get("source"),
        "Destination": incident.get("destination"),
        "Asset Name": incident.get("asset_name"),
        "Data Profiles": ", ".join(str(p.get("name")) for p in data_profiles if isinstance(p, dict) and p.get("name")),
    }
    return tableToMarkdown(f"DLP Incident {incident_id}", row, headers=INCIDENT_DETAILS_HEADERS, removeNull=False)


@polling_function(
    name="pan-dlp-get-incident-details",
    interval=arg_to_number(demisto.args().get("interval_in_seconds", 30)) or 30,
    timeout=arg_to_number(demisto.args().get("timeout_in_seconds", 600)) or 600,
    requires_polling_arg=False,
)
def get_incident_details_command(args: dict, client: Client) -> PollResult:
    """
    Get the full details of a single DLP incident, polling while the backend reports PENDING.

    Args:
        args: Command arguments.
        client: DLP client.

    Returns:
        PollResult: The incident when READY, otherwise a request to poll again.
    """
    incident_id = str(args.get("incident_id") or "").strip()
    if not incident_id:
        raise DemistoException("The incident_id argument is required.")
    polling = argToBoolean(args.get("polling", True))

    response, status_code = client.get_incident_details(incident_id)
    demisto.debug(f"Incident details for {incident_id=}: {status_code=}, status={response.get('status')}.")

    # The endpoint does not document its unknown-ID response, so both 400 and 404 mean "not found".
    if status_code in (400, 404):
        raise DemistoException(f"Incident {incident_id} was not found.")
    if status_code not in (200, 201, 204):
        error_message = response.get("error") or response.get("message") or "Could not determine the error reason."
        raise DemistoException(
            f"Failed to get the details of incident {incident_id}, got status code {status_code}. {error_message}"
        )

    rows = response.get("rows") or []
    query_status = response.get("status")
    if not rows:
        if query_status == "PENDING":
            if not polling:
                raise DemistoException(f"Incident {incident_id} details are not ready yet. Retry the command.")
            return PollResult(response=None, continue_to_poll=True, args_for_next_run=args)
        if query_status == "READY":
            raise DemistoException(f"Incident {incident_id} was not found.")
        # Any other status (or an empty body) is a backend failure, not a missing incident.
        status_description = response.get("status_description") or "Could not determine the error reason."
        raise DemistoException(
            f"Failed to get the details of incident {incident_id}, got query status {query_status}. {status_description}"
        )

    incident = rows[0]
    return PollResult(
        response=CommandResults(
            outputs_prefix="DLP.Incident",
            outputs_key_field="id",
            outputs=incident,
            readable_output=incident_details_to_human_readable(incident_id, incident),
            raw_response=response,
        ),
        continue_to_poll=False,
    )


def test(client: Client, params: dict):
    """Test Function to test validity of access and refresh tokens"""
    now_ms = int(datetime.now(tz=UTC).timestamp() * 1000)
    one_hour_ago_ms = now_ms - 3_600_000
    report_json, status_code = client.get_incidents_first_page(
        start_time_ms=one_hour_ago_ms, end_time_ms=now_ms, filter_expression=build_incident_filter(params), page_size=1
    )
    if status_code in [200, 204]:
        return_results("ok")
    else:
        message = f"Integration test failed: Unexpected status ({status_code}) - "
        if "error" in report_json:
            message += f"Error message: \"{report_json.get('error')}\""
        else:
            message += "Could not determine the error reason. Make sure the incident filter parameters are configured correctly."
        raise DemistoException(message)


def print_debug_msg(msg: str):
    """
    Prints a message to debug with PAN-DLP-Msg prefix.
    Args:
        msg (str): Message to be logged.

    """
    demisto.debug(f"PAN-DLP-Msg - {msg}")


def to_feedback_region(region: str) -> str:
    """Translate an incident region to the region name the incident feedback API accepts."""
    region = (region or "").lower()
    return FEEDBACK_REGION_ALIASES.get(region, region)


def get_feedback_service_name(dlp_channel: str) -> str:
    """Return the service name to send for the incident feedback.

    Falls back to the PAN DLP Channel field of the incident the command runs in, since the API
    rejects feedback without a valid service name and most playbook tasks do not pass the channel.
    """
    incident_channel = ((demisto.incident() or {}).get("CustomFields") or {}).get("pandlpchannel")
    channel = (dlp_channel or incident_channel or "").lower()
    if not channel:
        raise DemistoException(
            "The dlp_channel argument is required. Provide the PAN DLP Channel of the incident, for example ngfw."
        )
    if channel not in FEEDBACK_SERVICE_NAMES:
        raise DemistoException(
            f"Incidents from the {channel} DLP channel do not support feedback updates. "
            f"Supported channels: {', '.join(sorted(FEEDBACK_SERVICE_NAMES))}."
        )
    return channel


def update_incident_command(client: Client, args: dict) -> CommandResults:
    incident_id = args.get("incident_id", "")
    feedback = args.get("feedback", "")
    user_id = args.get("user_id", "")
    region = args.get("region", "")
    report_id = args.get("report_id", "")
    dlp_channel = get_feedback_service_name(args.get("dlp_channel", ""))
    error_details = args.get("error_details")
    feedback_enum = FeedbackStatus[feedback.upper()]
    result_json, status = client.update_dlp_incident(
        incident_id, feedback_enum, user_id, region, report_id, dlp_channel, error_details
    )
    if status not in (200, 201, 204):
        error_message = result_json.get("error") or result_json.get("message") or "Could not determine the error reason."
        raise DemistoException(
            f"Failed to update the feedback of incident {incident_id}, got status code {status}. {error_message}"
        )

    output = {"feedback": feedback_enum.value, "success": True}
    if feedback_enum == FeedbackStatus.EXCEPTION_GRANTED:
        minutes = result_json.get("expiration_duration_in_minutes")
        if minutes and minutes < 60:
            output["duration"] = f"{minutes} minutes"
        elif minutes:
            output["duration"] = f"{minutes / 60} hours"

        result = CommandResults(outputs_prefix="Exemption", outputs_key_field="duration", outputs=output)
    else:
        result = CommandResults(outputs_prefix="IncidentUpdate", outputs_key_field="feedback", outputs=output)
    return result


def parse_incident_details(compressed_details: str):
    details_byte_data = bz2.decompress(base64.b64decode(compressed_details))
    details_string = details_byte_data.decode("utf-8")
    details_obj = json.loads(details_string)
    demisto.debug(f"Parsed incident details: {details_obj}.")
    return details_obj


def build_filter_clause(field: str, values: str | list[str] | None) -> str:
    """
    Build a single ``<Field> in (...)`` clause of the v4 filter expression.

    Values configured on the instance are translated to the values the column stores:
    the readable names in ``FILTER_VALUE_MAPS`` are looked up, and the enum-backed fields
    listed in ``UPPERCASE_FILTER_FIELDS`` are uppercased. A value that matches neither is
    passed through, so a stored value may also be configured directly.

    Quotes, backslashes and control characters are rejected rather than dropped. A
    dropped value would silently widen the query — losing every token removes the
    clause altogether, so an instance meant to watch one channel would fetch them all.

    Args:
        field: Filter field name, as declared by the v4 API (case-sensitive).
        values: Configured values, either as a list (a multi-select parameter is handed
            to the integration as a list) or as a comma-separated string.

    Returns:
        str: Filter clause, or an empty string when nothing is configured.

    Raises:
        DemistoException: If a value contains a character that cannot be represented in
            the filter expression.
    """
    tokens = []
    for value in argToList(values):
        token = str(value).strip()
        if not token:
            continue
        if UNSAFE_FILTER_VALUE.search(token):
            raise DemistoException(
                f"Invalid value {token!r} for the {field} filter: quotes, backslashes and "
                "control characters are not supported."
            )
        mapped = FILTER_VALUE_MAPS.get(field, {}).get(token.lower())
        if mapped is not None:
            token = mapped
        elif field in UPPERCASE_FILTER_FIELDS:
            token = token.upper()
        tokens.append(token)

    if not tokens:
        return ""
    return "{} in ({})".format(field, ", ".join(f"'{token}'" for token in tokens))


def build_incident_filter(params: dict) -> str:
    """
    Combine every configured filter parameter into one v4 filter expression.

    Args:
        params: Integration instance configuration parameters.

    Returns:
        str: ``AND``-joined filter expression, or an empty string when no filter is
            configured, in which case the query covers everything the tenant can see.
    """
    clauses = [build_filter_clause(field, params.get(param)) for param, field in FILTER_PARAMS.items()]
    return " AND ".join(clause for clause in clauses if clause)


def to_xsoar_severity(dlp_severity: Any) -> float:
    """
    Translate a DLP incident severity to the XSOAR severity scale.

    Args:
        dlp_severity: The row's severity, either the stored number (1-5) or its readable name.

    Returns:
        float: The matching IncidentSeverity value, or IncidentSeverity.UNKNOWN when unrecognized.
    """
    severity = str(dlp_severity).strip().lower() if dlp_severity is not None else ""
    # Readable names are accepted too, translated with the same map the severity filter uses.
    severity = FILTER_VALUE_MAPS["Severity"].get(severity, severity)
    return XSOAR_SEVERITY_BY_DLP_SEVERITY.get(severity, IncidentSeverity.UNKNOWN)


def parse_created_date(value: Any) -> datetime | None:
    """
    Normalize a v4 ``created_date`` into a timezone-aware datetime.

    The field is typed as a number but the unit is not pinned by the contract —
    seconds, milliseconds and microseconds all appear — so the magnitude decides.
    Strings are handed to ``dateparser``.

    Args:
        value: Raw ``created_date`` value from a v4 inventory row.

    Returns:
        datetime | None: Parsed timestamp, or None when it cannot be parsed.
    """
    if value is None or value == "":
        return None

    if isinstance(value, (int, float)) or (isinstance(value, str) and value.strip().lstrip("-").isdigit()):
        seconds = float(value)
        if abs(seconds) >= 1e14:  # microseconds
            seconds /= 1_000_000
        elif abs(seconds) >= 1e11:  # milliseconds
            seconds /= 1_000
        try:
            return datetime.fromtimestamp(seconds, tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None

    return dateparser.parse(str(value), settings={"TIMEZONE": "UTC", "RETURN_AS_TIMEZONE_AWARE": True})


def create_incident(row: dict, created_at: datetime, incident_type: str = "Data Loss Prevention") -> dict[str, Any]:
    """
    Create an XSOAR incident from a v4 incident inventory row.

    Maps the flat v4 row onto the rawJSON keys the v1 fetch emitted — including the
    nested ``previousNotification`` and ``incidentDetails.headers`` shapes — so that
    downstream classifiers, layouts and playbooks keep resolving unchanged.

    Args:
        row: Single item from the v4 ``rows`` array.
        created_at: Parsed incident creation time.
        incident_type: Incident type label (default: "Data Loss Prevention").

    Returns:
        dict[str, Any]: XSOAR incident dict.
    """
    incident_id = row.get("incident_id", "")
    control_point = row.get("control_point") or ""
    # The server unwraps the data profiles JSON and derives data_profile_id from the
    # last element, so the matching name/version come from the same element.
    data_profiles = row.get("data_profiles") or []
    data_profile = data_profiles[-1] if data_profiles else {}

    raw_incident: dict[str, Any] = {
        "incidentId": incident_id,
        "userId": row.get("source"),
        "tenantId": None,
        "reportId": row.get("report_id"),
        "dataProfileId": row.get("data_profile_id"),
        "dataProfileName": data_profile.get("name"),
        "dataProfileVersion": data_profile.get("version"),
        "action": row.get("action"),
        "channel": control_point.lower().replace("_", "-"),
        "filename": row.get("asset_name"),
        "checksum": None,
        "fileType": None,
        "source": control_point,
        "appId": None,
        "appName": row.get("destination"),
        "createdAt": created_at.isoformat(),
        "region": row.get("source_region"),
        "previousNotification": {"feedback_status": row.get("feedback_status")},
        "incidentDetails": {
            # The incoming mapper copies this value into the severity field unchanged.
            "headers": [{"attribute_name": "severity", "attribute_value": to_xsoar_severity(row.get("severity"))}],
            # The incoming mapper reads the App incident field from incidentDetails.app_details.name,
            # which the v1 fetch filled from the compressed details blob. "destination" is that
            # same value: the control point reports the application it resolved, and the inventory
            # API returns it under this name. Do not read "destination" from the incident-detail
            # API expecting the same thing - there the key means the network destination address.
            "app_details": {"name": row.get("destination")},
        },
    }

    demisto.debug(f"Creating new incident with {incident_id=} in region={raw_incident['region']}.")
    event_dump = json.dumps(raw_incident)

    return {
        "name": f"Palo Alto Networks DLP Incident {incident_id}",
        "type": incident_type,
        "occurred": created_at.isoformat(),
        "rawJSON": event_dump,
        "details": event_dump,
    }


def compute_next_run(
    incident_ids_committed_timestamps: dict[str, int],
    last_run: dict[str, Any],
    has_new_incidents: bool,
    last_queried_end_time: int,
    look_back_minutes: int = 0,
) -> dict[str, Any]:
    """
    Compute the next run state based on fetched incidents using their committed timestamps.

    Retains incident IDs within the lookback retention window
    `[max_ts - (look_back_minutes * 60 + END_TIME_BUFFER), max_ts]` so that the next
    fetch can deduplicate incidents re-queried due to lookback.

    When no new incidents were fetched, advances `start_timestamp` to `last_queried_end_time`
    so the query window always slides forward and never grows unboundedly.

    Args:
        incident_ids_committed_timestamps (dict[str, int]): Mapping of incident ID → committedAt
            epoch timestamp (seconds). Must include carry-over IDs from the previous last run.
        last_run (dict[str, Any]): Previous last run state.
        has_new_incidents (bool): Whether any new (non-duplicate) incidents were fetched.
        last_queried_end_time (int): The end_time of the last queried interval. Used to advance
            start_timestamp when no new incidents are found.
        look_back_minutes (int): Minutes of lookback configured for the integration. Determines
            how wide the ID retention window is. Defaults to 0.

    Returns:
        dict[str, Any]: Next run state with `start_timestamp` and `last_ids_timestamps`.
    """
    if not has_new_incidents:
        demisto.debug(
            f"No new incidents were fetched. Advancing last run {START_TIMESTAMP_KEY} to {last_queried_end_time=} "
            "to slide the query window forward."
        )
        return {**last_run, START_TIMESTAMP_KEY: last_queried_end_time}

    new_last_committed_timestamp = max(incident_ids_committed_timestamps.values())

    # Retain IDs within (look_back_minutes * 60 + END_TIME_BUFFER) seconds of the latest timestamp
    # so they are available for deduplication on the next fetch that re-queries the lookback window.
    retention_cutoff = new_last_committed_timestamp - (look_back_minutes * 60 + END_TIME_BUFFER)
    demisto.debug(f"Computing next run: {new_last_committed_timestamp=}, {look_back_minutes=}, {retention_cutoff=}.")

    new_last_ids_timestamps: dict[str, int] = {
        _id: ts for _id, ts in incident_ids_committed_timestamps.items() if ts >= retention_cutoff
    }

    demisto.debug(f"Retaining {len(new_last_ids_timestamps)} incident IDs in last run for deduplication.")
    return {START_TIMESTAMP_KEY: new_last_committed_timestamp, LAST_IDS_TIMESTAMPS_KEY: new_last_ids_timestamps}


def get_start_end_time_intervals(start: int, end: int, seconds_delta: int) -> list[tuple[int, int]]:
    """
    Generate a list of time interval tuples from start to end timestamp.

    Args:
        start (int): Starting epoch timestamp in seconds
        end (int): Ending epoch timestamp in seconds
        seconds_delta (int): The delta in seconds for each interval

    Returns:
        A list of tuples where each tuple contains (interval_start, interval_end)

    Example:
        >>> get_start_end_time_intervals(0, 900, 300)
        [(0, 300), (300, 600), (600, 900)]
    """
    intervals: list[tuple[int, int]] = []
    current = start

    while current < end:
        next_timestamp = min(current + seconds_delta, end)
        intervals.append((current, next_timestamp))
        current = next_timestamp

    return intervals


def _migrate_last_run(last_run: dict[str, Any], start_timestamp: int) -> dict[str, int]:
    """
    Migrate the legacy `last_ids` list schema to the new `last_ids_timestamps` dict schema.

    Legacy IDs are seeded with `start_timestamp` as a conservative deduplication baseline.

    Args:
        last_run (dict[str, Any]): Raw last run object from `demisto.getLastRun()`.
        start_timestamp (int): Epoch timestamp (seconds) to assign to each migrated ID.

    Returns:
        dict[str, int]: Mapping of incident_id → committedAt epoch timestamp.
    """
    if LAST_IDS_TIMESTAMPS_KEY in last_run:
        return dict(last_run[LAST_IDS_TIMESTAMPS_KEY])

    # Legacy schema: plain list of IDs — migrate by seeding with start_timestamp
    legacy_ids: list[str] = last_run.get(LAST_IDS_KEY) or []
    if legacy_ids:
        demisto.debug(
            f"Migrating {len(legacy_ids)} legacy incident IDs from '{LAST_IDS_KEY}' "
            f"to '{LAST_IDS_TIMESTAMPS_KEY}' schema, seeding with {start_timestamp=}."
        )
    return {incident_id: start_timestamp for incident_id in legacy_ids}


def fetch_notifications(
    client: Client,
    filter_expression: str,
    first_fetch_timestamp: int,
    incident_type: str = "Data Loss Prevention",
    max_fetch: int = DEFAULT_MAX_FETCH,
    look_back_minutes: int = 0,
) -> tuple[dict, list[dict]]:
    """
    Fetch DLP notifications using time-based queries with ID-based deduplication and optional lookback.

    Args:
        client (Client): DLP API client.
        filter_expression (str): Server-side filter expression narrowing the incidents fetched.
        first_fetch_timestamp (int): Timestamp to use for first fetch (unix epoch seconds).
        incident_type (str): Type of incident to create (default: "Data Loss Prevention").
        max_fetch (int): Maximum number of incidents to fetch (default: DEFAULT_MAX_FETCH).
        look_back_minutes (int): Minutes to look back from the last committed timestamp to catch
            late-indexed incidents. Defaults to 0 (no lookback).

    Returns:
        tuple[dict, list[dict]]: Next run state and list of new incidents.
    """
    integration_context = demisto.getIntegrationContext()
    access_token = integration_context.get(ACCESS_TOKEN)
    if access_token:
        client.set_access_token(access_token)

    last_run = demisto.getLastRun() or {}  # May return as "None" on the first fetch
    demisto.debug(f"Got {last_run=}.")
    start_timestamp = last_run.get(START_TIMESTAMP_KEY) or first_fetch_timestamp

    # Apply lookback: re-query from (start_timestamp - look_back_minutes) to catch late-indexed incidents
    effective_start_timestamp = start_timestamp - look_back_minutes * 60
    demisto.debug(f"Lookback applied: {look_back_minutes=}, {start_timestamp=}, {effective_start_timestamp=}.")

    # Provide buffer to account for minor indexing delays
    end_timestamp = int(datetime.now(tz=UTC).timestamp()) - END_TIME_BUFFER

    # Migrate legacy schema and seed the deduplication accumulator with previously seen IDs
    fetched_incident_ids_committed_timestamps: dict[str, int] = _migrate_last_run(last_run, start_timestamp)

    demisto.debug(f"Starting to fetch incidents using {max_fetch=} between {effective_start_timestamp=} and {end_timestamp=}.")
    demisto.debug(
        f"Deduplicating using {len(fetched_incident_ids_committed_timestamps)} IDs: "
        f"{list(fetched_incident_ids_committed_timestamps.keys())}."
    )

    new_incidents: list[dict] = []

    # Convert to milliseconds for the v4 API
    start_time_ms = effective_start_timestamp * 1000
    end_time_ms = end_timestamp * 1000

    # A single query covers every configured region, so the watermark below is derived
    # from all of them rather than from whichever region happened to be queried last.
    resp, status_code = client.get_incidents_first_page(
        start_time_ms=start_time_ms, end_time_ms=end_time_ms, filter_expression=filter_expression
    )
    rows: list[dict] = resp.get("rows") or []
    demisto.debug(f"First page: {len(rows)} rows, total_rows={resp.get('total_rows')}, status={resp.get('status')}.")

    # Persist a token that may have been refreshed during the call above before returning early.
    demisto.debug("Updating integration context with access token.")
    demisto.setIntegrationContext({ACCESS_TOKEN: client.access_token})

    # An unread window must not be treated as an empty one. compute_next_run advances the
    # watermark whenever no incidents are returned, so returning early without touching the
    # last run is what keeps a failed query from skipping the window it never read.
    if status_code not in (200, 201, 204):
        error_message = resp.get("error") or "Could not determine the error reason."
        raise DemistoException(
            f"Failed to query incidents, got status code {status_code}. {error_message} "
            "The last run was left unchanged, so this time window is re-queried on the next fetch."
        )

    # The backend can acknowledge a query before its results are ready. Rather than polling
    # within the fetch, the same window is re-queried on the next fetch, widened to "now".
    if resp.get("status") == "PENDING" and not rows:
        demisto.debug("Query results are not ready yet. Leaving the last run unchanged to re-query this window.")
        return last_run, []

    query_token = resp.get("query_token") or ""
    total_rows = resp.get("total_rows") or 0
    # Set when paging stops before the result set was fully read, so the unread part of the
    # window is not mistaken for an empty one.
    incomplete_reason = ""

    offset = 0
    while rows:
        offset += len(rows)
        for row in rows:
            if len(new_incidents) >= max_fetch:
                break

            incident_id = row.get("incident_id", "")
            if incident_id in fetched_incident_ids_committed_timestamps:
                demisto.debug(f"Skipping duplicate {incident_id=}.")
                continue

            created_at = parse_created_date(row.get("created_date"))
            if created_at is None:
                demisto.debug(f"Skipping {incident_id=}, unparsable created_date={row.get('created_date')!r}.")
                continue

            new_incidents.append(create_incident(row, created_at, incident_type))
            fetched_incident_ids_committed_timestamps[incident_id] = int(created_at.timestamp())

        if len(new_incidents) >= max_fetch or (total_rows and offset >= total_rows):
            break

        if not query_token:
            # Without total_rows, a full page is the only sign that more rows may follow.
            if total_rows or len(rows) >= V4_PAGE_SIZE:
                incomplete_reason = f"No query token was returned after reading {offset} of {total_rows or 'unknown'} rows."
            break

        resp, status_code = client.get_incidents_next_page(query_token, offset)
        if status_code not in (200, 201, 204):
            error_message = resp.get("error") or "Could not determine the error reason."
            incomplete_reason = f"Failed to fetch the page at {offset=}, got status code {status_code}. {error_message}"
            break

        rows = resp.get("rows") or []
        demisto.debug(f"Fetched {len(rows)} rows at {offset=}.")
        if not rows and total_rows and offset < total_rows:
            incomplete_reason = f"Got an empty page after reading {offset} of {total_rows} rows."

    demisto.debug(f"Finished fetching. Got {len(new_incidents)} new incidents.")
    demisto.debug(f"Fetched incidents: {[inc.get('name') for inc in new_incidents]}.")

    # Same contract as the first-page check above: an unread window must not advance the watermark.
    # Incidents already collected are still returned, since the next run resumes from the latest of them.
    if incomplete_reason and not new_incidents:
        raise DemistoException(
            f"{incomplete_reason} The last run was left unchanged, so this time window is re-queried on the next fetch."
        )
    if incomplete_reason:
        demisto.info(f"{incomplete_reason} Returning the {len(new_incidents)} incidents collected so far.")

    next_run = compute_next_run(
        fetched_incident_ids_committed_timestamps,
        last_run=last_run,
        look_back_minutes=look_back_minutes,
        has_new_incidents=bool(new_incidents),
        last_queried_end_time=end_timestamp,
    )
    demisto.debug(f"Computed updated {next_run=}.")
    return next_run, new_incidents


def fetch_incidents(client: Client, params: dict) -> tuple[dict, list[dict]]:
    """
    Fetch incidents from Palo Alto Networks Enterprise DLP using time-based queries with deduplication.

    Args:
        client (Client): DLP API client instance.
        params (dict): Integration instance configuration parameters.

    Returns:
        tuple[dict, list[dict]]: Next run state and list of fetched incidents.
    """
    filter_expression = build_incident_filter(params)
    demisto.debug(f"Fetching incidents with {filter_expression=}.")
    incident_type = params.get("incidentType", "Data Loss Prevention")

    first_fetch = params.get("first_fetch") or DEFAULT_FIRST_FETCH
    first_fetch_datetime = arg_to_datetime(first_fetch, settings={"TIMEZONE": "UTC"})
    first_fetch_timestamp = int(first_fetch_datetime.timestamp())  # type: ignore

    max_fetch = arg_to_number(params.get("max_fetch")) or DEFAULT_MAX_FETCH
    look_back_minutes = arg_to_number(params.get("look_back")) or 0

    return fetch_notifications(
        client=client,
        filter_expression=filter_expression,
        first_fetch_timestamp=first_fetch_timestamp,
        incident_type=incident_type,
        max_fetch=max_fetch,
        look_back_minutes=look_back_minutes,
    )


def exemption_eligible_command(args: dict, params: dict) -> CommandResults:
    data_profile = args.get("data_profile")
    eligible_list = params.get("dlp_exemptible_list", "")
    if eligible_list == "*":
        eligible = True
    else:
        eligible = data_profile in eligible_list

    result = {"eligible": eligible}
    return CommandResults(outputs_prefix="DLP.exemption", outputs_key_field="eligible", outputs=result)


def slack_bot_message_command(args: dict, params: dict):
    message_template = params.get("dlp_slack_message", "")
    template = Template(message_template)
    message = template.substitute(
        user=args.get("user"),
        file_name=args.get("file_name"),
        data_profile_name=args.get("data_profile_name"),
        app_name=args.get("app_name"),
        snippets=args.get("snippets", ""),
    )
    result = {"message": message}
    return CommandResults(outputs_prefix="DLP.slack_message", outputs_key_field="slack_message", outputs=result)


def reset_last_run_command() -> CommandResults:
    """
    Deprecated command to reset flag inside integration context.
    Returns:
        CommandResults: Contains a human-readable message.
    """
    return CommandResults(
        readable_output="This command is deprecated."
        'Reset the "last run" timestamp via the integration instance configuration window.',
        entry_type=EntryType.WARNING,
    )


def main():
    """Main Function"""
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    try:
        print_debug_msg(f'Received parameters: {",".join(params.keys())}.')
        credentials = params.get("credentials", {})
        base_url = params.get("base_url") or DEFAULT_BASE_URL
        auth_url = params.get("auth_url") or DEFAULT_AUTH_URL
        verify = not params.get("insecure", True)
        proxy = params.get("proxy", False)
        use_client_credentials = argToBoolean(params.get(USE_CLIENT_CREDENTIALS, False))

        demisto.info(f"Command being called is {command}.")
        client = Client(base_url, auth_url, credentials, verify, proxy, use_client_credentials)

        if command == "pan-dlp-get-report":
            return_results(get_dlp_report_command(client, args))
        elif command == "fetch-incidents":
            next_run, new_incidents = fetch_incidents(client, params)
            demisto.incidents(new_incidents)
            demisto.setLastRun(next_run)
        elif command == "pan-dlp-update-incident":
            return_results(update_incident_command(client, args))
        elif command == "pan-dlp-get-incident-details":
            return_results(get_incident_details_command(args, client))
        elif command == "pan-dlp-exemption-eligible":
            return_results(exemption_eligible_command(args, params))
        elif command == "pan-dlp-slack-message":
            return_results(slack_bot_message_command(args, params))
        elif command == "pan-dlp-reset-last-run":
            return_results(reset_last_run_command())
        elif command == "test-module":
            test(client, params)
        else:
            raise NotImplementedError(f"Unknown command {command}.")

    except Exception as e:
        return_error(f"Failed to execute {command} command.\nError:\n{e!s}")


if __name__ in ["__builtin__", "builtins", "__main__"]:
    main()
