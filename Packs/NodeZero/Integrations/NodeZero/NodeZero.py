import hashlib
import ipaddress
import math
import re
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, date, datetime, timedelta
from typing import Any, NamedTuple
from urllib.parse import quote, urlparse

import demistomock as demisto
import requests
import urllib3
from CommonServerPython import *
from CommonServerUserPython import *

urllib3.disable_warnings()

""" CONSTANTS """

INTEGRATION_NAME = "NodeZero"
USER_AGENT_PRODUCT = "NodeZero-Cortex"
VERSION = "1"
VERSION_PATTERN = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}")  # a version that is safe in a header, used with fullmatch
REQUEST_ID_HEADER = "X-Request-ID"

AUTH_SUFFIX = "/v1/auth"
GRAPHQL_SUFFIX = "/v1/graphql"
REQUEST_TIMEOUT_SECONDS = 60
MAX_RETRIES = 3
RETRY_STATUSES = [429, 500, 502, 503, 504]
BACKOFF_FACTOR = 2
MAX_ERROR_DETAIL_LENGTH = 500
TOKEN_REFRESH_MARGIN_SECONDS = 300  # a token this close to its expiry is replaced
DEFAULT_TOKEN_LIFETIME_SECONDS = 3600 - 60  # used when a token has no readable expiry
TOKEN_CONTEXT_KEY = "auth_token"
TOKEN_EXPIRY_CONTEXT_KEY = "auth_token_expires_at"
TOKEN_OWNER_CONTEXT_KEY = "auth_token_owner"  # a hash of the URL and API key the token belongs to
TOKEN_OWNER_HASH_ITERATIONS = 100_000  # PBKDF2, so the stored owner can't be used to guess the API key

PAGE_SIZE = 100  # the largest page the API serves
JOIN_BATCH_SIZE = 25  # weaknesses looked up in one GraphQL request, as aliases
MAX_PAGES_PER_FETCH = 50  # a fetch run reads at most this many series pages, then resumes on the next run
FETCH_PAGE_BUDGET_SECONDS = 120  # a fetch run starts no new page after this long, then resumes on the next run
MAX_MODIFIED_PAGES = 50  # a get-modified-remote-data call reads at most this many pages; a longer scan resumes next call
MIRROR_STATE_VERSION = 2  # 2: one pending entry replaces resume_page and since
MIRROR_SCAN_INTERVAL = timedelta(minutes=15)  # get-modified-remote-data checks for a processed pentest at most this often
MIRROR_SCAN_LOOKBACK = timedelta(days=1)  # a scan reads the series last seen since this long before today (UTC)
MIRROR_SEEN_SLACK = timedelta(days=1)  # a resumed scan keeps the seen entries this far before its window start
MIRROR_SCAN_BUDGET_SECONDS = 120  # a scan call starts no new page after this long; the scan resumes next call
MIRROR_LAG = timedelta(days=1)  # a series row can reach the API this long after its last_seen_at (p99 ~5 hours)
LOOKBACK = timedelta(days=1)  # each fetch re-reads this far behind its cursor, for series that land late
FULL_READ_INTERVAL = timedelta(days=1)  # fetch and the mirroring scan read the series at least this often, pentest or not
MIRROR_CACHE_CONTEXT_KEY = "mirror_cache"  # the integration context key of the series rows recent scans reported
MIRROR_CACHE_VERSION = 1
MIRROR_CACHE_TTL = MIRROR_SCAN_INTERVAL  # never longer than MIRROR_SCAN_INTERVAL; see update_mirror_cache
MIRROR_CACHE_MAX_BYTES = 1024 * 1024  # every command run reads the whole integration context, so the cache stays small
DATE_FORMAT = "%Y-%m-%d"
LAST_RUN_VERSION = 2
SERIES_ID_LENGTH = 32  # hex characters of the Weakness Series ID: sha256(finding_series_uuid), as ServiceNow VR builds it
CREATED_KEY_LENGTH = 16  # hex characters of a Weakness Series ID kept in lastRun to remember that its incident exists
LAST_RUN_ERROR_BYTES = 1024 * 1024  # a larger lastRun is logged as an error; each stored series key adds about 20 bytes

DEFAULT_FIRST_FETCH = "7 days"
DEFAULT_MAX_FETCH = 200
MAX_FETCH_LIMIT = 1000
DEFAULT_COMMAND_LIMIT = 50
DEFAULT_COMMAND_SINCE = "7 days"
DEPRECATED_COMMAND_LOOKBACK = timedelta(days=7)  # nodezero-get-weaknesses reads weaknesses created this far back by default
DEPRECATED_COMMAND_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S"  # the created_at format nodezero-get-weaknesses sends, as version 1 did

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
DEFAULT_SEVERITIES = ["CRITICAL", "HIGH"]
LIFECYCLE_STATUSES = ["OPEN", "REGRESSED", "MITIGATED", "NO_LONGER_FOUND"]
INCIDENT_STATUSES = ["OPEN", "REGRESSED"]  # only a series in one of these statuses creates an incident
REGRESSED = "REGRESSED"
INCIDENT_TYPE = "NodeZero Weakness"
MIRROR_DIRECTIONS = {"None": None, "Incoming": "In"}
MIRROR_DIRECTION_DEFAULT = "Incoming"

MAX_HOSTNAME_LENGTH = 253
HOSTNAME_LABEL_PATTERN = re.compile(r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)")  # one RFC 1123 label, used with fullmatch
CVE_ID_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)  # used with fullmatch

# The record keys that nodezero-weakness-series-fetch outputs: the series fields. The command reads no weakness detail,
# so the detail fields (portal_url, remediation, target_hostname and so on) are not outputs.
SERIES_COMMAND_KEYS = [
    "weakness_series_id",
    "finding_series_uuid",
    "weakness_series_uuid",
    "name",
    "status",
    "is_open",
    "severity",
    "score",
    "vuln_id",
    "vuln_name",
    "vuln_short_name",
    "vuln_category",
    "first_seen_at",
    "last_seen_at",
    "first_found_op_id",
    "last_found_op_id",
    "last_pentested_op_id",
    "last_weakness_uuid",
    "weakness_series_found_count",
    "attack_paths_count",
    "total_impacts_count",
    "critical_impacts_count",
    "credentials_count",
    "downstream_impact_types_and_counts",
    "affected_asset_name",
    "affected_asset_short_name",
    "affected_asset_type",
    "ip",
    "port",
    "protocol",
    "target_ipv4_addresses",
    "target_ipv6_addresses",
]
SERIES_TABLE_HEADERS = [
    "WeaknessSeriesId",
    "Name",
    "Severity",
    "Status",
    "FoundCount",
    "LastSeenAt",
    "VulnId",
    "AffectedAssetName",
]

""" QUERIES """

SERIES_FIELDS = """
    finding_series_uuid
    uuid
    name
    status
    is_open
    severity
    score
    vuln_id
    vuln_name
    vuln_short_name
    vuln_category
    first_seen_at
    last_seen_at
    last_seen_date
    first_found_op_id
    last_found_op_id
    last_pentested_op_id
    last_weakness_uuid
    weakness_series_found_count
    attack_paths_count
    total_impacts_count
    critical_impacts_count
    credentials_count
    downstream_impact_types_and_counts
    affected_asset_name
    affected_asset_short_name
    affected_asset_type
    ip
    port
    protocol
"""


def series_page_query(operation: str) -> str:
    """A weakness_series_page query for the record fields, named `operation`."""
    return f"""
query {operation}($page_input: PageInput!) {{
  weakness_series_page(page_input: $page_input) {{
    weakness_series {{{SERIES_FIELDS}    }}
  }}
}}
"""


SERIES_PAGE_QUERY = series_page_query("CortexXsoarWeaknessSeriesPage")
# The mirroring scan selects whole rows, not just the keys it compares: on a dense account each page builds the account's
# whole series view, so a page costs about the same whatever it selects, and get-remote-data then serves the rows the
# scan reported from the mirroring cache instead of reading each series again (see update_mirror_cache). Its own
# operation name is deliberate: it tells NodeZero's request logs the scan apart from fetch and get-remote-data lookups.
SERIES_SCAN_QUERY = series_page_query("CortexXsoarWeaknessSeriesScan")

WEAKNESS_DETAIL_FIELDS = """
    uuid
    portal_url
    has_proof
    proofs { proof_type }
    context_score
    context_score_description
    vuln_cisa_kev
    vuln_known_ransomware_campaign_use
    affected_host { host_name host_names ip mac os_names }
    vuln { description mitigations { description } references { name url } }
"""

CONNECTIVITY_QUERY = """
query CortexXsoarConnectivity($page_input: PageInput!) {
  weakness_series_page(page_input: $page_input) {
    weakness_series {
      uuid
    }
  }
}
"""

# How far NodeZero has processed pentests into weakness series: the last pentest built into them, the pentests still
# waiting, and the pentest whose ETL finished most recently. Series change only when a pentest is processed, so fetch and
# the mirroring scan read them only when this changes (see read_is_due).
PROCESSING_MARKER_QUERY = """
query CortexXsoarProcessingMarker($page_input: PageInput!) {
  weakness_series_metadata {
    last_processed_op_id
    unprocessed_ops { op_id }
  }
  pentests_page(page_input: $page_input) {
    pentests {
      op_id
      etl_completed_at
    }
  }
}
"""

# The deprecated nodezero-get-weaknesses command reads one weakness per pentest, as version 1 did.
WEAKNESSES_PAGE_QUERY = """
query CortexXsoarWeaknessesPage($page_input: PageInput!) {
  weaknesses_page(page_input: $page_input) {
    weaknesses {
        uuid
        created_at
        vuln_id
        vuln_name
        vuln_short_name
        vuln_category
        vuln_cisa_kev
        vuln_known_ransomware_campaign_use
        ip
        has_proof
        score
        severity
        affected_asset_uuid
        affected_asset_display_name
        attack_paths_count
        op_id
    }
  }
}
"""

""" VALUE HELPERS """


def as_text(value: Any) -> str | None:
    """A non-empty string, or None, so a missing value is always null and never an empty string."""
    return value if isinstance(value, str) and value else None


def as_bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def as_float(value: Any) -> float | None:
    """A finite number as a float (the API sends whole-number scores as integers), or None."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def as_text_list(value: Any) -> list[str]:
    """The non-empty strings of a list; anything else gives an empty list."""
    return [item for item in value if isinstance(item, str) and item] if isinstance(value, list) else []


def dict_items(value: Any) -> list[dict[str, Any]]:
    """The dictionary entries of a list; anything else gives an empty list."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def parse_limit(value: Any, arg_name: str, default: int) -> int:
    """A number parameter or argument from 1 to MAX_FETCH_LIMIT. Empty means the default; 0 is a number, not empty."""
    number = arg_to_number(value, arg_name=arg_name)
    limit = default if number is None else number
    if not 1 <= limit <= MAX_FETCH_LIMIT:
        raise DemistoException(f"{arg_name} must be between 1 and {MAX_FETCH_LIMIT}.")
    return limit


def unique(values: Iterable[str]) -> list[str]:
    """Distinct values in first-seen order."""
    return list(dict.fromkeys(values))


def parse_api_time(value: Any) -> datetime | None:
    """Parse an ISO 8601 timestamp as naive UTC. A value without a zone is UTC, which is how the API sends it."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text[-1] in "Zz":
        text = f"{text[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return as_naive_utc(parsed)


def as_naive_utc(value: datetime) -> datetime:
    """A datetime as naive UTC, the form parse_api_time returns. A naive value is taken to be UTC already."""
    return value.astimezone(UTC).replace(tzinfo=None) if value.tzinfo else value


def to_iso_utc(value: Any) -> str | None:
    """Format an API timestamp as YYYY-MM-DDTHH:MM:SS.mmmZ, or None when it can't be parsed."""
    parsed = parse_api_time(value)
    if parsed is None:
        return None
    return f"{parsed.strftime('%Y-%m-%dT%H:%M:%S')}.{parsed.microsecond // 1000:03d}Z"


def parse_date(value: Any) -> date | None:
    """A YYYY-MM-DD date, or None."""
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value.strip(), DATE_FORMAT).date()
    except ValueError:
        return None


def to_api_date(value: datetime | date) -> str:
    return value.strftime(DATE_FORMAT)


""" HOST FIELDS: only RFC 1123 host names reach the name fields; IP literals go to the address fields """


def normalize_host_value(value: Any) -> str | None:
    """Trim whitespace and remove one trailing dot."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("."):
        text = text[:-1]
    return text or None


def parse_ip_literal(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address in an IP literal, or None. The value is normalized first; an IPv6 literal may be in brackets."""
    text = normalize_host_value(value)
    if text is None:
        return None
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def is_ip_literal(value: str | None) -> bool:
    return parse_ip_literal(value) is not None


def is_valid_hostname(value: str | None) -> bool:
    """RFC 1123 host-name check that also rejects IP literals and version-like strings such as 6.7.0."""
    name = normalize_host_value(value)
    if not name or len(name) > MAX_HOSTNAME_LENGTH or is_ip_literal(name):
        return False
    labels = name.split(".")
    if not all(HOSTNAME_LABEL_PATTERN.fullmatch(label) for label in labels):
        return False
    if labels[-1].isdigit():  # for example 6.7.0, 1234 or 10.0.0.256
        return False
    return len(labels) == 1 or not all(label[0].isdigit() for label in labels)  # for example 6.7.0-beta or 1.2.3


def host_name_candidates(host: dict[str, Any]) -> list[str]:
    """affected_host.host_name, then each entry of affected_host.host_names."""
    return [name for name in [host.get("host_name"), *as_text_list(host.get("host_names"))] if isinstance(name, str)]


def valid_hostnames(candidates: list[str]) -> list[str]:
    """The distinct, normalized candidates that are valid host names, in order."""
    names: list[str] = []
    for candidate in candidates:
        name = normalize_host_value(candidate)
        if name and name not in names and is_valid_hostname(candidate):
            names.append(name)
    return names


def split_addresses(candidates: list[Any]) -> tuple[list[str], list[str]]:
    """The distinct IPv4 and IPv6 addresses among the candidates, in order."""
    ipv4: list[str] = []
    ipv6: list[str] = []
    for candidate in candidates:
        address = parse_ip_literal(candidate)
        if address is None:
            continue
        bucket = ipv4 if address.version == 4 else ipv6
        if str(address) not in bucket:
            bucket.append(str(address))
    return ipv4, ipv6


def join_os_names(os_names: Any) -> str | None:
    names = unique(as_text_list(os_names))
    return ", ".join(names) if names else None


def affected_host(weakness: dict[str, Any]) -> dict[str, Any]:
    host = weakness.get("affected_host")
    return host if isinstance(host, dict) else {}


def host_detail_fields(weakness: dict[str, Any]) -> dict[str, Any]:
    """The target_* fields only the latest weakness has. Only valid host names reach the name fields.

    A web weakness has no host, and the series has no host name of its own, so the name fields are then null.
    """
    host = affected_host(weakness)
    hostnames = valid_hostnames(host_name_candidates(host))
    mac = host.get("mac")
    return {
        "target_hostname": hostnames[0] if hostnames else None,
        "target_fqdn": next((name for name in hostnames if "." in name), None),
        "target_mac_addresses": [mac.strip()] if isinstance(mac, str) and mac.strip() else [],
        "target_os": join_os_names(host.get("os_names")),
    }


def address_fields(series: dict[str, Any], weakness: dict[str, Any]) -> dict[str, Any]:
    """The address fields: the weakness host's IP, the series IP, then IP literals among the host names. The series IP
    alone fills them when the weakness can't be read."""
    host = affected_host(weakness)
    ipv4, ipv6 = split_addresses([host.get("ip"), series.get("ip"), *host_name_candidates(host)])
    return {
        "target_ipv4_addresses": ipv4,
        "target_ipv6_addresses": ipv6,
        "source_ip": next(iter(ipv4 + ipv6), None),
    }


""" HTTP AND GRAPHQL HELPERS """


def response_json(response: requests.Response) -> Any:
    try:
        return response.json()
    except ValueError:
        return None


def graphql_error_text(errors: Any) -> str:
    """The servers' error messages, trimmed, so a message's own full stop isn't followed by another."""
    messages = [str(error.get("message")).strip() for error in dict_items(errors) if error.get("message")]
    text = "; ".join(message for message in messages if message)[:MAX_ERROR_DETAIL_LENGTH].rstrip()
    return text or "no error message was returned"


def version_text(read: Callable[[], Any]) -> str:
    """The version that read() returns, or VERSION when it raises, is empty, or isn't safe in a header."""
    try:
        value = read()
        text = str.strip(value) if isinstance(value, str) else ""  # str.strip gives a plain str, even for a subclass
    except Exception:
        return VERSION
    return text if VERSION_PATTERN.fullmatch(text) else VERSION


def read_pack_version() -> Any:
    """CONSTANT_PACK_VERSION, which demisto-sdk writes into this script when it unifies it. get_pack_version() reads the
    same global, but on Base packs older than 1.41.4 it makes internal API calls instead, so it is only the fallback."""
    return globals().get("CONSTANT_PACK_VERSION") or get_pack_version()


def read_platform_version() -> Any:
    return demisto.demistoVersion().get("version")


def build_user_agent() -> str:
    """NodeZero-Cortex/<pack version> (NodeZero; Cortex <platform version>). Raises no Exception: a version that
    can't be read is "1"."""
    pack_version = version_text(read_pack_version)
    platform_version = version_text(read_platform_version)
    return f"{USER_AGENT_PRODUCT}/{pack_version} ({INTEGRATION_NAME}; Cortex {platform_version})"


def request_id_of(response: requests.Response | None) -> str | None:
    """The X-Request-ID that the failed request carried, or None when the response doesn't record its request."""
    headers = getattr(getattr(response, "request", None), "headers", None)
    request_id = headers.get(REQUEST_ID_HEADER) if isinstance(headers, Mapping) else None
    return request_id if isinstance(request_id, str) and request_id else None


def with_request_id(message: str, response: requests.Response | None) -> str:
    """The message, ending with the X-Request-ID of the request that got this response, when the response records it."""
    request_id = request_id_of(response)
    if request_id is None:
        return message
    message = message if message.endswith(".") else f"{message}."
    return f"{message} Request ID: {request_id}."


def raise_http_error(response: requests.Response) -> None:
    """Error handler for every NodeZero request. The message includes no header other than the request ID, and no body
    the integration sent."""
    body = response_json(response)
    message = f"NodeZero API request failed with HTTP {response.status_code}"
    if response.reason:
        message += f" ({response.reason})"
    if isinstance(body, dict) and body.get("errors"):
        message += f": {graphql_error_text(body['errors'])}"
    message = message if message.endswith(".") else f"{message}."
    if response.status_code in (401, 403):
        message += " Verify that the API key is valid and has read access to weakness series."
    raise DemistoException(with_request_id(message, response), res=response)


def http_status(error: Exception) -> int | None:
    status = getattr(getattr(error, "res", None), "status_code", None)
    return status if isinstance(status, int) else None


def parse_graphql_data(response: requests.Response) -> dict[str, Any]:
    """The data of a GraphQL response. An errors array, which can come with HTTP 200, raises."""
    body = response_json(response)
    if not isinstance(body, dict):
        raise DemistoException(with_request_id("NodeZero returned a GraphQL response that is not a JSON object.", response))
    if body.get("errors"):
        message = f"NodeZero GraphQL request failed: {graphql_error_text(body['errors'])}"
        raise DemistoException(with_request_id(message, response))
    data = body.get("data")
    if not isinstance(data, dict):
        raise DemistoException(with_request_id("NodeZero returned a GraphQL response without data.", response))
    return data


def page_rows(data: dict[str, Any], page_field: str, rows_field: str) -> list[dict[str, Any]]:
    """The rows of a *_page result. A missing list raises, because treating it as empty could skip data."""
    page = data.get(page_field)
    rows = page.get(rows_field) if isinstance(page, dict) else None
    if not isinstance(rows, list):
        raise DemistoException(f"NodeZero returned a {page_field} result without a {rows_field} list.")
    return [row for row in rows if isinstance(row, dict)]


def parse_token(response: requests.Response) -> str:
    body = response_json(response)
    token = body.get("token") if isinstance(body, dict) else None
    if not isinstance(token, str) or not token:
        raise DemistoException(with_request_id("The NodeZero authentication response did not include a token.", response))
    return token


def decode_jwt_claims(token: str) -> dict[str, Any]:
    """The claims of a JWT, read without verifying the signature. Anything unreadable gives an empty dict."""
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except ValueError:
        return {}
    return claims if isinstance(claims, dict) else {}


def read_token_expiry(token: str, now: int) -> int:
    """The token's expiry in epoch seconds, from its exp claim, or now plus the default lifetime."""
    expiry = decode_jwt_claims(token).get("exp")
    if isinstance(expiry, int | float) and not isinstance(expiry, bool) and expiry > now:
        return int(expiry)
    return now + DEFAULT_TOKEN_LIFETIME_SECONDS


def token_owner(base_url: str, api_key: str) -> str:
    """A short hash of the server URL and the API key, stored with the cached token in place of the key itself."""
    return hashlib.pbkdf2_hmac("sha256", api_key.encode(), base_url.encode(), TOKEN_OWNER_HASH_ITERATIONS).hex()[:16]


def load_cached_token(now: float, owner: str) -> str | None:
    """The token cached in the integration context, unless it belongs to another key or expires soon."""
    context = get_integration_context() or {}
    if context.get(TOKEN_OWNER_CONTEXT_KEY) != owner:
        return None
    token = context.get(TOKEN_CONTEXT_KEY)
    expires_at = as_int(context.get(TOKEN_EXPIRY_CONTEXT_KEY)) or 0
    if not isinstance(token, str) or not token or expires_at - TOKEN_REFRESH_MARGIN_SECONDS <= now:
        return None
    return token


def merge_into_integration_context(updates: dict[str, Any]) -> bool:
    """Write `updates` into the integration context and keep its other keys, so the token and the mirroring cache never
    overwrite each other. A write that another command's write beat (the versioned context raises ValueError) is
    retried at once on the newer context, up to CONTEXT_UPDATE_RETRY_TIMES attempts. Returns whether the write was
    saved; when it wasn't, an error is logged."""
    for _ in range(CONTEXT_UPDATE_RETRY_TIMES):
        context, version = get_integration_context_with_version()
        try:
            set_integration_context({**(context or {}), **updates}, version=version)
            return True
        except ValueError as error:
            demisto.debug(f"Another command updated the integration context first; merging again. {error}")
    demisto.error(
        f"Couldn't update the integration context keys {', '.join(updates)} in {CONTEXT_UPDATE_RETRY_TIMES} attempts,"
        " because other commands kept updating it first."
    )
    return False


""" CLIENT """


class Client(BaseClient):
    """NodeZero API client: API-key exchange, token cache, and GraphQL requests.

    The integration context holds the token and the mirroring cache (see update_mirror_cache), and every write merges
    into it (merge_into_integration_context), so a token refresh keeps the cache and a cache update keeps the token.
    Fetch state lives in lastRun, which only fetch-incidents writes, so a mirroring command can never overwrite it.
    """

    def __init__(self, base_url: str, api_key: str, verify: bool, proxy: bool) -> None:
        super().__init__(base_url=base_url.rstrip("/"), verify=verify, proxy=proxy)
        self._api_key = api_key
        self._owner = token_owner(base_url.rstrip("/"), api_key)
        self._token: str | None = None
        self._token_expires_at = 0
        add_sensitive_log_strs(api_key)
        self.run_id = uuid.uuid4().hex
        self.request_count = 0
        self._user_agent = build_user_agent()
        demisto.debug(f"NodeZero run ID {self.run_id}, User-Agent {self._user_agent}.")

    def identity_headers(self) -> dict[str, str]:
        """The User-Agent and the next X-Request-ID of this run: <run id>-<n>, n counting the run's requests from 1."""
        self.request_count += 1
        return {"User-Agent": self._user_agent, REQUEST_ID_HEADER: f"{self.run_id}-{self.request_count}"}

    def _post(self, url_suffix: str, json_data: dict[str, Any], headers: dict[str, str] | None = None) -> requests.Response:
        return self._http_request(
            method="POST",
            url_suffix=url_suffix,
            json_data=json_data,
            headers={**(headers or {}), **self.identity_headers()},
            timeout=REQUEST_TIMEOUT_SECONDS,
            retries=MAX_RETRIES,
            status_list_to_retry=RETRY_STATUSES,
            backoff_factor=BACKOFF_FACTOR,
            resp_type="response",
            error_handler=raise_http_error,
        )

    def authenticate(self) -> str:
        """Exchange the API key for a new token and cache it in the integration context."""
        now = int(time.time())
        token = parse_token(self._post(AUTH_SUFFIX, {"key": self._api_key}))
        add_sensitive_log_strs(token)
        self._token, self._token_expires_at = token, read_token_expiry(token, now)
        merge_into_integration_context(
            {TOKEN_CONTEXT_KEY: token, TOKEN_EXPIRY_CONTEXT_KEY: self._token_expires_at, TOKEN_OWNER_CONTEXT_KEY: self._owner}
        )
        demisto.debug("Received a new NodeZero API token.")
        return token

    def get_token(self) -> str:
        """This run's token, else the cached one, else a new one. A token about to expire is never used."""
        now = time.time()
        if self._token is not None and self._token_expires_at - TOKEN_REFRESH_MARGIN_SECONDS > now:
            return self._token
        token = load_cached_token(now, self._owner)
        if token is None:
            return self.authenticate()
        add_sensitive_log_strs(token)
        self._token, self._token_expires_at = token, read_token_expiry(token, int(now))
        return token

    def _post_graphql(self, query: str, variables: dict[str, Any], token: str) -> requests.Response:
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        return self._post(GRAPHQL_SUFFIX, {"query": query, "variables": variables}, headers)

    def graphql(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        """Run one GraphQL request and return its data. An HTTP 401 triggers one new authentication."""
        token = self.get_token()
        try:
            response = self._post_graphql(query, variables, token)
        except DemistoException as error:
            if http_status(error) != 401:
                raise
            demisto.debug("NodeZero rejected the cached token. Authenticating again once.")
            response = self._post_graphql(query, variables, self.authenticate())
        return parse_graphql_data(response)

    def get_series_page(self, page_input: dict[str, Any]) -> list[dict[str, Any]]:
        data = self.graphql(SERIES_PAGE_QUERY, {"page_input": page_input})
        return page_rows(data, "weakness_series_page", "weakness_series")

    def get_series_scan_page(self, page_input: dict[str, Any]) -> list[dict[str, Any]]:
        data = self.graphql(SERIES_SCAN_QUERY, {"page_input": page_input})
        return page_rows(data, "weakness_series_page", "weakness_series")

    def get_processing_marker(self) -> dict[str, Any] | None:
        """The processing marker (see processing_marker), or None when the request fails, so the caller reads the series
        as it would without the check."""
        page_input = {"page_num": 1, "page_size": 1, "sort_inputs": [{"order_by": "etl_completed_at", "sort_order": "DESC"}]}
        try:
            data = self.graphql(PROCESSING_MARKER_QUERY, {"page_input": page_input})
        except DemistoException as error:
            demisto.info(f"Couldn't read which pentests NodeZero has processed, so the series are read anyway: {error}")
            return None
        marker = processing_marker(data)
        if marker is None:
            demisto.info(
                "NodeZero's processed-pentest response lacked the metadata or the pentests, so the series are read anyway."
            )
        return marker

    def get_weaknesses(self, series_by_weakness: Mapping[str, list[str]]) -> dict[str, dict[str, Any]]:
        """The latest-pentest weakness of each series, by weakness uuid, read in batches of aliased lookups.

        series_by_weakness maps each weakness uuid to the Weakness Series IDs of its series, which the error line names. A
        weakness the API doesn't return is missing from the result. A batch whose request fails is retried once at
        once; if the retry fails too, the failure is logged as an error, the batch's weaknesses are missing from the
        result, and the other batches are still read, so a detail lookup never stops a fetch or a mirroring update.
        """
        weakness_uuids = list(series_by_weakness)
        details: dict[str, dict[str, Any]] = {}
        for start in range(0, len(weakness_uuids), JOIN_BATCH_SIZE):
            aliases = weakness_aliases(weakness_uuids[start : start + JOIN_BATCH_SIZE])
            try:
                data = self._lookup_weaknesses(aliases)
            except DemistoException as error:
                weaknesses = [value for _, _, value in aliases]
                series = [series_id for value in weaknesses for series_id in series_by_weakness[value]]
                demisto.error(
                    f"NodeZero weakness detail lookup failed after a retry for series {', '.join(series)} (weaknesses"
                    f" {', '.join(weaknesses)}); continuing without it. Mirroring fills the detail in when NodeZero next"
                    f" finds the weakness. {error}"
                )
                continue
            for alias, _, weakness_uuid in aliases:
                row = data.get(alias)
                if isinstance(row, dict):
                    details[weakness_uuid] = row
        return details

    def _lookup_weaknesses(self, aliases: list[tuple[str, str, str]]) -> dict[str, Any]:
        """One batch of aliased weakness lookups. A failed request is retried once at once; a second failure raises."""
        query = build_weaknesses_query(aliases)
        variables = {variable: value for _, variable, value in aliases}
        try:
            return self.graphql(query, variables)
        except DemistoException as error:
            demisto.debug(f"NodeZero weakness detail lookup failed for {len(aliases)} weaknesses; retrying once. {error}")
            return self.graphql(query, variables)

    def get_weaknesses_page(self, page_input: dict[str, Any]) -> list[dict[str, Any]]:
        data = self.graphql(WEAKNESSES_PAGE_QUERY, {"page_input": page_input})
        return page_rows(data, "weaknesses_page", "weaknesses")

    def check_connectivity(self) -> None:
        """Read one weakness series, which proves the URL, the token and read access to the series."""
        self.graphql(CONNECTIVITY_QUERY, {"page_input": {"page_num": 1, "page_size": 1}})


def weakness_aliases(weakness_uuids: list[str]) -> list[tuple[str, str, str]]:
    """The names of one batch's lookups: (result alias, variable, weakness uuid), w0 reading $u0 and so on.

    The query, its variables and the result keys are all built from this list, so they can't drift apart.
    """
    return [(f"w{index}", f"u{index}", value) for index, value in enumerate(weakness_uuids)]


def build_weaknesses_query(aliases: list[tuple[str, str, str]]) -> str:
    """One query with an aliased weakness lookup for each entry of weakness_aliases()."""
    variables = ", ".join(f"${variable}: String!" for _, variable, _ in aliases)
    lookups = "\n".join(
        f"  {alias}: weakness(uuid: ${variable}) {{{WEAKNESS_DETAIL_FIELDS}  }}" for alias, variable, _ in aliases
    )
    return f"query CortexXsoarWeaknessDetails({variables}) {{\n{lookups}\n}}"


""" PAGE INPUTS """


def series_page_input(page_num: int, filters: list[dict[str, Any]]) -> dict[str, Any]:
    """A page of series in last-seen order, with uuid as the tiebreaker so pages stay stable."""
    return {
        "page_num": page_num,
        "page_size": PAGE_SIZE,
        "filter_by_inputs": filters,
        "sort_inputs": [
            {"order_by": "last_seen_date", "sort_order": "ASC"},
            {"order_by": "uuid", "sort_order": "ASC"},
        ],
    }


def fetch_filters(since: str, severities: list[str]) -> list[dict[str, Any]]:
    """Series re-detected on or after `since`, in the selected severities, that are open or regressed."""
    return [
        {"field_name": "last_seen_date", "greater_than_or_equal": since},
        {"field_name": "severity", "values": severities},
        {"field_name": "status", "values": INCIDENT_STATUSES},
    ]


""" RECORDS """


def markdown_link(name: str, url: str) -> str | None:
    """A Markdown link to an http or https URL, else None, also for a URL that can't be parsed. The name is put on one
    line with its backslashes, brackets and angle brackets escaped, and parentheses and whitespace in the URL are
    percent-encoded, so neither can end the link early."""
    try:
        scheme = urlparse(url).scheme  # lowercased by urlparse
    except ValueError:  # for example "http://[", an unclosed IPv6 host
        return None
    if scheme not in ("http", "https"):
        return None
    label = re.sub(r"([\\\[\]<>])", r"\\\1", " ".join(name.split()))
    target = re.sub(r"[()\s]", lambda match: quote(match.group()), url)
    return f"[{label}]({target})"


def remediation_markdown(vuln: dict[str, Any]) -> str | None:
    """The vulnerability's mitigations and references as Markdown, or None when it has neither. References are linked
    only when their URL is http or https (markdown_link); others are left out."""
    mitigations = [as_text(item.get("description")) for item in dict_items(vuln.get("mitigations"))]
    links = [
        markdown_link(as_text(item.get("name")) or url, url)
        for item in dict_items(vuln.get("references"))
        if (url := as_text(item.get("url")))
    ]
    references = [link for link in links if link]
    lines = [f"- {text}" for text in mitigations if text]
    if references:
        lines += ["", "**References**"] if lines else ["**References**"]
        lines += [f"- {link}" for link in references]
    return "\n".join(lines) or None


def series_name(series: dict[str, Any]) -> str:
    """The series name, else '<vulnerability> on <asset>'."""
    name = as_text(series.get("name"))
    if name:
        return name
    vuln = as_text(series.get("vuln_short_name")) or as_text(series.get("vuln_name")) or as_text(series.get("vuln_id"))
    asset = as_text(series.get("affected_asset_short_name")) or as_text(series.get("affected_asset_name"))
    return f"{vuln or 'NodeZero weakness'} on {asset or 'an unknown asset'}"


def cve_id_of(vuln_id: str | None) -> str | None:
    """The vulnerability ID, uppercased, when it is a CVE ID, else None: a NodeZero ID such as H3-2026-0040 isn't one."""
    return vuln_id.upper() if vuln_id and CVE_ID_PATTERN.fullmatch(vuln_id) else None


def incident_name(record: dict[str, Any]) -> str:
    """The incident name: the weakness name NodeZero shows, its vulnerability ID and the affected asset, for example
    "Apache Log4j2 Remote Code Execution (CVE-2021-44228) - dc01". A missing part is left out. With neither a weakness
    name nor a vulnerability ID, it is the series name."""
    weakness = record.get("vuln_name") or record.get("vuln_short_name")
    vuln_id = record.get("vuln_id")
    label = f"{weakness} ({vuln_id})" if weakness and vuln_id and vuln_id != weakness else weakness or vuln_id
    if not label:
        return record["name"]
    asset = record.get("affected_asset_short_name") or record.get("affected_asset_name")
    return f"{label} - {asset}" if asset else label


def weakness_series_id(finding_series_uuid: str) -> str:
    """The Weakness Series ID of a series: the first 32 hex characters of the SHA-256 of its finding_series_uuid.

    The ServiceNow VR connector builds its vulnerable item ID the same way, so one weakness on one asset has the same
    ID in every NodeZero integration. finding_series_uuid is a path that can hold spaces and run long, which is why it
    is hashed.
    """
    return hashlib.sha256(finding_series_uuid.encode("utf-8")).hexdigest()[:SERIES_ID_LENGTH]


def series_id_of(series: dict[str, Any]) -> str | None:
    """The Weakness Series ID of a series row, or None when the row has no finding_series_uuid."""
    finding_series_uuid = as_text(series.get("finding_series_uuid"))
    return weakness_series_id(finding_series_uuid) if finding_series_uuid else None


def weakness_uuid_of(series: dict[str, Any]) -> str | None:
    """The uuid of the series' latest weakness, which holds its detail, or None."""
    return as_text(series.get("last_weakness_uuid"))


def series_fields(series: dict[str, Any]) -> dict[str, Any]:
    """The record fields that come from the series itself."""
    return {
        "weakness_series_id": series_id_of(series),
        "finding_series_uuid": as_text(series.get("finding_series_uuid")),
        "weakness_series_uuid": as_text(series.get("uuid")),
        "name": series_name(series),
        "status": as_text(series.get("status")),
        "is_open": as_bool(series.get("is_open")),
        "severity": as_text(series.get("severity")),
        "score": as_float(series.get("score")),
        "vuln_id": as_text(series.get("vuln_id")),
        "cve_id": cve_id_of(as_text(series.get("vuln_id"))),
        "vuln_name": as_text(series.get("vuln_name")),
        "vuln_short_name": as_text(series.get("vuln_short_name")),
        "vuln_category": as_text(series.get("vuln_category")),
        "first_seen_at": to_iso_utc(series.get("first_seen_at")),
        "last_seen_at": to_iso_utc(series.get("last_seen_at")),
        "first_found_op_id": as_text(series.get("first_found_op_id")),
        "last_found_op_id": as_text(series.get("last_found_op_id")),
        "last_pentested_op_id": as_text(series.get("last_pentested_op_id")),
        "last_weakness_uuid": weakness_uuid_of(series),
        "weakness_series_found_count": as_int(series.get("weakness_series_found_count")),
        "attack_paths_count": as_int(series.get("attack_paths_count")),
        "total_impacts_count": as_int(series.get("total_impacts_count")),
        "critical_impacts_count": as_int(series.get("critical_impacts_count")),
        "credentials_count": as_int(series.get("credentials_count")),
        "downstream_impact_types_and_counts": as_text_list(series.get("downstream_impact_types_and_counts")),
        "affected_asset_name": as_text(series.get("affected_asset_name")),
        "affected_asset_short_name": as_text(series.get("affected_asset_short_name")),
        "affected_asset_type": as_text(series.get("affected_asset_type")),
        "ip": as_text(series.get("ip")),
        "port": as_int(series.get("port")),
        "protocol": as_text(series.get("protocol")),
    }


def detail_fields(weakness: dict[str, Any]) -> dict[str, Any]:
    """The record fields that come only from the series' latest weakness."""
    raw_vuln = weakness.get("vuln")
    vuln: dict[str, Any] = raw_vuln if isinstance(raw_vuln, dict) else {}
    return {
        "portal_url": as_text(weakness.get("portal_url")),
        "has_proof": as_bool(weakness.get("has_proof")),
        "proof_types": unique(as_text_list([proof.get("proof_type") for proof in dict_items(weakness.get("proofs"))])),
        "context_score": as_float(weakness.get("context_score")),
        "context_score_description": as_text(weakness.get("context_score_description")),
        "vuln_cisa_kev": as_bool(weakness.get("vuln_cisa_kev")),
        "vuln_known_ransomware_campaign_use": as_bool(weakness.get("vuln_known_ransomware_campaign_use")),
        "vuln_description": as_text(vuln.get("description")),
        "remediation": remediation_markdown(vuln),
        **host_detail_fields(weakness),
    }


# The record keys that come only from the latest weakness. get-remote-data leaves them out when that weakness can't be
# read, so a failed or missing lookup doesn't blank fields the incident already has. The address keys aren't among
# them: the series IP feeds those too.
WEAKNESS_DETAIL_KEYS = list(detail_fields({}))


def build_series_record(series: dict[str, Any], weakness: dict[str, Any] | None) -> dict[str, Any]:
    """The incident record of one series: the series fields plus, when present, the latest pentest's weakness detail.

    The same record is the rawJSON of a fetched incident and the mirrored object of get-remote-data, so the incoming
    mapper maps both the same way.
    """
    weakness = weakness or {}
    return {**series_fields(series), **detail_fields(weakness), **address_fields(series, weakness)}


def incident_extras(mirror_direction: str | None) -> dict[str, Any]:
    """The keys the classifier and the mapper's mirroring fields read. They are added to the rawJSON of a fetched
    incident and to the mirrored object of get-remote-data alike, so a mirroring update maps the same values."""
    return {
        "incident_type": INCIDENT_TYPE,
        "mirror_direction": mirror_direction,
        "mirror_instance": demisto.integrationInstance() if mirror_direction else None,
    }


def build_incident(record: dict[str, Any], mirror_direction: str | None) -> dict[str, Any]:
    """An XSOAR incident for one series. dbotMirrorId is the series' finding_series_uuid, which the API can filter on,
    so mirroring finds the series again (a Weakness Series ID is a hash and can't be looked up)."""
    raw = {**record, **incident_extras(mirror_direction)}
    return {
        "name": incident_name(record),
        "occurred": record["first_seen_at"] or record["last_seen_at"],
        "dbotMirrorId": record["finding_series_uuid"],
        "rawJSON": json.dumps(raw),
    }


def to_context(record: dict[str, Any]) -> dict[str, Any]:
    """The command output of a series record, with CamelCase keys (WeaknessSeriesId, VulnId, FoundCount and so on)."""
    renamed = {"weakness_series_found_count": "FoundCount"}
    return {renamed.get(key) or "".join(part.capitalize() for part in key.split("_")): value for key, value in record.items()}


""" LAST RUN (fetch state) """


def created_key(weakness_series_id: str) -> str:
    """The short form of a Weakness Series ID kept in lastRun and the mirror state: its first 16 hex characters.

    A Weakness Series ID is a SHA-256 prefix, so those characters hold 64 random bits. A collision across 100,000 series
    has a probability of about 3 in 10 billion (n**2 / 2**65).
    """
    return weakness_series_id[:CREATED_KEY_LENGTH]


def make_last_run(cursor_date: str, page: int, created: Iterable[str], gate: dict[str, Any] | None = None) -> dict[str, Any]:
    """A version 2 lastRun: the last-seen cursor, the page to resume at, the keys of every series given an incident, and
    the read gate (see load_fetch_gate), which only a run that read its whole window sets."""
    return {"version": LAST_RUN_VERSION, "cursor_date": cursor_date, "page": page, "created": sorted(created), "gate": gate}


def load_last_run(raw: Any, first_fetch: datetime) -> dict[str, Any]:
    """The fetch state: the last-seen cursor, the page to resume at, the keys of every series given an incident, and the
    read gate.

    A version 1 lastRun (one incident per pentest weakness) starts the series fetch from the first fetch time.
    """
    raw = raw if isinstance(raw, dict) else {}
    if raw.get("version") != LAST_RUN_VERSION:
        return make_last_run(to_api_date(first_fetch), 1, [])
    cursor = raw.get("cursor_date")
    return make_last_run(
        cursor if isinstance(cursor, str) and parse_date(cursor) else to_api_date(first_fetch),
        max(as_int(raw.get("page")) or 1, 1),
        as_text_list(raw.get("created")),
        load_fetch_gate(raw.get("gate")),
    )


def load_fetch_gate(raw: Any) -> dict[str, Any] | None:
    """The fetch read gate: the processing marker and the severities as of the last run that read its whole window, and
    when that run read. Anything unreadable gives None, which makes the next run read."""
    if not isinstance(raw, dict):
        return None
    marker, read_at, severities = load_marker(raw.get("marker")), raw.get("read_at"), raw.get("severities")
    if marker is None or parse_api_time(read_at) is None or not isinstance(severities, list):
        return None
    return {"marker": marker, "severities": as_text_list(severities), "read_at": read_at}


def window_start(cursor_date: str) -> str:
    """The first last-seen date a fetch reads: the cursor minus the lookback."""
    cursor = parse_date(cursor_date) or datetime.now(UTC).date()
    return to_api_date(cursor - LOOKBACK)


""" READ GATE (fetch and the mirroring scan read series only after a pentest is processed) """


def processing_marker(data: dict[str, Any]) -> dict[str, Any] | None:
    """How far NodeZero has processed pentests into weakness series, from a PROCESSING_MARKER_QUERY response: the pentest
    whose ETL finished most recently (op ID and ETL time), the last pentest built into the series, and the pentests
    still waiting. None when the response lacks either part.

    latest_pentest is only compared for equality: any change, including the same pentest going through ETL again, means
    NodeZero processed something new.
    """
    metadata, pentests_page = data.get("weakness_series_metadata"), data.get("pentests_page")
    pentests = pentests_page.get("pentests") if isinstance(pentests_page, dict) else None
    if not isinstance(metadata, dict) or not isinstance(pentests, list):
        return None
    newest = next(iter(dict_items(pentests)), {})
    parts = (as_text(newest.get("op_id")), as_text(newest.get("etl_completed_at")))
    latest_pentest = " ".join(part for part in parts if part) or None
    waiting = {as_text(op.get("op_id")) for op in dict_items(metadata.get("unprocessed_ops"))}
    return {
        "latest_pentest": latest_pentest,
        "last_processed": as_text(metadata.get("last_processed_op_id")),
        "unprocessed": sorted(op_id for op_id in waiting if op_id),
    }


def load_marker(raw: Any) -> dict[str, Any] | None:
    """A saved processing marker, or None when it is missing or unreadable, which makes the next run read."""
    if not isinstance(raw, dict) or not isinstance(raw.get("unprocessed"), list):
        return None
    latest, last = raw.get("latest_pentest"), raw.get("last_processed")
    if not all(value is None or isinstance(value, str) for value in (latest, last)):
        return None
    return {"latest_pentest": latest, "last_processed": last, "unprocessed": as_text_list(raw["unprocessed"])}


def processing_moved(previous: dict[str, Any], current: dict[str, Any]) -> bool:
    """Whether NodeZero processed a pentest into weakness series between two markers: a newer pentest finished ETL, the
    last processed pentest changed, or a pentest that was waiting no longer is.

    Each catches a case the others miss. On dense accounts the metadata is empty whenever nothing is waiting, so a
    pentest processed between two checks shows only as a newer ETL. On sparse accounts the last processed pentest is the
    latest by schedule, so one processed out of order shows only as leaving the waiting list. A pentest that is still
    waiting changes nothing yet: its series haven't changed.
    """
    if previous["latest_pentest"] != current["latest_pentest"] or previous["last_processed"] != current["last_processed"]:
        return True
    return not set(previous["unprocessed"]) <= set(current["unprocessed"])


def read_is_due(previous: dict[str, Any] | None, current: dict[str, Any] | None, last_read: str | None, now: datetime) -> bool:
    """Whether to read the series: always without both markers (no complete read yet, or the check failed), once
    FULL_READ_INTERVAL has passed since last_read (the last complete read: the fetch gate's read_at, or the mirror
    state's scanned_at), and when a pentest was processed in between."""
    read_at = parse_api_time(last_read)
    if previous is None or current is None or read_at is None or now - read_at >= FULL_READ_INTERVAL:
        return True
    return processing_moved(previous, current)


""" COMMANDS """


def test_module(client: Client, params: dict[str, Any]) -> str:
    """Check the URL, the API key and read access to weakness series, and the fetch parameters when fetching is on."""
    parse_mirror_direction(params.get("mirror_direction"))
    if argToBoolean(params.get("isFetch") or False):
        parse_severities(params.get("severity"))
        parse_max_fetch(params.get("max_fetch"))
        parse_first_fetch(params.get("first_fetch"))
    client.check_connectivity()
    return "ok"


def parse_choices(value: Any, choices: list[str], label: str) -> list[str]:
    """The distinct values selected in a multi-select parameter or argument, upper-cased; an unknown value raises."""
    selected = [item.strip().upper() for item in argToList(value) if item and item.strip()]
    unknown = [item for item in selected if item not in choices]
    if unknown:
        raise DemistoException(f"Unknown {label}: {', '.join(unknown)}. Choose from {', '.join(choices)}.")
    return unique(selected)


def parse_severities(value: Any) -> list[str]:
    """The selected severities. Nothing selected means the default, HIGH and CRITICAL."""
    return parse_choices(value, SEVERITIES, "severity") or list(DEFAULT_SEVERITIES)


def parse_max_fetch(value: Any) -> int:
    return parse_limit(value, "Maximum number of incidents per fetch", DEFAULT_MAX_FETCH)


def parse_mirror_direction(value: Any) -> str | None:
    """The instance's mirroring direction: "In" for Incoming (the default when none is set), or None."""
    name = value or MIRROR_DIRECTION_DEFAULT
    if name not in MIRROR_DIRECTIONS:
        raise DemistoException(f"Unknown mirroring direction: {name}. Choose from {', '.join(MIRROR_DIRECTIONS)}.")
    return MIRROR_DIRECTIONS[name]


def parse_time(value: Any, default: str, arg_name: str) -> datetime:
    """A time parameter or argument, or the default (such as "7 days") when it is empty. An unreadable value raises."""
    parsed = arg_to_datetime(value or default, arg_name=arg_name, required=True)
    if parsed is None:  # pragma: no cover - arg_to_datetime raises for required arguments
        raise DemistoException(f"{arg_name} is required.")
    return parsed


def parse_first_fetch(value: Any) -> datetime:
    return parse_time(value, DEFAULT_FIRST_FETCH, "First fetch time")


class SeriesRead(NamedTuple):
    """What one fetch run read from its window."""

    new_series: list[dict[str, Any]]  # the series to create incidents for, in last-seen order
    created: set[str]  # the stored series keys, including those of new_series
    page: int  # the page to save in lastRun: where the run stopped, or 1 once the window is done
    latest_date: str  # the cursor to save: the latest last-seen date read once the window is done, else unchanged
    window_done: bool  # whether the run read its window to the end


def read_new_series(client: Client, last_run: dict[str, Any], severities: list[str], max_fetch: int) -> SeriesRead:
    """Read the series in the fetch window that have no incident yet, up to max_fetch of them.

    The window is the series re-detected since the cursor (minus the lookback), in last-seen order. A series whose key
    is already stored is skipped, so a series never gets a second incident, and a series that turns selected later
    (its severity rises, or the selection widens) is taken when it is next re-detected.

    A run stops at max_fetch new series, after MAX_PAGES_PER_FETCH pages, or before a new page once
    FETCH_PAGE_BUDGET_SECONDS have passed, and saves the page it stopped at. The next run resumes one page before it: a
    series re-detected or closed between runs moves the rows after it back a page, and the re-read page catches the
    rows that moved onto it (the stored keys keep the re-read free of duplicates). This covers up to PAGE_SIZE rows of
    shift between two runs. A resumed run reads at least two pages before the budget applies, so a slow API still
    progresses. Only a fully read window moves the cursor.

    A series is keyed on its Weakness Series ID. A row without a finding_series_uuid (the API declares it non-null) is
    skipped and logged. A later run picks it up while its last-seen date is still inside the window (the cursor minus
    LOOKBACK); otherwise it is picked up when NodeZero next finds it.
    """
    created = set(last_run["created"])
    since = window_start(last_run["cursor_date"])
    page_num = max(last_run["page"] - 1, 1)  # re-read the page before the saved one, for rows that moved back
    min_pages = 2 if last_run["page"] > 1 else 1  # a resumed run reads one page past the re-read one, to progress
    new_series: list[dict[str, Any]] = []
    seen_dates: list[str] = [last_run["cursor_date"]]
    window_done = False
    left_for_later = False
    missing_keys = 0
    started = time.monotonic()
    pages_read = 0

    while pages_read < MAX_PAGES_PER_FETCH and (pages_read < min_pages or time.monotonic() - started < FETCH_PAGE_BUDGET_SECONDS):
        rows = client.get_series_page(series_page_input(page_num, fetch_filters(since, severities)))
        pages_read += 1
        left_for_later = False
        for row in rows:
            series_id = series_id_of(row)
            if series_id is None:
                missing_keys += 1
                continue
            short_key = created_key(series_id)
            if short_key in created:
                continue
            if len(new_series) >= max_fetch:
                left_for_later = True  # not added to created, so a later run takes it
                continue
            created.add(short_key)
            new_series.append(row)
        if left_for_later:
            break  # stop at this page: the rows past the limit were not taken
        seen_dates.extend(to_api_date(d) for d in (parse_date(row.get("last_seen_date")) for row in rows) if d)
        if len(rows) < PAGE_SIZE:
            window_done = True
            break
        page_num += 1

    if missing_keys:
        demisto.error(f"Skipped {missing_keys} series that came back without a finding_series_uuid, so they have no ID.")
    if window_done:
        outcome = "window done"
    elif left_for_later:
        outcome = f"stopped at max_fetch on page {page_num}"
    elif pages_read >= MAX_PAGES_PER_FETCH:
        outcome = f"stopped at the {MAX_PAGES_PER_FETCH}-page limit before page {page_num}"
    else:
        outcome = f"stopped at the {FETCH_PAGE_BUDGET_SECONDS}-second budget before page {page_num}"
    demisto.info(
        f"NodeZero fetch read {pages_read} pages in {time.monotonic() - started:.1f} seconds from last-seen {since}:"
        f" {len(new_series)} new series; {outcome}."
    )
    return SeriesRead(
        new_series=new_series,
        created=created,
        page=1 if window_done else page_num,  # the next run re-reads from this page minus one
        # The saved page belongs to this window, so the cursor moves only once the window has been read to the end.
        latest_date=max(seen_dates) if window_done else last_run["cursor_date"],
        window_done=window_done,
    )


def log_saved_size(message: str, size: int, growth: str) -> None:
    """Log a message about saved state at info, and as an error when the state is over LAST_RUN_ERROR_BYTES."""
    demisto.info(message)
    if size > LAST_RUN_ERROR_BYTES:
        demisto.error(f"{message} That is over {LAST_RUN_ERROR_BYTES} bytes. {growth}")


def log_last_run_size(next_run: dict[str, Any]) -> None:
    """Log how many series keys lastRun stores and its serialized size, as an error above LAST_RUN_ERROR_BYTES."""
    size = len(json.dumps(next_run))
    log_saved_size(
        f"NodeZero lastRun stores {len(next_run['created'])} series keys in {size} bytes.",
        size,
        "Series keys are kept for all time, about 20 bytes each, so lastRun keeps growing with the number of series"
        " that get incidents.",
    )


def fetch_incidents(
    client: Client,
    last_run: dict[str, Any],
    severities: list[str],
    max_fetch: int,
    mirror_direction: str | None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Create one incident per series that doesn't have one yet, and the lastRun for the next run.

    read_new_series reads the window; this joins each new series with its latest weakness. A failed detail lookup
    doesn't stop the fetch: those incidents are created without the detail, and mirroring adds it later. Updates to
    existing incidents come through mirroring, not through fetch.

    New series appear only when NodeZero processes a pentest, so a run reads only when gate_fetch says so; otherwise
    it creates nothing and keeps the cursor. A run that stopped before the end of its window saves no gate, so the
    next run always reads.
    """
    now = as_naive_utc(datetime.now(UTC))
    read_due, marker = gate_fetch(client, last_run, severities, now)
    if not read_due:
        gate = last_run["gate"]
        demisto.info(f"NodeZero processed no pentest since the fetch read at {gate['read_at']}, so this run reads nothing.")
        # read_at stays, so FULL_READ_INTERVAL counts from the last run that read
        return [], {**last_run, "gate": {**gate, "marker": marker}}
    read = read_new_series(client, last_run, severities, max_fetch)
    series_by_weakness: dict[str, list[str]] = {}
    for row in read.new_series:
        weakness_uuid = weakness_uuid_of(row)
        if weakness_uuid:
            series_by_weakness.setdefault(weakness_uuid, []).append(series_id_of(row) or "")
    details = client.get_weaknesses(series_by_weakness)
    incidents = [
        build_incident(build_series_record(row, details.get(weakness_uuid_of(row) or "")), mirror_direction)
        for row in read.new_series
    ]
    next_gate = fetch_gate(marker, severities, now) if read.window_done and marker is not None else None
    next_run = make_last_run(read.latest_date, read.page, read.created, next_gate)
    log_last_run_size(next_run)
    return incidents, next_run


def gate_fetch(
    client: Client, last_run: dict[str, Any], severities: list[str], now: datetime
) -> tuple[bool, dict[str, Any] | None]:
    """Whether this fetch run reads, and the processing marker read for it (None when the check failed). A run reads
    when there is no gate (no complete read yet, or the last run stopped early), when the severities changed since the
    gate's read, and when read_is_due says so."""
    marker = client.get_processing_marker()
    gate = last_run["gate"]
    if gate is None or gate["severities"] != sorted(severities):  # sorted, as fetch_gate saves them
        return True, marker
    return read_is_due(gate["marker"], marker, gate["read_at"], now), marker


def fetch_gate(marker: dict[str, Any] | None, severities: list[str], now: datetime) -> dict[str, Any]:
    """The gate a fetch run saves after reading its whole window. The severities are sorted, so the order they're
    selected in doesn't count as a change."""
    return {"marker": marker, "severities": sorted(severities), "read_at": to_iso_utc(now.isoformat())}


def empty_mirror_state() -> dict[str, Any]:
    return {"version": MIRROR_STATE_VERSION, "scanned_at": None, "pending": None, "seen": {}, "gate": None}


def load_mirror_gate(raw: Any) -> dict[str, Any] | None:
    """The mirroring scan's read gate: the processing marker as of the last scan or check, and when a check last skipped
    a scan (None after a scan). Anything unreadable gives None, which makes the next call scan."""
    marker = load_marker(raw.get("marker")) if isinstance(raw, dict) else None
    if marker is None:
        return None
    checked_at = raw.get("checked_at")
    return {"marker": marker, "checked_at": checked_at if parse_api_time(checked_at) else None}


def load_pending_scan(raw: Any) -> dict[str, Any] | None:
    """The scan to resume, {"page": n, "since": "YYYY-MM-DD"}, or None. A partly readable one is dropped, which
    starts the scan over."""
    if not isinstance(raw, dict):
        return None
    page = as_int(raw.get("page"))
    since = raw.get("since")
    if page is None or page < 2 or not isinstance(since, str) or parse_date(since) is None:
        return None
    return {"page": page, "since": since}


def load_mirror_state(raw: Any) -> dict[str, Any]:
    """The mirroring scan state from the last mirror run. Anything unreadable, or an older shape, starts over, which
    reports every series in the scan window once.

    scanned_at: when the last complete scan finished. pending: the page and window start of a scan that stopped early
    (at MAX_MODIFIED_PAGES or MIRROR_SCAN_BUDGET_SECONDS), or None. seen: the series key (created_key) and
    last_seen_at of each series read, to report only the series that are new or changed. gate: see load_mirror_gate.
    """
    raw = raw if isinstance(raw, dict) else {}
    if raw.get("version") != MIRROR_STATE_VERSION:
        return empty_mirror_state()
    scanned_at = raw.get("scanned_at")
    seen = raw.get("seen")
    return {
        "version": MIRROR_STATE_VERSION,
        "scanned_at": scanned_at if isinstance(scanned_at, str) and parse_api_time(scanned_at) else None,
        "pending": load_pending_scan(raw.get("pending")),
        "seen": (
            {key: value for key, value in seen.items() if isinstance(value, str) or value is None}
            if isinstance(seen, dict)
            else {}
        ),
        "gate": load_mirror_gate(raw.get("gate")),
    }


def scan_is_recent(state: dict[str, Any], now: datetime) -> bool:
    """Whether the last complete scan, or the last check that skipped one, was less than MIRROR_SCAN_INTERVAL ago, with
    no scan left to resume."""
    times = [parse_api_time(state["scanned_at"]), parse_api_time((state["gate"] or {}).get("checked_at"))]
    latest = max((value for value in times if value is not None), default=None)
    return not state["pending"] and latest is not None and now - latest < MIRROR_SCAN_INTERVAL


def gate_mirror_scan(client: Client, state: dict[str, Any], now: datetime) -> tuple[bool, dict[str, Any]]:
    """Whether to scan now, and the state to go on with. A resumed scan always continues. A new one runs only when
    read_is_due says so; a skipped one saves the marker and the check time, which the throttle counts like a scan."""
    if state["pending"]:
        return True, state
    marker = client.get_processing_marker()
    previous = state["gate"]["marker"] if state["gate"] else None
    if read_is_due(previous, marker, state["scanned_at"], now):
        return True, {**state, "gate": {"marker": marker, "checked_at": None} if marker else None}
    return False, {**state, "gate": {"marker": marker, "checked_at": to_iso_utc(now.isoformat())}}


def prune_seen(seen: dict[str, str | None], window_start_day: date) -> dict[str, str | None]:
    """The entries last seen no earlier than MIRROR_SEEN_SLACK before the scan window's first day. Used after a resumed
    scan, whose merged entries include series that left the window."""
    oldest = datetime.combine(window_start_day - MIRROR_SEEN_SLACK, datetime.min.time())
    kept: dict[str, str | None] = {}
    for key, value in seen.items():
        seen_at = parse_api_time(value)
        if seen_at is not None and seen_at >= oldest:
            kept[key] = value
    return kept


class ScanRead(NamedTuple):
    """What one call read of the scan window."""

    rows: list[dict[str, Any]]  # every row read, in page order
    pages: int  # pages read
    seconds: float  # time spent reading
    next_page: int | None  # the first page not read when the read stopped early, else None


def read_scan_pages(client: Client, since: str, start_page: int, min_pages: int) -> ScanRead:
    """Read the series last seen since `since`, from start_page, until a short page.

    Shared by the mirroring scan and the pre-6.6 fallback. It stops before a page once it has read MAX_MODIFIED_PAGES
    pages, or once MIRROR_SCAN_BUDGET_SECONDS have passed and at least min_pages pages are read (a resumed scan reads
    two, the re-read page and one more, so a slow API still progresses). Stopping early is logged as an error.
    """
    started = time.monotonic()
    rows: list[dict[str, Any]] = []
    page_num = start_page
    pages = 0
    while True:
        elapsed = time.monotonic() - started
        out_of_pages = pages >= MAX_MODIFIED_PAGES
        if out_of_pages or (pages >= min_pages and elapsed >= MIRROR_SCAN_BUDGET_SECONDS):
            limit = f"its {MAX_MODIFIED_PAGES}-page limit" if out_of_pages else f"its {MIRROR_SCAN_BUDGET_SECONDS}-second budget"
            demisto.error(
                f"get-modified-remote-data stopped at {limit} after reading {pages} pages in {elapsed:.1f} seconds of"
                f" series last seen since {since}; page {page_num} was not read."
            )
            return ScanRead(rows, pages, elapsed, page_num)
        page_input = series_page_input(page_num, [{"field_name": "last_seen_date", "greater_than_or_equal": since}])
        page = client.get_series_scan_page(page_input)
        rows.extend(page)
        pages += 1
        if len(page) < PAGE_SIZE:
            return ScanRead(rows, pages, time.monotonic() - started, None)
        page_num += 1


def log_scan(since: str, read: ScanRead, resumed: bool, reported: int, state: dict[str, Any]) -> None:
    """One info line per scan call, and an error when the saved state is over LAST_RUN_ERROR_BYTES."""
    size = len(json.dumps(state))
    outcome = "complete" if read.next_page is None else f"stopped before page {read.next_page}"
    log_saved_size(
        f"NodeZero mirroring scan of series last seen since {since} ({'resumed' if resumed else 'new'}): {read.pages}"
        f" pages in {read.seconds:.1f} seconds, {outcome}; {reported} series reported; {len(state['seen'])} series in"
        f" a state of {size} bytes.",
        size,
        "The state holds about 50 bytes for each series NodeZero found since yesterday.",
    )


def scan_modified_series(
    client: Client, state: dict[str, Any], now: datetime
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Read the series last seen since yesterday (UTC), in every severity and status, and report each one that is new or
    whose last_seen_at changed since the last scan. Returns the reported rows by finding_series_uuid (the mirror ID), in
    the order each series was first reported, with the row of its last reported read (the order get-modified-remote-data
    returns the IDs in, and update_mirror_cache relies on), and the next state, whose seen entries are keyed by
    created_key of the Weakness Series ID.

    When read_scan_pages stops early, the state keeps the scan pending: the next call resumes one page before the first
    page not read (rows can move back a page in between, as in fetch), with the same window. Both ways the next state
    keeps state["gate"], which gate_mirror_scan set to the marker read when the scan started.
    """
    pending = state["pending"]
    since = pending["since"] if pending else to_api_date(now.date() - MIRROR_SCAN_LOOKBACK)
    start_page = max(pending["page"] - 1, 1) if pending else 1
    read = read_scan_pages(client, since, start_page, min_pages=2 if pending else 1)
    previous: dict[str, str | None] = state["seen"]
    seen_now: dict[str, str | None] = {}
    reported: dict[str, dict[str, Any]] = {}
    for row in read.rows:
        finding_series_uuid = as_text(row.get("finding_series_uuid"))
        if finding_series_uuid is None:
            continue
        key, seen_at = created_key(weakness_series_id(finding_series_uuid)), to_iso_utc(row.get("last_seen_at"))
        if key not in previous or previous[key] != seen_at:
            reported[finding_series_uuid] = row
        seen_now[key] = seen_at
    if read.next_page is not None:
        next_state = {**state, "pending": {"page": read.next_page, "since": since}, "seen": {**previous, **seen_now}}
    else:
        seen = prune_seen({**previous, **seen_now}, parse_date(since) or now.date()) if pending else seen_now
        next_state = {**empty_mirror_state(), "scanned_at": to_iso_utc(now.isoformat()), "seen": seen, "gate": state["gate"]}
    log_scan(since, read, pending is not None, len(reported), next_state)
    return reported, next_state


def modified_since_last_update(client: Client, last_update: datetime) -> list[str]:
    """The mirror IDs of the series last seen after lastUpdate, for Cortex XSOAR versions before 6.6, which keep no mirror
    state. A series row reaches the API up to hours after its last_seen_at, so a re-detection that lands after
    lastUpdate with an earlier last_seen_at is missed, and so are the series after an early stop."""
    demisto.debug(
        "NodeZero mirroring has no saved state on this Cortex XSOAR version (before 6.6), so it reports the series last"
        " seen after lastUpdate. A series that reaches the API after lastUpdate with an earlier last-seen time is missed."
    )
    after = as_naive_utc(last_update)
    read = read_scan_pages(client, to_api_date(after.date() - timedelta(days=1)), 1, min_pages=1)
    keys: list[str] = []
    for row in read.rows:
        key, seen = as_text(row.get("finding_series_uuid")), parse_api_time(row.get("last_seen_at"))
        if key and (seen is None or seen > after):
            keys.append(key)
    return unique(keys)


def stored_mirror_cache(raw: Any) -> dict[str, Any]:
    """The entries of a stored mirroring cache, {finding_series_uuid: {"cached_at": ..., "row": <series row>}}, oldest
    first; {} for anything unreadable or another version."""
    series = raw.get("series") if isinstance(raw, dict) and raw.get("version") == MIRROR_CACHE_VERSION else None
    return series if isinstance(series, dict) else {}


def is_live_entry(entry: Any, now: datetime) -> bool:
    """Whether a cache entry is readable and was cached less than MIRROR_CACHE_TTL ago."""
    if not isinstance(entry, dict) or not isinstance(entry.get("row"), dict):
        return False
    cached_at = parse_api_time(entry.get("cached_at"))
    return cached_at is not None and cached_at > now - MIRROR_CACHE_TTL


def load_mirror_cache(raw: Any, now: datetime) -> dict[str, dict[str, Any]]:
    """The live entries of a stored mirroring cache (see is_live_entry), oldest first. Anything else is left out, which
    only makes get-remote-data read those series from NodeZero."""
    return {key: entry for key, entry in stored_mirror_cache(raw).items() if is_live_entry(entry, now)}


def fit_mirror_cache(kept: dict[str, dict[str, Any]], added: dict[str, dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], int]:
    """The entries that fit in MIRROR_CACHE_MAX_BYTES, kept ones first, and how many were dropped.

    Older entries (kept, oldest first) go first: their IDs were reported to an earlier call, so Cortex XSOAR has likely
    asked for them already. Then this call's entries go from the end, keeping the IDs get-modified-remote-data returns
    first.
    """
    entries = [*kept.items(), *added.items()]
    sizes = [len(json.dumps({key: entry})) for key, entry in entries]
    total = sum(sizes)
    start, end = 0, len(entries)
    while start < end and total > MIRROR_CACHE_MAX_BYTES:
        if start < len(kept):
            total -= sizes[start]
            start += 1
        else:
            end -= 1
            total -= sizes[end]
    return dict(entries[start:end]), len(entries) - (end - start)


def without_nulls(row: dict[str, Any]) -> dict[str, Any]:
    """The row without its null fields, which every record builder reads as None anyway."""
    return {field: value for field, value in row.items() if value is not None}


def next_mirror_cache(raw: Any, reported: dict[str, dict[str, Any]], now: datetime) -> tuple[dict[str, dict[str, Any]], int]:
    """The mirroring cache entries after a scan call that reported these rows, and how many entries the size cap
    dropped. A reported row replaces the series' older entry and counts as new; expired entries leave."""
    kept = {key: entry for key, entry in load_mirror_cache(raw, now).items() if key not in reported}
    cached_at = to_iso_utc(now.isoformat())
    added = {key: {"cached_at": cached_at, "row": without_nulls(row)} for key, row in reported.items()}
    return fit_mirror_cache(kept, added)


def update_mirror_cache(reported: dict[str, dict[str, Any]], now: datetime) -> None:
    """Keep the rows a scan call reported in the integration context, for get-remote-data to serve (remote_series_row)
    instead of reading each series again, which on a dense account builds the account's whole series view per series.

    See next_mirror_cache for what stays; get-remote-data reads a series that isn't cached from NodeZero. With nothing
    reported this only drops expired entries, and writes nothing when none expired. The scan is the only writer of the
    cache, so building it from a read made before the merge loses nothing.

    MIRROR_CACHE_TTL is no longer than MIRROR_SCAN_INTERVAL, and a new scan starts at least MIRROR_SCAN_INTERVAL after
    the last scan or check (scan_is_recent), so the previous scan's rows have expired when a new scan starts, and a
    failed write here can't leave get-remote-data serving them (only a lost mirror state starts a scan sooner). A
    failure is logged and doesn't stop the scan from reporting its series.
    """
    try:
        raw = (get_integration_context() or {}).get(MIRROR_CACHE_CONTEXT_KEY)
        entries, dropped = next_mirror_cache(raw, reported, now)
        if not reported and entries == stored_mirror_cache(raw):
            return
        cache = {"version": MIRROR_CACHE_VERSION, "series": entries} if entries else None
        saved = merge_into_integration_context({MIRROR_CACHE_CONTEXT_KEY: cache})
    except Exception as error:  # the cache only saves lookups, so it never fails a scan
        demisto.error(f"Couldn't update the NodeZero mirroring cache ({type(error).__name__}): {error}")
        return
    if not saved:
        return
    message = f"NodeZero mirroring cache: {len(entries)} series in {len(json.dumps(entries))} bytes for get-remote-data."
    if dropped:
        message += f" {dropped} series were dropped to stay under {MIRROR_CACHE_MAX_BYTES} bytes; get-remote-data reads them."
    demisto.info(message)


def cached_series_row(key: str, now: datetime) -> dict[str, Any] | None:
    """The series row the mirroring scan cached for this mirror ID (see update_mirror_cache), or None."""
    entry = stored_mirror_cache((get_integration_context() or {}).get(MIRROR_CACHE_CONTEXT_KEY)).get(key, {})
    return entry["row"] if is_live_entry(entry, now) else None


def get_modified_remote_data_command(client: Client, args: dict[str, Any]) -> GetModifiedRemoteDataResponse:
    """The mirror IDs (finding_series_uuid) of the series that are new or changed since the last mirroring scan.

    A series row reaches the API minutes to hours after its last_seen_at, and the API filters series by date only, so
    comparing last_seen_at with lastUpdate would miss late rows. Instead each scan reads the series last seen since
    yesterday and compares each one's last_seen_at with the previous scan, kept in the mirror run state. Checks run at
    most every MIRROR_SCAN_INTERVAL; the calls in between report nothing and make no API call. A check scans only when
    NodeZero processed a pentest since the last scan, or FULL_READ_INTERVAL has passed (gate_mirror_scan): last_seen_at
    changes only when a pentest is processed. Each scan call caches the rows it reports for get-remote-data
    (update_mirror_cache), and a check that skips the scan drops expired cache entries.

    Before Cortex XSOAR 6.6 there is no mirror run state, and this reports the series last seen after lastUpdate.
    A move to MITIGATED or NO_LONGER_FOUND doesn't change last_seen_at, so such a change reaches the incident only
    when the series is next re-detected.
    """
    last_update = parse_time(GetModifiedRemoteDataArgs(args).last_update, "", "lastUpdate")
    try:
        raw_state = get_last_mirror_run()
    except DemistoException:
        keys = modified_since_last_update(client, last_update)
    else:
        state = load_mirror_state(raw_state)
        now = as_naive_utc(datetime.now(UTC))
        if scan_is_recent(state, now):
            checked_at = (state["gate"] or {}).get("checked_at")
            demisto.debug(
                f"The last NodeZero mirroring scan ({state['scanned_at']}) or check ({checked_at}) was less than"
                f" {MIRROR_SCAN_INTERVAL} ago; not checking yet."
            )
            return GetModifiedRemoteDataResponse([])
        scan_due, state = gate_mirror_scan(client, state, now)
        if not scan_due:
            set_last_mirror_run(state)
            update_mirror_cache({}, now)  # no scan replaces the cache, so drop its expired entries
            demisto.debug(f"NodeZero processed no pentest since the mirroring scan at {state['scanned_at']}; not scanning.")
            return GetModifiedRemoteDataResponse([])
        reported, next_state = scan_modified_series(client, state, now)
        update_mirror_cache(reported, now)
        set_last_mirror_run(next_state)
        keys = list(reported)
    demisto.info(f"get-modified-remote-data reports {len(keys)} weakness series.")
    return GetModifiedRemoteDataResponse(keys)


def reopen_entries(record: dict[str, Any], last_update: datetime | None) -> list[dict[str, Any]]:
    """A reopen entry when the series is REGRESSED and was last seen after the incident's last update minus MIRROR_LAG.

    A series row reaches the API up to hours after its last_seen_at, so a re-detection can carry a last_seen_at before
    the incident's last update; the lag allows for that. get-modified-remote-data asks about a series only when it is
    new to its scan or its last_seen_at changed, so a closed incident is reopened by a re-detection, not on every cycle.
    """
    seen = parse_api_time(record.get("last_seen_at"))
    if record.get("status") != REGRESSED or seen is None:
        return []
    if last_update is not None and seen <= as_naive_utc(last_update) - MIRROR_LAG:
        return []
    return [
        {
            "Type": EntryType.NOTE,
            "Contents": {"dbotIncidentReopen": True},
            "ContentsFormat": EntryFormat.JSON,
        },
        {
            "Type": EntryType.NOTE,
            "Contents": (
                "NodeZero found this weakness again after it was mitigated"
                f" (status REGRESSED, last seen {record['last_seen_at']})."
            ),
            "ContentsFormat": EntryFormat.MARKDOWN,
        },
    ]


def get_remote_data_command(client: Client, args: dict[str, Any], mirror_direction: str | None) -> GetRemoteDataResponse:
    """The current state of one series, for incoming mirroring, with a reopen entry when it has regressed.

    The mirrored object is the fetch-time rawJSON of the series, built the same way, so the mapper maps the same
    values. When the latest weakness can't be read, its detail keys (WEAKNESS_DETAIL_KEYS) are left out, so the incident
    keeps the values it has instead of getting nulls.
    """
    remote_args = GetRemoteDataArgs(args)
    # The mirror ID is finding_series_uuid exactly as fetched. It isn't trimmed: the Weakness Series ID hashes it as it is.
    key = str(remote_args.remote_incident_id)
    try:
        return remote_series_data(client, key, remote_args.last_update, mirror_direction)
    except Exception as error:
        raise DemistoException(f"get-remote-data failed for weakness series {key}: {error}") from error


def remote_series_row(client: Client, key: str) -> dict[str, Any] | None:
    """The series row of this mirror ID: the one the mirroring scan cached when it reported the series, else one read
    from NodeZero, which on a dense account builds the account's whole series view. None when NodeZero has no such
    series."""
    cached = cached_series_row(key, as_naive_utc(datetime.now(UTC)))
    if cached is not None:
        demisto.debug(f"Weakness series {key} came from the mirroring cache.")
        return cached
    demisto.info(f"Weakness series {key} isn't in the mirroring cache; reading it from NodeZero.")
    page_input = series_page_input(1, [{"field_name": "finding_series_uuid", "values": [key]}])
    rows = client.get_series_page({**page_input, "page_size": 1})
    return rows[0] if rows else None


def remote_series_data(client: Client, key: str, last_update_arg: Any, mirror_direction: str | None) -> GetRemoteDataResponse:
    """The body of get-remote-data for the series whose finding_series_uuid (the incident's mirror ID) is `key`."""
    series = remote_series_row(client, key)
    extras = incident_extras(mirror_direction)
    if series is None:
        # A non-empty object, because CommonServerPython drops the whole response for an empty one.
        demisto.debug(f"Weakness series {key} was not found; the incident keeps its fields.")
        return GetRemoteDataResponse(mirrored_object={"finding_series_uuid": key, **extras}, entries=[])
    weakness_uuid = weakness_uuid_of(series)
    weakness = client.get_weaknesses({weakness_uuid: [weakness_series_id(key)]}).get(weakness_uuid) if weakness_uuid else None
    record = build_series_record(series, weakness)
    last_update = arg_to_datetime(last_update_arg) if last_update_arg else None
    entries = reopen_entries(record, last_update)
    if weakness is None:
        record = {name: value for name, value in record.items() if name not in WEAKNESS_DETAIL_KEYS}
    return GetRemoteDataResponse(mirrored_object={**record, **extras}, entries=entries)


def weakness_series_fetch_command(client: Client, args: dict[str, Any], default_severities: list[str]) -> CommandResults:
    """Return weakness series re-detected since a date, outside the fetch schedule. Creates no incidents."""
    limit = parse_limit(args.get("limit"), "limit", DEFAULT_COMMAND_LIMIT)
    since_time = parse_time(args.get("since"), DEFAULT_COMMAND_SINCE, "since")
    severities = parse_severities(args.get("severity")) if args.get("severity") else default_severities
    filters: list[dict[str, Any]] = [
        {"field_name": "last_seen_date", "greater_than_or_equal": to_api_date(since_time)},
        {"field_name": "severity", "values": severities},
    ]
    statuses = parse_choices(args.get("status"), LIFECYCLE_STATUSES, "status")
    if statuses:
        filters.append({"field_name": "status", "values": statuses})

    rows: list[dict[str, Any]] = []
    page_num = 1
    while len(rows) < limit:
        page = client.get_series_page(series_page_input(page_num, filters))
        rows.extend(page)
        if len(page) < PAGE_SIZE:
            break
        page_num += 1
    records = [build_series_record(row, None) for row in rows[:limit]]
    outputs = [to_context({key: record[key] for key in SERIES_COMMAND_KEYS}) for record in records]
    return CommandResults(
        readable_output=tableToMarkdown(
            "NodeZero Weakness Series", outputs, headers=SERIES_TABLE_HEADERS, removeNull=True, headerTransform=pascalToSpace
        ),
        outputs_prefix="NodeZero.WeaknessSeries",
        outputs_key_field="WeaknessSeriesId",
        outputs=outputs,
    )


def get_weaknesses_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Deprecated: return weaknesses in DEFAULT_SEVERITIES (CRITICAL and HIGH), one per pentest.

    Use nodezero-weakness-series-fetch instead.
    """
    limit = parse_limit(args.get("limit"), "limit", DEFAULT_COMMAND_LIMIT)
    default_since = datetime.now(UTC) - DEPRECATED_COMMAND_LOOKBACK
    since_date = args.get("since_date") or default_since.strftime(DEPRECATED_COMMAND_TIME_FORMAT)
    weaknesses: list[dict[str, Any]] = []
    page_num = 1
    while len(weaknesses) < limit:
        page = client.get_weaknesses_page(
            {
                "page_num": page_num,
                "page_size": PAGE_SIZE,
                "filter_by_inputs": [
                    {"field_name": "severity", "values": list(DEFAULT_SEVERITIES)},
                    {"field_name": "created_at", "greater_than_or_equal": since_date},
                ],
                "order_by": "created_at",
                "sort_order": "ASC",
            }
        )
        weaknesses.extend(page)
        if len(page) < PAGE_SIZE:
            break
        page_num += 1
    outputs = weaknesses[:limit]
    headers = ["uuid", "severity", "vuln_id", "vuln_short_name", "ip", "affected_asset_display_name", "score", "created_at"]
    return CommandResults(
        readable_output=tableToMarkdown("NodeZero Weaknesses", outputs, headers=headers, removeNull=True),
        outputs_prefix="NodeZero.Weakness",
        outputs_key_field="uuid",
        outputs=outputs,
    )


""" MAIN """


def main() -> None:  # pragma: no cover - wiring only; each branch is tested through its command function
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()
    demisto.debug(f"Command being called is {command}")
    try:
        api_key = (params.get("credentials") or {}).get("password") or ""
        client = Client(
            base_url=params.get("url") or "",
            api_key=api_key,
            verify=not argToBoolean(params.get("insecure") or False),
            proxy=argToBoolean(params.get("proxy") or False),
        )
        if command == "test-module":
            return_results(test_module(client, params))
        elif command == "fetch-incidents":
            incidents, next_run = fetch_incidents(
                client,
                load_last_run(demisto.getLastRun(), parse_first_fetch(params.get("first_fetch"))),
                parse_severities(params.get("severity")),
                parse_max_fetch(params.get("max_fetch")),
                parse_mirror_direction(params.get("mirror_direction")),
            )
            demisto.incidents(incidents)
            demisto.setLastRun(next_run)
        elif command == "get-modified-remote-data":
            return_results(get_modified_remote_data_command(client, args))
        elif command == "get-remote-data":
            mirror_direction = parse_mirror_direction(params.get("mirror_direction"))
            return_results(get_remote_data_command(client, args, mirror_direction))
        elif command == "nodezero-weakness-series-fetch":
            return_results(weakness_series_fetch_command(client, args, parse_severities(params.get("severity"))))
        elif command == "nodezero-get-weaknesses":
            return_results(get_weaknesses_command(client, args))
        else:
            raise NotImplementedError(f"Command {command} is not implemented.")
    except Exception as error:
        return_error(f"Failed to execute {command} command.\nError:\n{error}")


if __name__ in ("__main__", "__builtin__", "builtins"):  # pragma: no cover
    main()
