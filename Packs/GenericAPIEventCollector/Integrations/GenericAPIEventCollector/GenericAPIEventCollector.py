import copy
import enum
import secrets
from base64 import b64encode
from collections import namedtuple
from json import JSONDecodeError
from urllib.parse import urlencode, urlparse, urlunparse

import urllib3
from CommonServerPython import *
from ContentClientApiModule import *

# Disable insecure warnings
urllib3.disable_warnings()

DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
DEFAULT_LIMIT = "1000"
MAX_INCIDENTS_TO_FETCH = 10_000
PaginationLogic = namedtuple(
    "PaginationLogic",
    (
        "pagination_needed",
        "pagination_field_name",
        "pagination_flag",
    ),
    defaults=(False, "", ""),
)
TimestampFieldConfig = namedtuple(
    "TimestampFieldConfig",
    (
        "timestamp_field_name",
        "timestamp_format",
    ),
    defaults=("", DATE_FORMAT),
)
RequestData = namedtuple(
    "RequestData",
    (
        "request_data",
        "request_json",
        "query_params",
    ),
    defaults=(True, None, None),
)


class PlaceHolders(enum.Enum):
    LAST_FETCHED_ID = "@last_fetched_id"
    LAST_FETCHED_DATETIME = "@last_fetched_datetime"
    FIRST_FETCH_DATETIME = "@first_fetch_datetime"
    FETCH_SIZE_LIMIT = "@fetch_size_limit"


class IdTypes(enum.Enum):
    INTEGER = "integer"
    STRING = "string"


ALL_ID_TYPES = [
    IdTypes.INTEGER.value,
    IdTypes.STRING.value,
]


def datetime_to_timestamp_format(dt: datetime, timestamp_format: str) -> str:
    demisto.debug(f"converting {dt} using format:{timestamp_format}")
    if timestamp_format == "epoch":
        return str(dt.timestamp())
    return dt.strftime(timestamp_format)


def is_milliseconds(dt: str) -> bool:
    return len(dt) > 10


def is_microseconds(dt: str) -> bool:
    return len(dt) >= 16


def convert_epoch_to_timestamp(dt: str) -> datetime:
    dt_float = float(dt)
    if "." in dt:
        # The function `fromtimestamp` knows to handle more than 6 digits of precision.
        return datetime.fromtimestamp(dt_float)
    if is_microseconds(dt):
        return datetime.fromtimestamp(dt_float / 1_000_000)
    if is_milliseconds(dt):
        return datetime.fromtimestamp(dt_float / 1_000)
    return datetime.fromtimestamp(dt_float)


def timestamp_format_to_datetime(dt: str, timestamp_format: str) -> datetime:
    """
    Converts an event timestamp string into a naive (UTC) datetime.

    The user-configured ``timestamp_format`` is authoritative and is tried first, so the
    "Timestamp format" integration parameter keeps its meaning (e.g. "%d/%m/%Y" must not be
    silently reinterpreted as month/day). ``arg_to_datetime`` is only used as a best-effort
    fallback for feeds whose timestamps do not exactly match the configured format.

    Raises:
        DemistoException: If the value cannot be parsed. The caller skips the offending event,
            which keeps a malformed timestamp from being stamped with the ingest time and
            poisoning the fetch watermark.
    """
    if timestamp_format == "epoch":
        return convert_epoch_to_timestamp(dt)

    # The configured format wins, so the parameter is honored exactly as documented.
    try:
        return datetime.strptime(dt, timestamp_format)
    except (ValueError, TypeError):
        pass

    # Best-effort fallback for timestamps that do not match the configured format.
    try:
        parsed = arg_to_datetime(dt)
    except (ValueError, TypeError):
        parsed = None

    if parsed is None:
        # Never fall back to "now": that would mark a malformed event as the newest event and
        # advance the last-run watermark, silently dropping every genuinely newer event.
        raise DemistoException(f"Could not parse timestamp {dt!r} using format {timestamp_format!r}")

    return parsed.replace(tzinfo=None)


def recursive_replace(org_dict: dict[Any, Any] | None, substitutions: list[tuple[Any, Any]]) -> dict[Any, Any] | None:
    """
    Recursively replace values in a dictionary with provided substitutions.
    Args:
        org_dict: The dictionary to be modified.
        substitutions: A list of tuples containing the old and new values to be replaced.

    Returns: The modified dictionary with the provided substitutions.
    Examples:
        >>> org_dict1 = {'a': 1, 'b': {'x': 'old', 'y': 2}}
        >>> substitutions1 = [('old', 'new')]
        >>> recursive_replace(org_dict1, substitutions1)
        {'a': 1, 'b': {'x': 'new', 'y': 2}}

    """
    if org_dict is None:
        return None
    # Create a deep copy of the dictionary to avoid modifying the original
    copy_dict = copy.deepcopy(org_dict)

    for key, value in list(copy_dict.items()):
        if isinstance(value, dict):
            # If value is a dictionary, recursively call this function
            copy_dict[key] = recursive_replace(value, substitutions)
        elif isinstance(value, str):
            # If value is a string, perform substitutions
            for old, new in substitutions:
                value = value.replace(old, new)
            # A placeholder with no value yet (e.g. @last_fetched_id before the first stored ID) would be sent
            # literally and rejected by the API, so the parameter is omitted instead.
            if unresolved := [p.value for p in PlaceHolders if p.value in value]:
                demisto.debug(f"Omitting parameter {key}: no value yet for {', '.join(unresolved)}")
                del copy_dict[key]
                continue
            copy_dict[key] = value

    return copy_dict


class Client(ContentClient):
    """
    Client class to interact with the service API

    This Client implements API calls and does not contain any Demisto logic.
    Should only do requests and return data.
    It inherits from BaseClient defined in CommonServerPython.
    Most calls use _http_request() that handles proxy, SSL verification, etc.
    """

    def search_events(self, endpoint: str, http_method: str, request_data: RequestData, ok_codes: list[int]) -> dict[Any, Any]:
        """
        Searches for events using the API endpoint.
        All the parameters are passed directly to the API as HTTP POST parameters in the request

        Args:
            endpoint: API endpoint to send the request to.
            http_method: HTTP method to use in the request.
            request_data: data to send in the body of the request.
            ok_codes: list of allowed response codes.
        Returns:
            dict: The raw response returned by the API.
        """
        demisto.debug(f"Searching events for {endpoint}")

        return self._http_request(  # type: ignore
            method=http_method,
            url_suffix=endpoint,
            json_data=request_data.request_json,
            ok_codes=tuple(ok_codes),
            data=request_data.request_data,
            params=request_data.query_params,
        )


def organize_events_to_xsiam_format(raw_events: Any, events_keys: list[str]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = dict_safe_get(raw_events, events_keys, [], list, True)  # type: ignore
    return events


def get_time_field_from_event_to_dt(event: dict[str, Any], timestamp_field_config: TimestampFieldConfig) -> datetime:
    timestamp: str | None = dict_safe_get(event, timestamp_field_config.timestamp_field_name)  # noqa
    if timestamp is None:
        raise DemistoException(f"Timestamp field: {timestamp_field_config.timestamp_field_name} not found in event")
    timestamp_str: str = iso8601_to_datetime_str(str(timestamp))
    # Convert the timestamp to the desired format.
    return timestamp_format_to_datetime(timestamp_str, timestamp_field_config.timestamp_format)


def is_pagination_needed(events: dict[Any, Any], pagination_logic: PaginationLogic) -> tuple[bool, Any]:
    next_page_value = None
    if pagination_needed := pagination_logic.pagination_needed:
        if dict_safe_get(events, pagination_logic.pagination_flag):
            pagination_needed = True
            next_page_value = dict_safe_get(events, pagination_logic.pagination_field_name)
            demisto.debug(f"Pagination needed - Next page value: {next_page_value}")
        else:
            demisto.debug("Pagination not detected in the response")
            pagination_needed = False
    else:
        demisto.debug("Pagination not configured")
    return pagination_needed, next_page_value


def fetch_events(
    client: Client,
    params: dict[str, Any],
    last_run: dict[Any, Any],
    first_fetch_datetime: datetime,
    endpoint: str,
    http_method: str,
    ok_codes: list[int],
    events_keys: list[str],
    timestamp_field_config: TimestampFieldConfig,
) -> tuple[dict[Any, Any], list[dict[Any, Any]]]:
    last_fetched_datetime, pagination_logic, request_data = setup_search_events(
        first_fetch_datetime, last_run, params, timestamp_field_config
    )

    # region Gets events & Searches for pagination
    all_events_list: list[dict[str, Any]] = []
    pagination_needed: bool = True
    id_type_lower: str | None = None
    id_keys: list[str] = argToList(params.get("id_keys"), ".")
    if id_keys:
        id_type: str = params.get("id_type")  # type: ignore[arg-type,assignment]
        if id_type:
            if id_type.lower() not in ALL_ID_TYPES:
                return_error(f"ID type {id_type} but must be one of {', '.join(ALL_ID_TYPES)}")
                return {}, []
            id_type_lower = id_type.lower()
            demisto.debug(f"ID type:{id_type}")
        else:
            return_error("ID type was not specified")
            return {}, []

    # Stop paginating once the configured per-fetch limit is reached; the next fetch continues from the saved cursor.
    fetch_limit: int = min(arg_to_number(params.get("limit")) or MAX_INCIDENTS_TO_FETCH, MAX_INCIDENTS_TO_FETCH)
    previous_page_value: Any = None
    while pagination_needed:
        raw_events = client.search_events(
            endpoint=endpoint, http_method=http_method, request_data=request_data, ok_codes=ok_codes
        )
        events_list = organize_events_to_xsiam_format(raw_events, events_keys)
        all_events_list.extend(events_list)
        demisto.debug(f"{len(all_events_list)} events fetched")
        pagination_needed, next_page_value = is_pagination_needed(raw_events, pagination_logic)
        # Stop on an empty page or an empty/unchanged cursor, otherwise APIs that always return
        # the pagination flag (e.g. a sequence cursor) would loop forever.
        if pagination_needed and (
            not events_list
            or not next_page_value
            or next_page_value == previous_page_value
            or len(all_events_list) >= fetch_limit
        ):
            demisto.debug(f"Stopping pagination: page size {len(events_list)}, next page value {next_page_value}")
            pagination_needed = False
        if pagination_needed:
            previous_page_value = next_page_value
            # pagination_field_name is a dot-separated path in the response; the request uses its last key.
            page_param = {pagination_logic.pagination_field_name[-1]: next_page_value}
            if http_method.upper() == "GET":
                request_data = RequestData(
                    request_data.request_data, request_data.request_json, {**(request_data.query_params or {}), **page_param}
                )
            else:
                request_data = RequestData(
                    request_data.request_data, {**(request_data.request_json or {}), **page_param}, request_data.query_params
                )

    # endregion

    # region Collect all events based on their last fetch time.
    latest_created_datetime: datetime = last_fetched_datetime
    last_fetched_id: Any | None = last_run.get(PlaceHolders.LAST_FETCHED_ID.value)
    previous_id_int = arg_to_number(last_fetched_id) if id_type_lower == IdTypes.INTEGER.value else None
    returned_event_list: list[dict[str, Any]] = []
    # Every demisto.debug/error call is a synchronous round trip to the server (~25 ms), whatever the
    # instance log level. Logging per event made large responses exceed the fetch timeout (XSUP-81993),
    # so per-event outcomes are counted and logged once after the loop.
    too_old_count = 0
    bad_timestamp_count = 0
    bad_id_count = 0
    for event in all_events_list:
        try:
            incident_created_dt = get_time_field_from_event_to_dt(event, timestamp_field_config)
        except DemistoException as e:
            bad_timestamp_count += 1
            if bad_timestamp_count == 1:
                demisto.error(f"Error parsing timestamp for event: {event} exception: {e}")
            continue
        event["_time"] = incident_created_dt.isoformat()
        current_id: Any = dict_safe_get(event, id_keys) if id_keys else None
        # Some APIs wrap the ID in a one-item list, e.g. Group-IB breacheddb addInfo.updateTimestampLong.
        if isinstance(current_id, list) and len(current_id) == 1:
            current_id = current_id[0]
        try:
            current_id_int = arg_to_number(current_id) if id_type_lower == IdTypes.INTEGER.value else None
        except ValueError as e:
            # Skip the event so a non-numeric ID is never saved as the integer cursor.
            bad_id_count += 1
            if bad_id_count == 1:
                demisto.error(f"Skipping event with a non-integer ID {current_id!r}: {e}")
            continue

        # An integer ID above the last fetched ID is new even if its timestamp is older, e.g. feeds
        # ordered by an update sequence where the timestamp is the original content date. With no stored ID
        # yet (first fetch), every event with an ID is new, otherwise the first batch is dropped by the time filter.
        is_new_by_id = current_id_int is not None and (previous_id_int is None or current_id_int > previous_id_int)

        # to prevent duplicates, we are only adding events with creation_time > last fetched incident
        if incident_created_dt > last_fetched_datetime or is_new_by_id:
            returned_event_list.append(event)
            latest_created_datetime = max(latest_created_datetime, incident_created_dt)
        else:
            too_old_count += 1

        # Handle the last event id. An event without an ID must not wipe the stored cursor.
        if id_keys and current_id is not None:
            if current_id_int is not None and last_fetched_id is not None:
                last_fetched_id = str(max(int(last_fetched_id), current_id_int))
            else:
                # We assume the last event contains the last id.
                last_fetched_id = current_id

    demisto.debug(
        f"Processed {len(all_events_list)} events: {len(returned_event_list)} new, {too_old_count} older than "
        f"{last_fetched_datetime}, {bad_timestamp_count} with an unparsable timestamp, {bad_id_count} with a non-integer ID"
    )

    # region Saves important parameters here to Integration context / last run
    demisto.debug(f"next run:{latest_created_datetime}")
    # Save the next_run as a dict with the last_fetch key to be stored
    next_run = {
        PlaceHolders.LAST_FETCHED_DATETIME.value: latest_created_datetime.isoformat(),
        PlaceHolders.FIRST_FETCH_DATETIME.value: last_run[PlaceHolders.FIRST_FETCH_DATETIME.value],
    }
    if last_fetched_id is not None:
        next_run[PlaceHolders.LAST_FETCHED_ID.value] = str(last_fetched_id)
    # endregion

    return next_run, returned_event_list


def setup_search_events(
    first_fetch_datetime: datetime, last_run: dict, params: dict, timestamp_field_config: TimestampFieldConfig
) -> tuple[datetime, PaginationLogic, RequestData]:
    # region Gets first fetch time.
    if PlaceHolders.FIRST_FETCH_DATETIME.value not in last_run:
        first_fetch_datetime_str = datetime_to_timestamp_format(first_fetch_datetime, timestamp_field_config.timestamp_format)
        demisto.debug(f"Setting first fetch datetime: {first_fetch_datetime_str}")
        last_run[PlaceHolders.FIRST_FETCH_DATETIME.value] = first_fetch_datetime_str
    # endregion

    # region Handle first fetch time
    last_fetched_datetime_str: str | None = last_run.get(PlaceHolders.LAST_FETCHED_DATETIME.value)
    if last_fetched_datetime_str is None:
        # if missing, use what provided via first_fetch_timestamp
        last_fetched_datetime: datetime = first_fetch_datetime
        first_fetch_for_this_integration: bool = True
        demisto.debug(f"First fetch for integration, Last fetched datetime: {last_fetched_datetime_str}")
    else:
        # otherwise, use the stored last fetch
        demisto.debug(f"Last fetched datetime: {last_fetched_datetime_str}")
        last_fetched_datetime = datetime.fromisoformat(last_fetched_datetime_str)
        first_fetch_for_this_integration = False
    # endregion

    # region load request arguments
    request_data: dict[Any, Any] | None = parse_json_param(params.get("request_data"), "request_data")
    request_json: dict[Any, Any] | None = parse_json_param(params.get("request_json"), "request_json")
    query_params: dict[Any, Any] | None = parse_json_param(params.get("query_params"), "query_params")
    pagination_logic = extract_pagination_params(params)
    # If we've an initial query argument, we try with it.
    if first_fetch_for_this_integration:
        demisto.debug("First fetch for integration, Checking if one of the 'initial_*' params is set to get the initial request")
        if initial_query_params := params.get("initial_query_params"):
            demisto.debug(f"Initial query params: {initial_query_params}")
            query_params = parse_json_param(initial_query_params, "initial_query_params")
        if initial_pagination_params := params.get("initial_pagination_params"):
            demisto.debug(f"Initial pagination params: {initial_pagination_params}")
            pagination_logic = extract_pagination_params(initial_pagination_params)
        if initial_request_data := params.get("initial_request_data"):
            demisto.debug(f"Initial request data: {initial_request_data}")
            request_data = parse_json_param(initial_request_data, "initial_request_data")
        if initial_request_json := params.get("initial_request_json"):
            demisto.debug(f"Initial request json: {initial_request_json}")
            request_json = parse_json_param(initial_request_json, "initial_request_json")

    # endregion

    # region Handle substitutions

    # We're replacing the placeholders in the request parameters with the actual values from the last run.
    # This is how we make the requests from the API to be more dynamic and reusable.
    substitutions: list[tuple[str, str]] = [
        (place_holder.value, last_run.get(place_holder.value))  # type: ignore[misc]
        for place_holder in PlaceHolders  # type: ignore[misc]
        if last_run.get(place_holder.value) is not None
    ]

    # region request size limit
    if "limit" in params:
        limit = int(params["limit"])
        demisto.debug(f"Setting request size limit to: {limit}")
        if limit > MAX_INCIDENTS_TO_FETCH:
            return_error(
                f"The maximum allowed limit is {MAX_INCIDENTS_TO_FETCH} events per fetch. "
                f"Please update the limit parameter to a value of {MAX_INCIDENTS_TO_FETCH} or less."
            )
        substitutions.append((PlaceHolders.FETCH_SIZE_LIMIT.value, str(limit)))
    # endregion
    substitutions_query_params: dict[Any, Any] | None = recursive_replace(query_params, substitutions)
    demisto.debug(f"Query params subs: {substitutions_query_params}")
    substitutions_request_json: dict[Any, Any] | None = recursive_replace(request_json, substitutions)
    demisto.debug(f"Request json subs: {substitutions_request_json}")
    substitutions_request_data: dict[Any, Any] | None = recursive_replace(request_data, substitutions)
    demisto.debug(f"Request data subs: {substitutions_request_data}")
    # endregion
    return (
        last_fetched_datetime,
        pagination_logic,
        RequestData(substitutions_request_data, substitutions_request_json, substitutions_query_params),
    )


def iso8601_to_datetime_str(iso8601_time: str) -> str:
    # In case the time format is ISO 8601 - ISO supports 7 digits while datetime in python supports only 6,
    # so we need to reduce 1 number from the nanoseconds
    if "." in iso8601_time:
        timestamp_without_nanoseconds, nanoseconds = re.split("[.]", iso8601_time, maxsplit=1)
        fractional = nanoseconds.rstrip("Z")[:6]  # Keep only the first 6 digits.
        return f"{timestamp_without_nanoseconds}.{fractional}Z"
    return iso8601_time


def test_module(client: Client, endpoint: str, http_method: str, ok_codes: list[int], request_data: RequestData):
    try:
        events = client.search_events(endpoint=endpoint, http_method=http_method, request_data=request_data, ok_codes=ok_codes)
        demisto.debug(f"{events!s}")
    except DemistoException as e:
        error = str(e)
        if "Forbidden" in error or "Unauthorized" in error:
            return_error(f"Authorization Error: make sure Username/Password/Token is correctly set.\nError:{error}")
        else:
            raise e

    return_results("ok")


def parse_json_param(json_param_value: Any, json_param_name) -> dict | None:
    if json_param_value and json_param_value != "None":
        try:
            demisto.debug(f"parsing argument: {json_param_name}")
            return safe_load_json(json_param_value)
        except JSONDecodeError as exception:
            err_msg = f"Argument {json_param_name} could not be parsed as a valid JSON: {exception}"
            demisto.error(err_msg)
            raise DemistoException(err_msg, exception) from exception
    return None


def generate_headers(params: dict[str, Any]) -> dict[Any, Any]:
    headers = generate_authentication_headers(params)
    if (add_fields_to_header := str(params.get("add_fields_to_header"))) and (
        parsed := parse_json_param(add_fields_to_header, "add_fields_to_header")
    ) is not None:
        headers.update(parsed)
    return headers


def generate_authentication_headers(params: dict[Any, Any]) -> dict[Any, Any]:
    authentication = params.get("authentication")
    if authentication == "Basic":
        username = params.get("credentials", {}).get("identifier")
        password = params.get("credentials", {}).get("password")
        if password:
            demisto.debug("[auth] Adding Password to sensitive logs strings")
            add_sensitive_log_strs(password)
        else:
            demisto.error("Password is required for Basic Authentication.")
            return_error("Password is required for Basic Authentication.")
        demisto.debug(f"[auth] Authenticating with Basic Authentication, username: {username}")
        # encode username and password in a basic authentication method
        auth_credentials = f"{username}:{password}"
        encoded_credentials = b64encode(auth_credentials.encode()).decode("utf-8")
        add_sensitive_log_strs(encoded_credentials)
        return {
            "Authorization": f"Basic {encoded_credentials}",
        }
    if authentication == "Bearer":
        demisto.debug("[auth] Authenticating with Bearer Authentication")
        if token := params.get("token", {}).get("password"):
            demisto.debug("[auth] Adding Token to sensitive logs strings")
            add_sensitive_log_strs(token)
        else:
            demisto.error("API Token is required.")
            return_error("API Token is required.")
        return {
            "Authorization": f"Bearer {token}",
        }
    if authentication == "Token":
        demisto.debug("[auth] Authenticating with Token Authentication")
        if token := params.get("token", {}).get("password"):
            demisto.debug("[auth] Adding Token to sensitive logs strings")
            add_sensitive_log_strs(token)
        else:
            demisto.error("API Token is required.")
            return_error("API Token is required.")
        return {
            "Authorization": f"Token {token}",
        }
    if authentication == "Api-Key":
        demisto.debug("[auth] Authenticating with Api-Key Authentication")
        if token := params.get("token", {}).get("password"):
            demisto.debug("[auth] Adding Token to sensitive logs strings")
            add_sensitive_log_strs(token)
        else:
            demisto.error("API Token is required.")
            return_error("API Token is required.")
        return {
            "api-key": f"{token}",
        }
    if authentication == "RawToken":
        demisto.debug("[auth] Authenticating with raw token")
        if token := params.get("token", {}).get("password"):
            demisto.debug("[auth] Adding Token to sensitive logs strings")
            add_sensitive_log_strs(token)
        else:
            demisto.error("API Token is required.")
            return_error("API Token is required.")
        return {
            "Authorization": f"{token}",
        }
    if authentication == "OAuth 2.0":
        token_url = params.get("oauth_token_url")
        client_id = params.get("oauth_client_id")
        client_secret = params.get("oauth_client_secret")

        if not token_url:
            return_error("OAuth token url is required for OAuth 2.0 Authentication.")
        if not client_id:
            return_error("OAuth client id is required for OAuth 2.0 Authentication.")
        if not client_secret:
            return_error("OAuth client secret is required for OAuth 2.0 Authentication.")

        add_sensitive_log_strs(client_secret)
        # For OAuth 2.0 the access token is acquired and refreshed dynamically by the
        # OAuth2ClientCredentialsHandler attached to the client (see get_oauth2_auth_handler).
        # No static Authorization header is generated here.
        demisto.debug("[auth] Authenticating with OAuth 2.0 (handled by OAuth2ClientCredentialsHandler)")
        return {}
    if authentication == "No Authorization":
        demisto.debug("[auth] Connecting without Authorization")
        return {}

    err_msg = (
        "Please insert a valid authentication method, options are: Basic, Bearer, Token, Api-Key, RawToken, "
        f"OAuth 2.0, No Authorization, got: {authentication}"
    )
    demisto.error(err_msg)
    return_error(err_msg)
    return {}


class AuthorizationCodeHandler(OAuth2ClientCredentialsHandler):
    """
    OAuth 2.0 Authorization Code grant handler.

    An authorization code is single-use: once redeemed, the IdP rejects it
    (Microsoft Entra returns ``AADSTS54005``). The base client-credentials handler
    replays the same grant on every refresh, which breaks every fetch after the
    access token first expires. This subclass therefore redeems the code exactly
    once and uses the returned ``refresh_token`` from then on, persisting it in the
    integration context so it survives across fetch executions (each fetch runs in
    a fresh container).
    """

    CONTEXT_KEY = "oauth2_refresh_token"

    def __init__(self, authorization_code: str, redirect_uri: str, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.authorization_code = authorization_code
        self.redirect_uri = redirect_uri
        self.name = "oauth2_authorization_code"
        # Deliberately not named ``_refresh_token``: that is the base class coroutine this
        # subclass overrides, and an attribute of the same name would shadow it.
        self._stored_refresh_token: str | None = get_integration_context().get(self.CONTEXT_KEY)
        self._sync_grant()

    def _sync_grant(self) -> None:
        """Selects the refresh_token grant once a refresh token is known, else the initial code grant."""
        if self._stored_refresh_token:
            demisto.debug("[auth] Using the stored refresh token to obtain an access token")
            self.auth_params = {"grant_type": "refresh_token", "refresh_token": self._stored_refresh_token}
        else:
            demisto.debug("[auth] No stored refresh token, redeeming the authorization code")
            self.auth_params = {
                "grant_type": "authorization_code",
                "code": self.authorization_code,
                "redirect_uri": self.redirect_uri,
            }

    def _store_refresh_token(self, refresh_token: str) -> None:
        """Persists a rotated refresh token so the next execution does not replay a redeemed code."""
        if not refresh_token or refresh_token == self._stored_refresh_token:
            return
        self._stored_refresh_token = refresh_token
        add_sensitive_log_strs(refresh_token)
        context = get_integration_context()
        context[self.CONTEXT_KEY] = refresh_token
        set_integration_context(context)
        demisto.debug("[auth] Stored a new refresh token in the integration context")

    async def _refresh_token(self, client: Any) -> None:  # type: ignore[override]
        """
        Requests an access token and keeps the returned refresh token.

        The base implementation discards ``refresh_token`` from the response, so the request is
        issued here instead. If a stored refresh token has been revoked or expired, we fall back
        once to redeeming the configured authorization code.
        """
        try:
            token_data = await self._request_token(client, self.auth_params)
        except ContentClientAuthenticationError:
            if self.auth_params.get("grant_type") != "refresh_token":
                raise
            demisto.debug("[auth] Stored refresh token was rejected, retrying with the authorization code")
            self._stored_refresh_token = None
            self._sync_grant()
            token_data = await self._request_token(client, self.auth_params)

        access_token = token_data.get("access_token")
        if not access_token:
            raise ContentClientAuthenticationError("No access_token in response")

        with self._lock:
            self._access_token = access_token
            # The base class compares _expires_at against time.monotonic(); using time.time()
            # here would mix clocks and the token would never be seen as expired.
            self._expires_at = time.monotonic() + float(token_data.get("expires_in", 3600))

        add_sensitive_log_strs(access_token)
        self._store_refresh_token(token_data.get("refresh_token", ""))
        self._sync_grant()

    async def _request_token(self, client: Any, grant: dict[str, str]) -> dict[str, Any]:
        """Posts a token request to the IdP and returns the decoded JSON payload."""
        data = {"client_id": self.client_id, "client_secret": self.client_secret, **grant}
        if self.scope:
            data["scope"] = self.scope

        async with httpx.AsyncClient(
            verify=client._verify, timeout=httpx.Timeout(self.token_timeout), follow_redirects=True
        ) as token_client:
            try:
                response = await token_client.post(self.token_url, data=data)
                response.raise_for_status()
                return response.json()
            except httpx.HTTPStatusError as e:
                raise ContentClientAuthenticationError(
                    f"Token request failed with status {e.response.status_code}: {e.response.text}"
                ) from e
            except Exception as e:
                raise ContentClientAuthenticationError(f"Failed to obtain token: {e!s}") from e


def get_oauth2_auth_handler(params: dict[Any, Any]) -> OAuth2ClientCredentialsHandler | None:
    """
    Builds the OAuth 2.0 authentication handler.

    The handler acquires and refreshes the access token against the configured token
    endpoint. When both an authorization code and a redirect uri are configured the
    Authorization Code grant is used; otherwise the Client Credentials grant is used.

    Args:
        params: The integration parameters.

    Returns:
        An OAuth2ClientCredentialsHandler when authentication is "OAuth 2.0", otherwise None.
    """
    if params.get("authentication") != "OAuth 2.0":
        return None

    token_url = params.get("oauth_token_url")
    client_id = params.get("oauth_client_id")
    client_secret = params.get("oauth_client_secret")
    scope = params.get("oauth_scopes") or None
    authorization_code = params.get("authorization_code")
    redirect_uri = params.get("redirect_uri")

    if not token_url:
        return_error("OAuth token url is required for OAuth 2.0 Authentication.")
    if not client_id:
        return_error("OAuth client id is required for OAuth 2.0 Authentication.")
    if not client_secret:
        return_error("OAuth client secret is required for OAuth 2.0 Authentication.")

    # An authorization code without a redirect uri (or vice versa) silently degrades to the
    # client credentials grant, which fails confusingly. Flag the misconfiguration instead.
    if bool(authorization_code) != bool(redirect_uri):
        return_error(
            "Both the authorization code and the redirect URI are required for the "
            "OAuth 2.0 Authorization Code flow. Provide both, or leave both empty to use "
            "the Client Credentials flow."
        )

    common = {
        "token_url": str(token_url),
        "client_id": str(client_id),
        "client_secret": str(client_secret),
        "scope": scope,
    }

    if authorization_code and redirect_uri:
        add_sensitive_log_strs(str(authorization_code))
        demisto.debug(f"[auth] Building OAuth 2.0 authorization code handler for token url: {token_url}")
        return AuthorizationCodeHandler(
            authorization_code=str(authorization_code),
            redirect_uri=str(redirect_uri),
            **common,  # type: ignore[arg-type]
        )

    demisto.debug(f"[auth] Building OAuth 2.0 client credentials handler for token url: {token_url}")
    return OAuth2ClientCredentialsHandler(**common)  # type: ignore[arg-type]


def derive_authorize_url(token_url: str) -> str:
    """
    Derives the IdP authorize endpoint from the configured token endpoint.

    Most providers expose the two endpoints as siblings (``.../oauth2/v2.0/token`` ->
    ``.../oauth2/v2.0/authorize``), so the last path segment is swapped. Auth0 is the notable
    exception documented in the integration parameters: its token endpoint is ``/oauth/token``
    while the authorize endpoint is ``/authorize`` at the root.

    Args:
        token_url: The configured OAuth 2.0 token endpoint.

    Returns:
        The derived authorize endpoint URL.
    """
    parsed = urlparse(token_url)
    path = parsed.path.rstrip("/")

    if path == "/oauth/token":  # Auth0 keeps /authorize at the root.
        authorize_path = "/authorize"
    elif path:
        authorize_path = path.rsplit("/", 1)[0] + "/authorize"
    else:
        authorize_path = "/authorize"

    return urlunparse((parsed.scheme, parsed.netloc, authorize_path, "", "", ""))


def generate_login_url_command(params: dict[Any, Any]) -> CommandResults:
    """
    Generates the login URL used for the OAuth 2.0 Authorization Code flow.

    The user should open the generated URL in a browser, authenticate and grant consent.
    The IdP will then redirect to the configured redirect_uri with an authorization code
    that should be pasted into the "Authorization code" integration parameter.

    Args:
        params: The integration parameters.

    Returns:
        CommandResults with the login URL as a human readable output.
    """
    token_url = params.get("oauth_token_url")
    client_id = params.get("oauth_client_id")
    redirect_uri = params.get("redirect_uri")
    scope = params.get("oauth_scopes")

    if not token_url:
        return_error("Oauth token url is required to generate the login url.")
    if not client_id:
        return_error("Oauth client id is required to generate the login url.")
    if not redirect_uri:
        return_error("Redirect uri is required to generate the login url.")

    authorize_base = derive_authorize_url(str(token_url))

    query_params: dict[str, str] = {
        "response_type": "code",
        "client_id": str(client_id),
        "redirect_uri": str(redirect_uri),
        "state": secrets.token_urlsafe(20),
    }
    if scope:
        query_params["scope"] = str(scope)

    login_url = f"{authorize_base}?{urlencode(query_params)}"
    demisto.debug(f"Generated login url with authorize base: {authorize_base}")

    # Without an offline-access style scope most IdPs (Microsoft Entra included) never issue a
    # refresh token, so collection would stop once the first access token expires.
    offline_access_note = ""
    if not scope or "offline_access" not in str(scope):
        offline_access_note = (
            "\n**Note:** your configured scopes do not include `offline_access`. Most identity "
            "providers only return a refresh token when it is requested, and without one event "
            "collection stops when the first access token expires. Add `offline_access` to the "
            "**Oauth scopes** parameter unless your provider does not support it.\n"
        )

    readable_output = (
        "### Authorization instructions\n"
        "1. Click on the [login URL]"
        f"({login_url}) to authorize the integration.\n"
        "2. Complete the authentication and consent in your browser.\n"
        "3. After being redirected, copy the `code` value from the redirect URL and paste it "
        "into the **Authorization code** integration parameter.\n"
        f"{offline_access_note}\n"
        f"Login URL:\n{login_url}"
    )
    return CommandResults(readable_output=readable_output)


def get_events_command(
    client: Client,
    endpoint: str,
    http_method: str,
    ok_codes: list[int],
    request_data: RequestData,
    events_keys: list[str],
    limit: int,
) -> tuple[Dict[str, Any], CommandResults]:
    raw_events = client.search_events(endpoint=endpoint, http_method=http_method, request_data=request_data, ok_codes=ok_codes)
    events = organize_events_to_xsiam_format(raw_events, events_keys)
    demisto.debug(f"Got {len(events)} events")
    return raw_events, CommandResults(
        readable_output=tableToMarkdown("Generic Events", events[:limit], sort_headers=False),
    )


def extract_pagination_params(params: dict[str, str]) -> PaginationLogic:
    pagination_needed: bool = argToBoolean(params.get("pagination_needed", False))
    pagination_field_name: list[str] | None = argToList(params.get("pagination_field_name"), ".")
    pagination_flag: list[str] | None = argToList(params.get("pagination_flag"), ".")
    pagination_logic = PaginationLogic(pagination_needed, pagination_field_name, pagination_flag)
    if pagination_logic.pagination_needed:
        demisto.debug(
            "Pagination logic - Pagination Needed, "
            f"pagination_field_name: {pagination_logic.pagination_field_name}, "
            f"pagination_flag: {pagination_logic.pagination_flag}"
        )
        if not pagination_logic.pagination_field_name:
            return_error("Pagination field name is missing")
        if not pagination_logic.pagination_flag:
            return_error("Pagination flag is missing")
    else:
        demisto.debug("Pagination logic - Pagination Not Needed")
    return pagination_logic


def main() -> None:  # pragma: no cover
    """
    main function, parses params and runs command functions.
    """
    try:
        params = demisto.params()

        # region Gets the service API url endpoint and method.
        base_url: str = params.get("base_url")
        endpoint: str = params.get("endpoint")
        http_method: str | None = params.get("http_method")
        ok_codes: list[int] = argToList(params.get("ok_codes", "200,201,202"), transform=int)
        demisto.debug(f"base url: {base_url}, endpoint: {endpoint}, http method: {http_method}, ok codes: {ok_codes}")
        if not base_url:
            return_error("Base URL is missing")
        if not endpoint:
            return_error("Endpoint is missing")
        if http_method is None:
            return_error("HTTP method is missing")
        if not http_method or http_method.upper() not in ["GET", "POST"]:
            return_error(f"HTTP method is not valid, please choose between GET and POST, got: {http_method}")
        # endregion

        # region Gets the timestamp field configuration
        if not (timestamp_field_name_param := params.get("timestamp_field_name")):
            return_error("Timestamp field is missing")
        timestamp_field_name: list[str] = argToList(timestamp_field_name_param, ".")
        timestamp_field_config = TimestampFieldConfig(timestamp_field_name, params.get("timestamp_format", DATE_FORMAT))
        demisto.debug(
            f"Timestamp field configuration - field_name: {timestamp_field_config.timestamp_field_name}, "
            f"format: {timestamp_field_config.timestamp_format}"
        )
        # endregion

        # region Gets the events keys
        events_keys: list[str] = argToList(params.get("events_keys"), ".")
        demisto.debug(f"Events keys: {events_keys}")
        # endregion

        # How much time before the first fetch to retrieve incidents.
        first_fetch_datetime: datetime = arg_to_datetime(  # type: ignore[assignment]
            arg=params.get("first_fetch", "3 days"), arg_name="First fetch time", required=True
        )

        # if your Client class inherits from BaseClient, it handles system proxy
        # out of the box, pass ``proxy`` to the Client constructor.
        proxy: bool = argToBoolean(params.get("proxy", False))
        verify: bool = not argToBoolean(params.get("insecure", False))

        # Create a client object.
        # For OAuth 2.0, an auth_handler manages token acquisition/refresh dynamically;
        # for all other methods, authentication is applied via static headers.
        oauth2_auth_handler = get_oauth2_auth_handler(params)
        client = Client(
            base_url=base_url,
            verify=verify,
            headers=generate_headers(params),
            proxy=proxy,
            auth_handler=oauth2_auth_handler,
            # ContentClient retries 5 times by default, whereas the BaseClient this integration
            # previously used did not retry at all. Keep the original behavior so that adding
            # OAuth 2.0 support does not silently change fetch duration or failure semantics
            # for existing instances.
            #
            # An empty retryable_status_codes means a failing endpoint is never retried, matching
            # BaseClient. max_attempts stays at 2 purely so the client can re-issue a request once
            # after a 401 has been resolved by the auth handler (ContentClient implements that
            # re-authentication as another pass of the same loop); a transport-level failure still
            # aborts immediately.
            # The type: ignore matches how every other ContentClient consumer builds a
            # RetryPolicy: the pydantic model gives every field a default, but mypy still
            # treats them as required named arguments.
            retry_policy=RetryPolicy(  # type: ignore[call-arg]
                max_attempts=2,
                retryable_status_codes=(),
            ),
        )
        vendor: str = params.get("vendor").lower()
        raw_product: str = params.get("product").lower()
        product: str = f"{raw_product}_generic"
        demisto.debug(
            f"Vendor: {vendor}, Raw Product: {raw_product}, Product: {product}, "
            f"Authentication type: {params.get('authentication')}"
        )

        command: str = demisto.command()
        demisto.debug(f"Command being called is {command}")
        if command == "test-module":
            # Forcing the limit to 1 to ensure that the test module runs quickly.
            params["limit"] = 1
            _, _, request_data = setup_search_events(first_fetch_datetime, {}, params, timestamp_field_config)
            test_module(
                client=client,
                endpoint=endpoint,
                http_method=http_method,  # type: ignore[arg-type]
                request_data=request_data,
                ok_codes=ok_codes,
            )

        elif command == "fetch-events":
            last_run = demisto.getLastRun()  # getLastRun() gets the last run dict.
            demisto.debug(f"Last run: {last_run}")
            next_run, events = fetch_events(
                client=client,
                params=params,
                last_run=last_run,
                first_fetch_datetime=first_fetch_datetime,
                endpoint=endpoint,
                http_method=http_method,  # type: ignore[arg-type]
                ok_codes=ok_codes,
                events_keys=events_keys,
                timestamp_field_config=timestamp_field_config,
            )

            # Send to XSIAM dataset.
            demisto.debug(f"Sending {len(events)} events from fetch")
            send_events_to_xsiam(events, vendor=vendor, product=product)  # noqa

            # saves next_run for the time fetch-incidents are invoked.
            demisto.debug(f"setting last run:{next_run}")
            demisto.setLastRun(next_run)

        elif command == "generic-api-event-collector-get-events":
            args: dict[Any, Any] = demisto.args()
            should_push_events: bool = argToBoolean(args.get("should_push_events"))
            limit: int = arg_to_number(args.get("limit", DEFAULT_LIMIT), "limit", True)  # type: ignore[assignment]
            demisto.debug(f"should_push_events: {should_push_events}, limit: {limit}")
            last_fetched_datetime, pagination_logic, request_data = setup_search_events(
                first_fetch_datetime, demisto.getLastRun(), params, timestamp_field_config
            )
            raw_events, results = get_events_command(
                client,
                endpoint,
                http_method,  # type: ignore[arg-type]
                ok_codes,
                request_data,
                events_keys,
                limit,
            )
            demisto.debug("Fetched events")
            return_results(results)

            if should_push_events:
                events = organize_events_to_xsiam_format(raw_events, events_keys)
                demisto.debug(f"Sending {len(events)} events from command")
                send_events_to_xsiam(events, vendor=vendor, product=product)  # noqa

        elif command == "generic-api-event-collector-generate-login-url":
            return_results(generate_login_url_command(params))

    except Exception as e:
        # Log exceptions and return errors
        demisto.error(traceback.format_exc())  # print the traceback
        return_error(f"Failed to execute {demisto.command()} command.\nError:\n{e!s}")


if __name__ in ("__main__", "__builtin__", "builtins"):  # pragma: no cover
    main()
