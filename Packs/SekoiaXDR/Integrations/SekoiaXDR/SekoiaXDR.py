import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
from CommonServerUserPython import *  # noqa: F401

import json
import random
import time
import urllib3
import dateparser  # type: ignore
from collections.abc import Callable
from urllib.parse import quote
from typing import Any, cast
from datetime import datetime, timedelta, UTC
import re
import pytz  # type: ignore

# Disable insecure warnings
urllib3.disable_warnings()


""" CONSTANTS """

DATE_FORMAT = "%Y-%m-%dT%H:%M:%S"
INTERVAL_SECONDS_EVENTS = 1
TIMEOUT_EVENTS = 30
INCIDENT_TYPE_NAME = "Sekoia XDR"
# Retry configuration for transient Sekoia API errors (e.g. 502 Bad Gateway)
API_RETRIES = 3
API_BACKOFF_FACTOR = 1
API_STATUS_LIST_TO_RETRY = [429, 500, 502, 503, 504]
# Max number of times an expired/gone events search job is recreated before giving up on the events
MAX_EVENTS_JOB_ATTEMPTS = 3
# Detection type of the alerts raised by a SOL (Sekoia Operating Language) rule
SOL_DETECTION_TYPE = "SOL"
# Number of SOL result rows included in an incident by default, and max number of rows returned by the API per call
DEFAULT_SOL_RESULTS_LIMIT = 100
MAX_SOL_RESULTS_LIMIT = 1000
# The SOL results are linked to their alert shortly after its creation: max number of fetches waiting for them
MAX_SOL_RESULTS_ATTEMPTS = 5
# Key counting, on a pending alert, the fetches that found no SOL results yet
SOL_RESULTS_ATTEMPTS_KEY = "sol_results_attempts"
# Event search job statuses: 0 not started, 1 in-progress, 2 done, 3 canceled
EVENTS_JOB_STATUS_DONE = 2
EVENTS_JOB_STATUS_CANCELED = 3
# Key of the incidents pending their events search, kept in last_run (and formerly in the integration context)
FETCH_CACHE_KEY = "fetch_cache"
# Key of the mirrored alerts pending their events search, kept in the integration context
MIRRORING_CACHE_KEY = "mirroring_cache"
# Max attempts of a versioned (optimistic locking) integration context update before giving up
CONTEXT_UPDATE_MAX_ATTEMPTS = 5
# Default number of assets listed, and max number of assets returned by the asset management API v2 per call
DEFAULT_ASSETS_LIMIT = 20
MAX_ASSETS_PAGE_SIZE = 100
# Names of the asset keys in the API v1 that changed in the API v2, which accepts any name without validation
ASSET_KEYS_V1_TO_V2 = {
    "ip-v4": "ipv4",
    "ip-v6": "ipv6",
    "cidr-v4": "cidrv4",
    "cidr-v6": "cidrv6",
    "as": "asn",
    "host": "hostname",
    "name": "username",
}
# Names of the asset types in the API v1 that changed in the API v2
ASSET_TYPES_V1_TO_V2 = {"computer": "host", "phone": "host", "person": "account"}
SEKOIA_INCIDENT_FIELDS = {
    "short_id": "The ID of the alert to edit",
    "status": "The name of the status.",
}

STATUS_TRANSITIONS = {
    "Ongoing": "Validate",
    "Acknowledged": "Acknowledge",
    "Rejected": "Reject",
    "Closed": "Close",
}

MIRROR_DIRECTION = {
    "None": None,
    "Incoming": "In",
    "Outgoing": None,
    "Incoming and Outgoing": "In",
}


""" CLIENT CLASS """


class Client(BaseClient):
    """Client class to interact with the service API"""

    def _http_request(self, *args, **kwargs) -> Any:  # type: ignore[override]
        """
        Wraps BaseClient._http_request to add default retry behavior on transient
        errors (e.g. 502 Bad Gateway) returned by the Sekoia API. Explicit retry
        arguments passed by a caller take precedence over these defaults.
        """
        kwargs.setdefault("retries", API_RETRIES)
        kwargs.setdefault("status_list_to_retry", API_STATUS_LIST_TO_RETRY)
        kwargs.setdefault("backoff_factor", API_BACKOFF_FACTOR)
        return super()._http_request(*args, **kwargs)

    def get_validate_resource(self) -> str:
        """
        Request Sekoia.io to validate the API Key
        """
        try:
            self._http_request(
                method="GET",
                url_suffix="/v1/auth/validate",
                raise_on_status=True,
            )
            return "ok"
        except DemistoException as e:
            raise DemistoException(f"Integration error: the request failed due to: {e}")

    def list_alerts(
        self,
        alerts_limit: int | None,
        alerts_status: str | None,
        alerts_created_at: str | None,
        alerts_updated_at: str | None,
        alerts_urgency: str | None,
        alerts_type: str | None,
        sort_by: str | None,
        offset: int | None = 0,
        direction: str = "asc",
    ) -> dict[str, Any]:
        request_params: dict[str, Any] = {}

        """ Normal parameters"""
        request_params["offset"] = offset
        if alerts_limit:
            request_params["limit"] = alerts_limit

        """ Matching parameters"""
        if alerts_status:
            request_params["match[status_name]"] = alerts_status
        if alerts_created_at:
            request_params["date[created_at]"] = alerts_created_at
        if alerts_updated_at:
            request_params["date[updated_at]"] = alerts_updated_at
        if alerts_urgency:
            request_params["range[urgency]"] = alerts_urgency
        if alerts_type:
            request_params["match[type_value]"] = alerts_type

        """ Sorting parameters"""
        if sort_by:
            request_params["sort"] = sort_by

        request_params["direction"] = direction

        return self._http_request(method="GET", url_suffix="/v1/sic/alerts", params=request_params)

    def get_alert(self, alert_uuid: str) -> dict[str, Any]:
        return self._http_request(method="GET", url_suffix=f"/v1/sic/alerts/{alert_uuid}")

    def update_status_alert(self, alert_uuid: str, action_uuid: str, comment: str | None) -> dict[str, Any]:
        request_params: dict[str, Any] = {"action_uuid": action_uuid}

        """ Normal parameters"""
        if comment:
            request_params["comment"] = comment

        return self._http_request(
            method="PATCH",
            url_suffix=f"/v1/sic/alerts/{alert_uuid}/workflow",
            json_data=request_params,
        )

    def post_comment_alert(self, alert_uuid: str, content: str, author: str | None) -> dict[str, Any]:
        request_params: dict[str, Any] = {"content": content}

        """ Normal parameters"""
        if author:
            request_params["author"] = author

        return self._http_request(
            method="POST",
            url_suffix=f"/v1/sic/alerts/{alert_uuid}/comments",
            json_data=request_params,
        )

    def get_comments_alert(self, alert_uuid: str) -> dict[str, Any]:
        return self._http_request(
            method="GET",
            url_suffix=f"/v1/sic/alerts/{alert_uuid}/comments",
        )

    def get_workflow_alert(self, alert_uuid: str) -> dict[str, Any]:
        return self._http_request(
            method="GET",
            url_suffix=f"/v1/sic/alerts/{alert_uuid}/workflow",
        )

    def query_events(
        self,
        events_earliest_time: str,
        events_latest_time: str,
        events_term: str,
        max_last_events: str | None,
    ) -> dict[str, Any]:
        request_params: dict[str, Any] = {
            "earliest_time": events_earliest_time,
            "latest_time": events_latest_time,
            "term": events_term,
        }

        """ Normal parameters"""
        if max_last_events:
            request_params["max_last_events"] = max_last_events

        return self._http_request(
            method="POST",
            url_suffix="/v1/sic/conf/events/search/jobs",
            json_data=request_params,
        )

    def query_events_status(self, event_search_job_uuid: str) -> dict[str, Any]:
        return self._http_request(
            method="GET",
            url_suffix=f"/v1/sic/conf/events/search/jobs/{event_search_job_uuid}",
        )

    def retrieve_events(self, event_search_job_uuid: str) -> dict[str, Any]:
        return self._http_request(
            method="GET",
            url_suffix=f"/v1/sic/conf/events/search/jobs/{event_search_job_uuid}/events",
        )

    def get_cases_alert(self, alert_uuid: str, case_id: str | None) -> dict[str, Any]:
        request_params: dict[str, Any] = {"match[alert_uuid]": alert_uuid}

        """ Matching parameters"""
        if case_id:
            request_params["match[short_id]"] = case_id

        return self._http_request(method="GET", url_suffix="v1/sic/cases", params=request_params)

    def get_asset(self, asset_uuid: str) -> dict[str, Any]:
        return self._http_request(
            method="GET",
            url_suffix=f"/v1/asset-management/assets/{asset_uuid}",
        )

    def list_asset(self, limit: str | None, assets_type: str | None) -> dict[str, Any]:
        request_params: dict[str, Any] = {}

        """ Normal parameters"""
        if limit:
            request_params["limit"] = limit

        """ Matching parameters"""
        if assets_type:
            request_params["match[type_name]"] = assets_type

        return self._http_request(
            method="GET",
            url_suffix="/v1/asset-management/assets",
            params=request_params,
        )

    def add_attributes_asset(self, asset_uuid: str, name: str, value: str) -> dict[str, Any]:
        request_params: dict[str, Any] = {"name": name, "value": value}

        return self._http_request(
            method="POST",
            url_suffix=f"/v1/asset-management/assets/{asset_uuid}/attr",
            params=request_params,
        )

    def add_keys_asset(self, asset_uuid: str, name: str, value: str) -> dict[str, Any]:
        request_params: dict[str, Any] = {"name": name, "value": value}

        return self._http_request(
            method="POST",
            url_suffix=f"/v1/asset-management/assets/{asset_uuid}/keys",
            params=request_params,
        )

    def remove_attribute_asset(self, asset_uuid: str, attribute_uuid: str) -> list[dict[str, Any]]:
        return self._http_request(
            method="DELETE",
            url_suffix=f"/v1/asset-management/assets/{asset_uuid}/attr/{attribute_uuid}",
            resp_type="text",
        )

    def remove_key_asset(self, asset_uuid: str, key_uuid: str) -> dict[str, Any]:
        return self._http_request(
            method="DELETE",
            url_suffix=f"/v1/asset-management/assets/{asset_uuid}/keys/{key_uuid}",
            resp_type="text",
        )

    def get_asset_v2(self, asset_uuid: str) -> dict[str, Any]:
        return self._http_request(method="GET", url_suffix=f"/v2/asset-management/assets/{asset_uuid}")

    def list_assets_v2(self, limit: int, offset: int, asset_type: str, search: str | None) -> dict[str, Any]:
        request_params: dict[str, Any] = {"limit": limit, "offset": offset, "with_count": True}
        if asset_type:
            request_params["type"] = asset_type
        if search:
            request_params["search"] = search

        return self._http_request(method="GET", url_suffix="/v2/asset-management/assets", params=request_params)

    def set_asset_attribute_v2(self, asset_uuid: str, name: str, value: str) -> bool:
        return self._http_request(
            method="POST",
            url_suffix=f"/v2/asset-management/assets/{asset_uuid}/prop/{quote(name, safe='')}",
            json_data=value,
        )

    def remove_asset_attribute_v2(self, asset_uuid: str, name: str) -> bool:
        return self._http_request(
            method="DELETE",
            url_suffix=f"/v2/asset-management/assets/{asset_uuid}/prop/{quote(name, safe='')}",
        )

    def attach_asset_key_v2(self, asset_uuid: str, name: str, value: str) -> bool:
        return self._http_request(
            method="POST",
            url_suffix=f"/v2/asset-management/assets/{asset_uuid}/attach",
            json_data={"atom_type": name, "atom": value},
        )

    def detach_asset_key_v2(self, asset_uuid: str, name: str, value: str) -> bool:
        return self._http_request(
            method="POST",
            url_suffix=f"/v2/asset-management/assets/{asset_uuid}/detach",
            json_data={"atom_type": name, "atom": value},
        )

    def get_user(self, user_uuid: str) -> dict[str, Any]:
        return self._http_request(method="GET", url_suffix=f"/v1/users/{user_uuid}")

    def get_kill_chain(self, kill_chain_uuid: str) -> dict[str, Any]:
        return self._http_request(method="GET", url_suffix=f"/v1/sic/kill-chains/{kill_chain_uuid}")

    def http_request(self, method: str, url_suffix: str, params: dict, data: dict | None) -> dict[str, Any]:
        if not params:
            params = {}

        if data and method in ["POST", "PUT", "PATCH"]:
            # If data is provided, we use json_data to send it as JSON
            return self._http_request(method=method, url_suffix=url_suffix, params=params, data=data)

        return self._http_request(method=method, url_suffix=url_suffix, params=params)

    def trigger_query_execution(
        self,
        query_definition: dict[str, Any],
        query_parameters: dict | None = None,
        query_uuid: str | None = None,
        parent_uuid: str | None = None,
        parent_slug: str | None = None,
        parent_type: str | None = None,
        community_uuid: str | None = None,
    ) -> dict[str, Any]:
        request_params: dict[str, Any] = {"query_definition": query_definition}

        if query_uuid:
            request_params["query_uuid"] = query_uuid

        if query_parameters:
            request_params["query_parameters"] = query_parameters

        if parent_uuid:
            request_params["parent_uuid"] = parent_uuid

        if parent_slug:
            request_params["parent_slug"] = parent_slug

        if parent_type:
            request_params["parent_type"] = parent_type

        if community_uuid:
            request_params["community_uuid"] = community_uuid

        # https://docs.sekoia.com/developer/api/#/investigation/notebooks/execute_query_v1_notebooks_queries_runs_post
        return self._http_request(method="POST", url_suffix="/v1/notebooks/queries/runs", json_data=request_params)

    def get_query_run_by_uuid(self, query_run_uuid: str) -> dict[str, Any]:
        # https://docs.sekoia.com/developer/api/#/investigation/notebooks/get_query_run_v1_notebooks_queries_runs__query_run_uuid__get
        return self._http_request(method="GET", url_suffix=f"/v1/notebooks/queries/runs/{query_run_uuid}")

    def download_query_result(self, query_run_uuid: str, result_format: str) -> Any:
        # https://docs.sekoia.com/developer/api/#/investigation/notebooks/download_query_run_results_v1_notebooks_queries_runs__query_run_uuid__download_get
        return self._http_request(
            method="GET",
            url_suffix=f"/v1/notebooks/queries/runs/{query_run_uuid}/download",
            params={"download_format": result_format},
            resp_type="file",
        )

    def get_alert_sol_results(self, alert_short_id: str, limit: int, offset: int = 0) -> dict[str, Any]:
        # https://docs.sekoia.com/developer/api/#/investigation/notebooks/get_alert_results_v1_notebooks_sol_detection__alert_short_id__results_get
        return self._http_request(
            method="GET",
            url_suffix=f"/v1/notebooks/sol_detection/{alert_short_id}/results",
            params={"limit": limit, "offset": offset},
        )


""" HELPER FUNCTIONS """


def arg_to_timestamp(arg: Any, arg_name: str, required: bool = False) -> int:
    """
    Converts an XSOAR argument to a timestamp (seconds from epoch).
    This function is used to quickly validate an argument provided to XSOAR
    via ``demisto.args()`` into an ``int`` containing a timestamp (seconds
    since epoch). It will throw a ValueError if the input is invalid.
    If the input is None, it will throw a ValueError if required is ``True``,
    or ``None`` if required is ``False``.

    Args:
        arg: argument to convert
        arg_name: argument name.
        required: throws exception if ``True`` and argument provided is None

    Returns:
        returns an ``int`` containing a timestamp (seconds from epoch) if conversion works
        returns ``None`` if arg is ``None`` and required is set to ``False``
        otherwise throws an Exception
    """
    if arg is None and required is True:
        raise ValueError(f'Missing "{arg_name}"')

    if (isinstance(arg, str) and arg.isdigit()) or isinstance(arg, int | float):
        # timestamp is a str containing digits - we just convert it to int
        # or convert to int if the input is a float
        return int(arg)
    if isinstance(arg, str):
        # we use dateparser to handle strings either in ISO8601 format, or
        # relative time stamps.
        # For example: format 2019-10-23T00:00:00 or "3 days", etc
        date = dateparser.parse(arg, settings={"TIMEZONE": "UTC"})
        if date is None:
            # if d is None it means dateparser failed to parse it
            raise ValueError(f"Invalid date: {arg_name}")

        return int(date.timestamp())
    raise ValueError(f'Invalid date: "{arg_name}"')


def timezone_format(epoch: int) -> str:
    """
    Converts an epoch timestamp into a formatted date in
    a specific timezone defined in the integration parameter.

    Args:
        epoch: argument to convert in epoch format

    Returns:
        returns an ``str`` containing a formatted datestring in the timezone selected
    """
    utc_datetime = datetime.utcfromtimestamp(epoch)
    timezone = demisto.params().get("timezone", "UTC")
    timezoneFormat = pytz.timezone(timezone)
    format_datetime = utc_datetime.astimezone(timezoneFormat)
    return format_datetime.strftime("%Y-%m-%dT%H:%M:%S")


def time_converter(time) -> str:
    """
    Converts a given time string to a datetime object.

    Args:
        time (str): The time string to be converted.

    Returns:
        datetime: The converted datetime object.

    Raises:
        ValueError: If the time string is in an invalid format.
    """

    # Regular expression patterns
    iso_8601_pattern = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
    unix_timestamp_pattern = re.compile(r"^\d+$")

    if iso_8601_pattern.match(time):
        update_time = datetime.fromisoformat(time)
    elif unix_timestamp_pattern.match(time):
        update_time = datetime.fromtimestamp(int(time), pytz.utc)
    else:
        raise ValueError("Invalid time format")

    return update_time.strftime(DATE_FORMAT)


def convert_to_demisto_severity(severity: str) -> int:
    """
    Maps Sekoia XDR urgency to Cortex XSOAR severity.
    Converts the Sekoia XDR alert urgency level ('Low','Moderate','High','Major','Urgent') to Cortex XSOAR incident
    severity (1 to 4).

    Args:
        urgency (str): urgency display text as returned from the Sekoia XDR API.

    Returns:
        int: Cortex XSOAR Severity (1 to 4)
    """

    return {
        "Low": IncidentSeverity.LOW,
        "Moderate": IncidentSeverity.MEDIUM,
        "High": IncidentSeverity.HIGH,
        "Major": IncidentSeverity.HIGH,
        "Urgent": IncidentSeverity.CRITICAL,
    }[severity]


def exclude_info_events(event_info: dict, exclude_info: str) -> list:
    """
    Exclude information from the events.
    This function will exclude information from the events that is duplicated or not needed.

    Args:
        event_info (dict): JSON to be transformed removing some of the information.
        exclude_info (str): the event fields to be removed from the results.

    Returns:
        dict: JSON transformed with the information removed.
    """
    splitted_exclude_info = exclude_info.split(",")

    """ Exclude headers from the readable output """
    headers = list(event_info["items"][0].keys())
    for header in splitted_exclude_info:
        if header in headers:
            headers.remove(header)
    return headers


def undot(json_data: dict) -> dict:
    """
    Remove/Replace dots from the key names of a JSON.
    This function transform the name of the JSON keys that contain "dots" to make it easier to reference them in XSOAR.

    Args:
        json_data (dict): JSON to be transformed.

    Returns:
        dict: JSON with the key names that contain "dots" transformed.
    """
    replace_symbol = demisto.params().get("replace_dots_event", "_")

    if isinstance(json_data, str):
        data = json.loads(json_data)
    elif isinstance(json_data, dict):
        data = json_data
    else:
        raise TypeError("JSON data sent to undot function must be a string or a dictionary")

    # Iterate over each item in the items array
    for item in data["items"]:
        # Replace dots with underscores in each key
        for key in list(item.keys()):
            new_key = key.replace(".", replace_symbol)
            if new_key != key:
                item[new_key] = item.pop(key)
    # Convert back to JSON and return it
    return data


def filter_list_by_keys(dicts_list: list, keys_to_keep: list) -> list:
    """
    Filters a list of dictionaries by keeping only the specified keys.

    Args:
        dicts_list (list): A list of dictionaries.
        keys_to_keep (list): A list of keys to keep in the dictionaries.

    Returns:
        list: A new list of dictionaries with only the specified keys.
    """
    filtered_list = []
    for d in dicts_list:
        filtered_dict = {key: value for key, value in d.items() if key in keys_to_keep}
        filtered_list.append(filtered_dict)
    return filtered_list


def filter_dict_by_keys(input_dict: dict, keys_to_keep: list) -> dict:
    """
    Filters a dictionary by keeping only the key-value pairs whose keys are present in the given list.

    Args:
        input_dict (dict): The dictionary to filter.
        keys_to_keep (list): The list of keys to keep in the filtered dictionary.

    Returns:
        dict: The filtered dictionary containing only the key-value pairs whose keys are present in the keys_to_keep list.
    """
    return {key: value for key, value in input_dict.items() if key in keys_to_keep}


def fetch_alerts_asc_mode(
    client: Client,
    alert_status: str | None,
    alert_urgency: str | None,
    alert_type: str | None,
    max_results: int | None,
    alerts_created_at: str | None,
    alerts_updated_at: str | None,
    sort_by: str | None,
) -> List[Dict[str, Any]]:
    response = client.list_alerts(
        alerts_created_at=alerts_created_at,
        alerts_updated_at=alerts_updated_at,
        alerts_status=alert_status,
        alerts_urgency=alert_urgency,
        alerts_type=alert_type,
        alerts_limit=max_results,
        sort_by=sort_by,
        direction="asc",
    )

    alerts: List[Dict[str, Any]] = response.get("items", [])

    demisto.debug(f"Fetched {len(alerts)} alerts in ascending direction.")

    return alerts


def check_events_ready(client: Client, search_job_uuid: str, max_checks: int = 3) -> tuple[bool, dict | None]:
    """
    Check if an event search job is ready (without sleep/polling).
    Makes multiple rapid checks up to max_checks times.

    Args:
        client: The Sekoia client
        search_job_uuid: The UUID of the search job
        max_checks: Maximum number of status checks to perform (default 3)

    Returns:
        tuple: (is_ready: bool, events: dict | None)
            - is_ready: True if job finished (status==2), False otherwise
            - events: Events dict if ready, None if not ready
    """
    for attempt in range(max_checks):
        try:
            query_status = client.query_events_status(event_search_job_uuid=search_job_uuid)
            finished_status = query_status["status"] == 2

            if finished_status:
                events = client.retrieve_events(event_search_job_uuid=search_job_uuid)
                return True, events
        except Exception as e:
            demisto.debug(f"Error checking event status (attempt {attempt + 1}/{max_checks}): {e}")
            if attempt == max_checks - 1:
                raise

    # Not finished after all checks
    return False, None


def handle_alert_events_query(
    client: Client, alert: dict, earliest_time: str, latest_time: str, events_term: str
) -> tuple[dict[str, Any], bool]:
    """
    Handle event query for an alert with readiness check.

    Returns:
        tuple: (alert, is_ready)
            - alert: The alert dict with events (if ready) or job_uuid (if not ready)
            - is_ready: True if events are available, False if job still pending
    """
    buffered_earliest = apply_time_buffer(earliest_time, -1)
    buffered_latest = apply_time_buffer(latest_time, 1)

    # Create a query to get events
    search = client.query_events(
        events_earliest_time=buffered_earliest,
        events_latest_time=buffered_latest,
        events_term=events_term,
        max_last_events=None,
    )

    # Get the search job uuid
    search_job_uuid = search["uuid"]
    demisto.debug(f"Created event search job {search_job_uuid} for alert {alert.get('short_id')}")

    # Check if events are ready (with multiple rapid checks)
    is_ready, events = check_events_ready(client, search_job_uuid, max_checks=3)

    if is_ready and events:
        # Events are ready - add them to the alert
        undoted_events = undot(json_data=events)
        alert["events"] = undoted_events
        alert.pop("job_uuid", None)
        demisto.debug(f"Events ready for alert {alert.get('short_id')}")
    else:
        # Events not ready yet - store job_uuid for later retry
        alert["job_uuid"] = search_job_uuid
        demisto.debug(f"Events not ready for alert {alert.get('short_id')}, stored job_uuid {search_job_uuid}")

    return alert, is_ready


def recreate_events_job(client: Client, alert: dict[str, Any]) -> bool:
    """
    Recreate the events search job of a cached alert whose previous job is no longer available (e.g. HTTP 410 Gone).

    Returns:
        bool: True if the alert can leave the cache (events retrieved or max attempts reached), False otherwise.
    """
    attempts = alert.pop("events_job_attempts", 0) + 1
    if attempts > MAX_EVENTS_JOB_ATTEMPTS:
        demisto.debug(f"Giving up retrieving events for alert {alert.get('short_id')} after {MAX_EVENTS_JOB_ATTEMPTS} attempts")
        alert.pop("job_uuid", None)
        return True

    alert["events_job_attempts"] = attempts
    try:
        # Upper bound: current time (or later if the alert timestamps are in the future), to capture
        # events indexed slightly after last_seen_at (results stay scoped via the alert_short_ids term).
        _, is_ready = handle_alert_events_query(
            client, alert, alert["first_seen_at"], get_events_latest_time(alert), f"alert_short_ids:{alert['short_id']}"
        )
    except Exception as e:
        demisto.debug(f"Failed to recreate events job for alert {alert.get('short_id')} (attempt {attempts}): {e}")
        return False

    return is_ready


def is_events_job_done(client: Client, job_uuid: str) -> bool:
    """
    Returns True if the events search job is done, False if still running.
    Raises DemistoException if the job was canceled.
    """
    query_status = client.query_events_status(event_search_job_uuid=job_uuid)
    if query_status["status"] == EVENTS_JOB_STATUS_CANCELED:
        raise DemistoException(f"Events search job {job_uuid} was canceled")
    return query_status["status"] == EVENTS_JOB_STATUS_DONE


def is_sol_alert(alert: dict[str, Any]) -> bool:
    """Return True if the alert was raised by a SOL detection rule."""
    detection_types = (alert.get("detection_type"), (alert.get("rule") or {}).get("type"))
    return any(str(detection_type).upper() == SOL_DETECTION_TYPE for detection_type in detection_types)


def get_sol_results_limit(limit: Any) -> int:
    """Parse the maximum number of SOL result rows per incident, kept within the bounds accepted by the API."""
    parsed_limit = arg_to_number(limit, arg_name="sol_results_limit")
    if parsed_limit is None:
        return DEFAULT_SOL_RESULTS_LIMIT
    return max(1, min(parsed_limit, MAX_SOL_RESULTS_LIMIT))


def add_sol_results(client: Client, alert: dict[str, Any], limit: int) -> bool:
    """
    Add the results of the SOL query that raised the alert, most recent rule executions first.

    Returns:
        bool: False if the results are not linked to the alert yet, True otherwise (including when they expired).
    """
    results = client.get_alert_sol_results(alert_short_id=alert["short_id"], limit=limit)
    if not results.get("total") and not results.get("all_results_deleted"):
        return False

    alert["sol_results"] = undot(json_data=results)
    return True


def add_sol_results_on_fetch(client: Client, alert: dict[str, Any], limit: int) -> None:
    """
    Add the SOL results to a fetched alert, or mark it as pending if they are not available yet.

    The alert stops being pending after MAX_SOL_RESULTS_ATTEMPTS, or if the API returns an error, so that missing
    results never prevent the incident from being created.
    """
    attempts = alert.pop(SOL_RESULTS_ATTEMPTS_KEY, 0) + 1
    try:
        if add_sol_results(client, alert, limit):
            return
    except Exception as e:
        demisto.error(f"Failed to get the SOL results of alert {alert['short_id']}, creating the incident without them: {e}")
        return

    if attempts < MAX_SOL_RESULTS_ATTEMPTS:
        alert[SOL_RESULTS_ATTEMPTS_KEY] = attempts
        demisto.debug(f"No SOL results yet for alert {alert['short_id']} (attempt {attempts})")
    else:
        demisto.info(
            f"No SOL results for alert {alert['short_id']} after {attempts} attempts, creating the incident without them"
        )


def add_sol_results_on_mirroring(client: Client, alert: dict[str, Any], limit: int) -> None:
    """
    Add the latest SOL results to a mirrored alert.

    Without rows to mirror (expired results, API error), "sol_results" is left out of the alert so that the
    results already stored in the incident are not overwritten.
    """
    try:
        add_sol_results(client, alert, limit)
    except Exception as e:
        demisto.error(f"Failed to mirror the SOL results of alert {alert['short_id']}: {e}")
        return

    if not (alert.get("sol_results") or {}).get("items"):
        alert.pop("sol_results", None)


def is_fetched_alert_pending(alert: dict[str, Any]) -> bool:
    """Return True if a fetched alert still waits for its events or its SOL results."""
    return bool(alert.get("job_uuid") or alert.get(SOL_RESULTS_ATTEMPTS_KEY))


def check_id_in_context(alert_id: str, cache: dict[str, Any] | None) -> tuple[dict[str, Any], int] | None:
    """
    Check if the alert id is in the context cache
    Args:
        alert_id (str): The alert id to check.
        cache (dict): The context cache.
    Returns:
        tuple: The alert object and the index of the alert in the cache.
    """
    if cache:
        mirror_cache = cache.get(MIRRORING_CACHE_KEY)
        if mirror_cache:
            for item in mirror_cache:
                cached_alert_id = item.get("alert").get("short_id")
                if alert_id == cached_alert_id:
                    return item, mirror_cache.index(item)
    return None


def apply_time_buffer(date_str: str, delta_minutes: int) -> str:
    """
    Apply a time buffer to a given ISO 8601 date string.

    Args:
        date_str (str): The date string in ISO 8601 format.
        delta_minutes (int): The number of minutes to add (positive) or subtract (negative).

    Returns:
        str: The buffered date string in ISO 8601 format.
    """

    # Handle None gracefully
    if date_str is None:
        raise ValueError(
            "date_str cannot be None. Alert must have first_seen_at and last_seen_at. "
            "This indicates a data quality issue with the alert from Sekoia API."
        )

    try:
        clean_date_str = date_str.replace("Z", "+00:00") if date_str.endswith("Z") else date_str
        dt_obj = datetime.fromisoformat(clean_date_str)
        dt_buffered = dt_obj + timedelta(minutes=delta_minutes)
        iso_str = dt_buffered.isoformat()
        # Truncate fractional seconds to milliseconds if present, while preserving timezone/offset.
        iso_str = re.sub(r"(.*\.\d{3})\d*(Z|[+-]\d{2}:\d{2})$", r"\1\2", iso_str)
        # Normalize UTC offset to 'Z'.
        iso_str = iso_str.replace("+00:00", "Z")
        return iso_str
    except ValueError as e:
        demisto.debug(f"Error applying time buffer: {e}")
        return date_str


def parse_iso_datetime(date_str: str) -> datetime:
    """
    Parse an ISO 8601 date string into a timezone-aware datetime (naive values are assumed UTC).
    """
    clean_date_str = date_str.replace("Z", "+00:00") if date_str.endswith("Z") else date_str
    dt_obj = datetime.fromisoformat(clean_date_str)
    return dt_obj if dt_obj.tzinfo else dt_obj.replace(tzinfo=UTC)


def get_events_latest_time(alert: dict) -> str:
    """
    Compute the upper bound of the events search for an alert.

    Uses the current UTC time, but never earlier than the alert's first_seen_at / last_seen_at.
    Alerts can carry timestamps in the future (e.g. a log source sending local time flagged as UTC),
    and sending "now" in that case makes the Sekoia API reject the search with
    "Earliest time must be anterior to latest time" (ES104).

    Args:
        alert (dict): The Sekoia alert.

    Returns:
        str: The latest time in ISO 8601 format (UTC, 'Z' suffix).
    """
    candidates = [datetime.now(UTC)]
    for field in ("first_seen_at", "last_seen_at"):
        value = alert.get(field)
        if not value:
            continue
        try:
            candidates.append(parse_iso_datetime(value))
        except ValueError as e:
            demisto.debug(f"Could not parse {field}={value} of alert {alert.get('short_id')}: {e}")

    latest = max(candidates).astimezone(UTC)
    return latest.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def update_integration_context_key(key: str, update_fn: Callable[[Any], Any]) -> None:
    """
    Update a single key of the integration context with optimistic locking.

    fetch-incidents and the mirroring commands run in separate, possibly concurrent, executions that share the
    integration context. A plain read-modify-write of the whole context can overwrite what another execution
    wrote in the meantime (lost update). This reads the latest context with its version, applies ``update_fn``
    to the value of ``key`` only, and writes it back with that version: if another execution updated the
    context in between, the server rejects the write (ValueError) and the update is retried on fresh data.

    Args:
        key (str): The integration context key to update.
        update_fn (Callable): Receives the current value of the key (None if missing) and returns the new value
            (None removes the key). Must not mutate its input, since it may be called several times.
    """
    for attempt in range(1, CONTEXT_UPDATE_MAX_ATTEMPTS + 1):
        context, version = get_integration_context_with_version()
        context = dict(context or {})
        new_value = update_fn(context.get(key))
        if new_value is None:
            context.pop(key, None)
        else:
            context[key] = new_value
        try:
            set_integration_context(context, version=version)
            return
        except ValueError as e:
            demisto.debug(f"Integration context changed while updating {key} (attempt {attempt}): {e}")
            time.sleep(random.uniform(0.05, 0.5))  # pylint: disable=E9003

    raise DemistoException(f"Failed to update {key} in the integration context after {CONTEXT_UPDATE_MAX_ATTEMPTS} attempts")


def get_cached_alert_short_id(item: dict[str, Any]) -> str | None:
    """Return the alert short ID of a mirroring cache item."""
    return (item.get("alert") or {}).get("short_id")


def upsert_mirroring_cache(alert_object: dict[str, Any]) -> None:
    """Add (or replace, matching on the alert short ID) an alert pending its events in the mirroring cache."""
    short_id = get_cached_alert_short_id(alert_object)

    def upsert(cache: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
        return [item for item in cache or [] if get_cached_alert_short_id(item) != short_id] + [alert_object]

    update_integration_context_key(MIRRORING_CACHE_KEY, upsert)


def remove_from_mirroring_cache(short_id: str) -> None:
    """Remove an alert from the mirroring cache, matching on the alert short ID."""

    def remove(cache: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
        return [item for item in cache or [] if get_cached_alert_short_id(item) != short_id]

    update_integration_context_key(MIRRORING_CACHE_KEY, remove)


def get_pending_fetch_incidents(last_run: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    """
    Get the incidents pending their events search from last_run.

    Versions <= 1.2.2 stored them in the integration context, shared with (and overwritten by) the mirroring
    commands. Incidents still stored there are merged once, deduplicated on the alert short ID.

    Returns:
        tuple: (pending incidents, whether a legacy integration context cache was found and must be cleared)
    """
    pending: list[dict[str, Any]] = list(last_run.get(FETCH_CACHE_KEY) or [])
    legacy_cache: list[dict[str, Any]] = (get_integration_context() or {}).get(FETCH_CACHE_KEY) or []
    if not legacy_cache:
        return pending, False

    known_ids = {incident["rawJSON"].get("short_id") for incident in pending}
    for incident in legacy_cache:
        if incident["rawJSON"].get("short_id") not in known_ids:
            pending.append(incident)
    demisto.debug(f"Migrated {len(legacy_cache)} pending incident(s) from the integration context to last_run")
    return pending, True


def resolve_pending_events(client: Client, alert: dict[str, Any]) -> None:
    """Add the events to a pending alert if its events search job is done, otherwise leave it pending."""
    try:
        if not is_events_job_done(client, alert["job_uuid"]):
            return

        events = client.retrieve_events(event_search_job_uuid=alert["job_uuid"])
        alert["events"] = undot(json_data=events)
    except Exception as e:
        # Case where the job is not valid anymore (e.g. HTTP 410 Gone or canceled)
        demisto.debug(f"Error fetching incident {alert.get('short_id')}: {e}")
        if not recreate_events_job(client, alert):
            return

    alert.pop("job_uuid", None)
    alert.pop("events_job_attempts", None)


def process_pending_fetch_incidents(
    client: Client, pending: list[dict[str, Any]], sol_results_limit: int = DEFAULT_SOL_RESULTS_LIMIT
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """
    Check the incidents pending their events search job or their SOL results.

    Returns:
        tuple: (incidents ready to be created, incidents still pending)
    """
    ready: list[dict[str, Any]] = []
    still_pending: list[dict[str, Any]] = []
    for incident in pending:
        raw_alert = incident["rawJSON"]
        if raw_alert.get("job_uuid"):
            resolve_pending_events(client, raw_alert)
        if raw_alert.get(SOL_RESULTS_ATTEMPTS_KEY):
            add_sol_results_on_fetch(client, raw_alert, sol_results_limit)

        if is_fetched_alert_pending(raw_alert):
            still_pending.append(incident)
        else:
            ready.append({**incident, "rawJSON": json.dumps(raw_alert)})
    return ready, still_pending


""" COMMAND FUNCTIONS """


def fetch_incidents(
    client: Client,
    max_results: int | None,
    last_run: dict[str, Any],
    first_fetch_time: int | None,
    alert_status: str | None,
    alert_urgency: str | None,
    alert_type: str | None,
    fetch_mode: str | None,
    mirror_direction: str | None,
    fetch_with_assets: bool | None,
    fetch_with_kill_chain: bool | None,
    sol_results_limit: int = DEFAULT_SOL_RESULTS_LIMIT,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """
    This function retrieves new alerts every interval (default is 1 minute).
    It has to implement the logic of making sure that incidents are fetched only onces and no incidents are missed.
    By default it's invoked by XSOAR every minute. It will use last_run to save the timestamp of the last incident it
    processed. If last_run is not provided, it should use the integration parameter first_fetch_time to determine when
    to start fetching the first time.

    Args:
        client (Client): Sekoia XDR client to use.
        max_results (int): Maximum numbers of incidents per fetch.
        last_run (dict): The latest alert created time (``last_fetch``), the alert IDs processed at that time
            (``processed_ids``) and the incidents still pending their events or SOL results (``fetch_cache``).
        first_fetch_time(int): If last_run is None (first time we are fetching), it contains the timestamp in
            milliseconds on when to start fetching incidents.
        alert_status (str): status of the alert to search for.
        alert_urgency (str): alert urgency range to search for. Format: "MIN_urgency,MAX_urgency". i.e: 80,100.
        alert_type (str): type of alerts to search for.
        fetch_mode (str): If the alert will be fetched with or without the events.
        mirror_direction (str): The direction of the mirroring can be set to None or to Incoming.
        fetch_with_assets (bool): If the alert will include the assets information on the fetching.
        fetch_with_kill_chain (bool): If the alert will include the kill chain information on the fetching.
        sol_results_limit (int): Maximum number of SOL result rows added to the alerts raised by a SOL rule.
    Returns:
        dict: Next run dictionary (same keys as ``last_run``) that will be used in ``last_run`` on the next fetch.
        list: List of incidents that will be created in XSOAR.
    """
    # Incidents pending their events search are kept in last_run, which only fetch-incidents writes and which
    # XSOAR persists together with the returned incidents. Storing them in the integration context (shared with
    # the mirroring commands) let concurrent executions overwrite them after the cursor had moved past them.
    # If this fetch fails, last_run is not saved, so the pending incidents are retried on the next fetch.
    pending_incidents, has_legacy_cache = get_pending_fetch_incidents(last_run)
    incidents, not_finished_incidents = process_pending_fetch_incidents(client, pending_incidents, sol_results_limit)

    # Get the last fetch time and processed alert IDs from last_run
    last_fetch = last_run.get("last_fetch")
    processed_alert_ids: list[str] = cast(list[str], last_run.get("processed_ids", []))

    # The case where no last_fetch or first_fetch_time are present.
    if last_fetch is None and first_fetch_time is None:
        raise DemistoException(
            "Failure to fetch incidents. Can't find neither \
            last_fetch and first_fetch_time"
        )
    # Handle first fetch time
    elif last_fetch is None:
        # if missing, use what provided via first_fetch_time
        last_fetch = first_fetch_time
    else:
        # otherwise use the stored last fetch
        last_fetch = cast(int, last_fetch)

    # Convert time from epoch to ISO8601 in the correct format and add the ,now also
    alerts_created_at = f"{time_converter(str(last_fetch))},now"

    # for type checking, making sure that latest_created_time is int
    latest_created_time = cast(int, last_fetch)

    # Track IDs of alerts with the latest timestamp for next run
    # Carry forward previously processed IDs to prevent re-processing when no new alerts arrive
    current_processed_ids: list[str] = list(processed_alert_ids)

    # Increase the API limit to account for already-processed alerts at the boundary timestamp.
    # Without this, when all returned alerts are already processed, the fetch gets stuck
    # because there's no room in the API response for newer alerts.
    num_processed = len(processed_alert_ids)
    fetch_limit = max_results + num_processed if max_results else max_results

    alerts = fetch_alerts_asc_mode(
        client,
        alert_status,
        alert_urgency,
        alert_type,
        fetch_limit,
        alerts_created_at,
        None,
        "created_at",
    )

    # Initiate an empty list to store cached incidents
    cached_incidents: list[dict[str, Any]] = []

    for alert in alerts:
        # If no created_time set is as epoch (0). We use time in ms so we must
        # convert it from the Sekoia XDR API response
        alert_created_time = int(alert.get("created_at", "0"))
        alert_created_time_ms = alert_created_time * 1000
        alert_id = alert.get("short_id")

        # Skip alerts without a valid ID
        if not alert_id:
            demisto.debug(f"Skipping alert without short_id: {alert}")
            continue

        # Skip if this alert was already processed (same timestamp as last_fetch and in processed list)
        if alert_created_time == last_fetch and alert_id in processed_alert_ids:
            demisto.debug(f"Skipping already processed alert {alert_id} with timestamp {alert_created_time}")
            continue

        # to prevent duplicates, we are only adding incidents with creation_time > last fetched incident
        if last_fetch and alert_created_time < last_fetch:
            continue

        # Stop processing if we've reached the max_results limit for new incidents
        if max_results and (len(incidents) + len(cached_incidents)) >= max_results:
            break

        # If no name is present it will throw an exception
        alert_name = alert["title"]
        urgency = alert["urgency"]

        # Add assets information to the alert, if fetch_with_assets is set to True
        if fetch_with_assets:
            asset_list = []
            for asset in alert["assets"]:
                try:
                    asset_info = client.get_asset(asset_uuid=asset)
                    asset_list.append(asset_info)
                except Exception as e:
                    demisto.debug(f"Error fetching asset {asset}: {e}")
                    continue
            alert["assets"] = asset_list

        # Add kill chain information to the alert, if fetch_with_kill_chain is set to True
        if fetch_with_kill_chain and alert["kill_chain_short_id"]:
            try:
                kill_chain = client.get_kill_chain(kill_chain_uuid=alert["kill_chain_short_id"])
                alert["kill_chain"] = kill_chain
            except Exception as e:
                demisto.debug(f"Error fetching kill chain information {kill_chain}: {e}")

        # Add events information to the alert, if fetch_mode is set to "Fetch With All Events"
        if fetch_mode == "Fetch With All Events":
            earliest_time = alert["first_seen_at"]
            # Upper bound: current time (or later if the alert timestamps are in the future), to capture
            # events indexed slightly after last_seen_at (results stay scoped via the alert_short_ids term).
            latest_time = get_events_latest_time(alert)
            term = f"alert_short_ids:{alert['short_id']}"

            try:
                alert, _ = handle_alert_events_query(client, alert, earliest_time, latest_time, term)
            except Exception as e:
                # Don't block the whole fetch: create the incident without its events
                demisto.error(f"Failed to query events for alert {alert_id}, creating the incident without events: {e}")
                demisto.debug(traceback.format_exc())

            if is_sol_alert(alert):
                add_sol_results_on_fetch(client, alert, sol_results_limit)

        # Start building the incident
        incident = {
            "name": alert_name,
            "occurred": timestamp_to_datestring(alert_created_time_ms),
            "severity": convert_to_demisto_severity(urgency.get("display", "Low")),
        }
        # If the integration parameter is set to mirror add the appropriate fields to the incident
        alert["mirror_instance"] = demisto.integrationInstance()
        alert["mirrorOut"] = str(mirror_direction) in [
            "Outgoing",
            "Incoming and Outgoing",
        ]
        incident["dbotMirrorDirection"] = MIRROR_DIRECTION.get(str(mirror_direction))
        incident["dbotMirrorId"] = alert["short_id"]

        # Add the alert to the incident only if events and SOL results are ready (or not requested)
        if not is_fetched_alert_pending(alert):
            # Events are ready or not requested - create incident immediately
            incident["rawJSON"] = json.dumps(alert)
            incidents.append(incident)
        else:
            # Events or SOL results still pending - cache the incident for next fetch cycle
            # Keep rawJSON as dict (not dumped) for easier manipulation in cache
            incident["rawJSON"] = alert
            cached_incidents.append(incident)
            demisto.debug(f"Alert {alert_id} cached pending its events (search job {alert.get('job_uuid')}) or SOL results")

        # Update latest_created_time and track processed IDs
        # If timestamp is newer than last_fetch, reset the processed_ids list
        if alert_created_time > latest_created_time:
            latest_created_time = alert_created_time
            current_processed_ids = [alert_id]  # Reset for new timestamp
        elif alert_created_time == latest_created_time:
            # Same timestamp, add to list if not already there
            if alert_id not in current_processed_ids:
                current_processed_ids.append(alert_id)

    if has_legacy_cache:
        # The legacy cache was merged into the pending incidents saved in last_run below
        update_integration_context_key(FETCH_CACHE_KEY, lambda _: None)

    # Save the cursor, the processed IDs and the incidents still pending their events in last_run (persistent)
    next_run: dict[str, Any] = {
        "last_fetch": latest_created_time,
        "processed_ids": current_processed_ids,
        FETCH_CACHE_KEY: not_finished_incidents + cached_incidents,
    }
    return next_run, incidents


# =========== Mirroring Mechanism ===========


def get_remote_data_command(
    client: Client,
    args: dict,
    close_incident: bool,
    close_note: str,
    mirror_events: bool,
    mirror_kill_chain: bool,
    reopen_incident: bool,
    sol_results_limit: int = DEFAULT_SOL_RESULTS_LIMIT,
):
    """get-remote-data command: Returns an updated alert and error entry (if needed)

    Args:
        client (Client): Sekoia XDR client to use.
        args (dict): The command arguments
        close_incident (bool): Indicates whether to close the corresponding XSOAR incident if the alert
            has been closed on Sekoia's end.
        close_note (str): Indicates the notes to be including when the incident gets closed by mirroring.
        mirror_events (bool): If the events will be included in the mirroring of the alerts or not.
        mirror_kill_chain: If the kill chain information from the alerts will be mirrored.
        reopen_incident: Indicates whether to reopen the corresponding XSOAR incident if the alert
            has been reopened on Sekoia's end.
        sol_results_limit (int): Maximum number of SOL result rows mirrored for the alerts raised by a SOL rule.
    Returns:
        GetRemoteDataResponse: The Response containing the update alert to mirror and the entries
    """

    demisto.debug("#### Entering MIRRORING IN - get_remote_data_command ####")

    parsed_args = GetRemoteDataArgs(args)
    alert_id_args = parsed_args.remote_incident_id
    context_cache = get_integration_context()

    # Check if alert id is the same as the one in the context
    check_id: tuple[dict[str, Any], int] | None = check_id_in_context(alert_id_args, context_cache)

    if not check_id:
        entries = []  # List to store the entries

        # If the alert id is not in the context, we will get the alert from Sekoia
        alert = client.get_alert(alert_uuid=alert_id_args)
        alert_short_id, alert_status = alert["short_id"], alert["status"]["name"]
        last_update = arg_to_timestamp(arg=parsed_args.last_update, arg_name="lastUpdate", required=True)
        alert_last_update = arg_to_timestamp(arg=alert.get("updated_at"), arg_name="updated_at", required=False)

        demisto.debug(
            f"Alert {alert_short_id} with status {alert_status} : last_update is {last_update} , alert_last_update is {alert_last_update}"  # noqa: E501
        )

        # Add the kill chain information to the alert if mirror_kill_chain is set to True
        if mirror_kill_chain and alert["kill_chain_short_id"]:
            try:
                kill_chain = client.get_kill_chain(kill_chain_uuid=alert["kill_chain_short_id"])
                alert["kill_chain"] = kill_chain
            except Exception as e:
                demisto.debug(f"Error fetching kill_chain : {e}")

        # Add the events to the alert
        if mirror_events and alert["status"]["name"] not in ["Closed", "Rejected"]:
            earliest_time = alert["first_seen_at"]
            # Upper bound: current time (or later if the alert timestamps are in the future), to capture
            # events indexed slightly after last_seen_at (results stay scoped via the alert_short_ids term).
            latest_time = get_events_latest_time(alert)
            term = f"alert_short_ids:{alert['short_id']}"

            alert, _ = handle_alert_events_query(client, alert, earliest_time, latest_time, term)

        # This adds all the information from the XSOAR incident.
        demisto.debug(f"Alert {alert_short_id} with status {alert_status} have this info updated: {alert}")

        investigation = demisto.investigation()
        demisto.debug(f"The investigation information is {investigation}")

        incident_id = investigation["id"]
        incident_status = investigation["status"]

        demisto.debug(
            f"The XSOAR incident is {incident_id} with status {incident_status} is being mirrored with the alert {alert_short_id} that have the status {alert_status}."  # noqa: E501
        )

        # Close the XSOAR incident using mirroring
        if (close_incident) and (alert_status in ["Closed", "Rejected"]) and (investigation["status"] != 1):
            demisto.debug(
                f"Alert {alert_short_id} with status {alert_status} was closed or rejected in Sekoia, closing incident {incident_id} in XSOAR"  # noqa: E501
            )
            entries = [
                {
                    "Type": EntryType.NOTE,
                    "Contents": {
                        "dbotIncidentClose": True,
                        "closeReason": f"{alert_status} - Mirror",
                        "closeNotes": close_note,
                    },
                    "ContentsFormat": EntryFormat.JSON,
                }
            ]

        # Reopen the XSOAR incident using mirroring
        if (reopen_incident) and (alert_status not in ["Closed", "Rejected"]) and (investigation["status"] == 1):
            demisto.debug(
                f"Alert {alert_short_id} with status {alert_status} was reopened in Sekoia, "
                f"reopening incident {incident_id} in XSOAR"
            )
            entries = [
                {
                    "Type": EntryType.NOTE,
                    "Contents": {"dbotIncidentReopen": True},
                    "ContentsFormat": EntryFormat.JSON,
                }
            ]

        if not alert.get("job_uuid"):
            # If the job uuid is not present, we will return the alert and the entries
            if mirror_events and is_sol_alert(alert) and alert_status not in ["Closed", "Rejected"]:
                add_sol_results_on_mirroring(client, alert, sol_results_limit)
            demisto.debug("#### Leaving MIRRORING IN - get_remote_data_command ####")
            return GetRemoteDataResponse(mirrored_object=alert, entries=entries)
        else:
            # Events still pending: cache the alert until its events search job is done
            upsert_mirroring_cache({"alert": alert, "entries": entries})
            return None
    else:
        # If the alert id is in the context, we will get the alert from the context
        alert_object, _ = check_id
        cached_alert = alert_object["alert"]
        try:
            if not is_events_job_done(client, cached_alert["job_uuid"]):
                return None

            events = client.retrieve_events(event_search_job_uuid=cached_alert["job_uuid"])
            cached_alert["events"] = undot(json_data=events)
        except Exception as e:
            # Case where the job is not valid anymore (e.g. HTTP 410 Gone or canceled)
            demisto.debug(f"Error fetching incident {cached_alert.get('short_id')}: {e}")
            if not recreate_events_job(client, cached_alert):
                # Persist the recreated job (or attempts count) of this alert only
                upsert_mirroring_cache(alert_object)
                return None

        cached_alert.pop("job_uuid", None)
        cached_alert.pop("events_job_attempts", None)
        if mirror_events and is_sol_alert(cached_alert):
            add_sol_results_on_mirroring(client, cached_alert, sol_results_limit)
        remove_from_mirroring_cache(cached_alert["short_id"])

        return GetRemoteDataResponse(mirrored_object=cached_alert, entries=alert_object["entries"])


def get_modified_remote_data_command(client: Client, args):
    """Gets the list of all alert ids that have change since a given time

    Args:
        client (Client): Sekoia XDR client to use.
        args (dict): The command argument

    Returns:
        GetModifiedRemoteDataResponse: The response containing the list of ids of notables changed
    """
    modified_alert_ids = []
    cached_context = get_integration_context()

    demisto.debug(f"Inside modified remote data This's context cache : {cached_context}")
    # Start by cached context
    # Check if the context is not empty and contains the mirroring cache
    # If it's not empty, we will add the alert ids to the list
    if cached_context:
        mirroring_context = cached_context.get(MIRRORING_CACHE_KEY)
        if mirroring_context:
            for alert_object in mirroring_context:
                modified_alert_ids.append(alert_object.get("alert", {}).get("short_id"))

    # Continue with normal way to get the modified alerts
    remote_args = GetModifiedRemoteDataArgs(args)
    last_update = remote_args.last_update
    last_update_utc = dateparser.parse(last_update, settings={"TIMEZONE": "UTC"})  # Converts to a UTC timestamp
    formatted_last_update = last_update_utc.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")  # type: ignore
    converted_time = time_converter(formatted_last_update)
    last_update_time = f"{converted_time},now"

    raw_alerts = fetch_alerts_asc_mode(client, None, None, None, 100, None, last_update_time, "updated_at")

    # Append the modified alert ids to the list
    # We can have alerts in this list that are already in the cache
    modified_alert_ids += [item["short_id"] for item in raw_alerts]

    return GetModifiedRemoteDataResponse(modified_incident_ids=modified_alert_ids)


def update_remote_system_command(client: Client, args):
    pass


def get_mapping_fields_command() -> GetMappingFieldsResponse:
    """
     this command pulls the remote schema for the different incident types, and their associated incident fields,
     from the remote system.
    :return: A list of keys you want to map
    """
    sekoia_incident_type_scheme = SchemeTypeMapping(type_name=INCIDENT_TYPE_NAME)
    for argument, description in SEKOIA_INCIDENT_FIELDS.items():
        sekoia_incident_type_scheme.add_field(name=argument, description=description)

    mapping_response = GetMappingFieldsResponse()
    mapping_response.add_scheme_type(sekoia_incident_type_scheme)

    return mapping_response


# =========== Mirroring Mechanism ===========


def list_alerts_command(client: Client, args: dict[str, Any]) -> CommandResults:
    alerts = client.list_alerts(
        alerts_limit=args.get("limit"),
        alerts_status=args.get("status"),
        alerts_created_at=args.get("created_at"),
        alerts_updated_at=args.get("updated_at"),
        alerts_urgency=args.get("urgency"),
        alerts_type=args.get("alerts_type"),
        sort_by=args.get("sort_by"),
    )

    header = ["title", "uuid", "short_id", "community_uuid"]
    command_output = filter_list_by_keys(alerts["items"], header)
    readable_output = tableToMarkdown("Alerts :", command_output, headers=header)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.ListAlerts",
        outputs_key_field="short_id",
        outputs=alerts["items"],
    )


def get_alert_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    alert_uuid = args["id"]

    alert = client.get_alert(alert_uuid=alert_uuid)
    header = [
        "alert_type",
        "short_id",
        "created_by_type",
        "kill_chain_short_id",
        "details",
        "rule",
    ]
    command_output = filter_dict_by_keys(alert, header)
    readable_output = tableToMarkdown(f"Alert {alert_uuid}:", command_output, headers=header)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.Alert",
        outputs_key_field="uuid",
        outputs=alert,
    )


def query_events_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    earliest_time = args["earliest_time"]
    latest_time = args["lastest_time"]
    term = args["query"]
    max_last_events = args.get("max_last_events")

    jobQuery = client.query_events(
        events_earliest_time=earliest_time,
        events_latest_time=latest_time,
        events_term=term,
        max_last_events=max_last_events,
    )
    readable_output = tableToMarkdown(f"Event search created using the term {term}:", jobQuery)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.Events",
        outputs_key_field="uuid",
        outputs=jobQuery,
    )


def query_events_status_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    search_job_uuid = args["uuid"]

    status = client.query_events_status(event_search_job_uuid=search_job_uuid)
    readable_output = tableToMarkdown(f"Status of the job {search_job_uuid}:", status)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.Events",
        outputs_key_field="search_job_uuid",
        outputs=status,
    )


def retrieve_events_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    search_job_uuid = args["uuid"]

    events = client.retrieve_events(event_search_job_uuid=search_job_uuid)
    readable_output = tableToMarkdown(f"Events retrieved for the search {search_job_uuid}:", events)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.Events",
        outputs_key_field="search_job_uuid",
        outputs=events,
    )


@polling_function(name="sekoia-xdr-search-events", requires_polling_arg=False)
def search_events_command(args: dict[str, Any], client: Client) -> PollResult:
    """Parameters"""
    earliest_time = args["earliest_time"]
    latest_time = args["lastest_time"]
    term = args["query"]
    max_last_events = args.get("max_last_events")
    exclude_info_arg = args.get("exclude_info")
    exclude_info_param = demisto.params().get("exclude_info_events")
    replace_symbol = demisto.params().get("replace_dots_event")

    if not (search_job_uuid := args.get("job_uuid")):
        search = client.query_events(
            events_earliest_time=earliest_time,
            events_latest_time=latest_time,
            events_term=term,
            max_last_events=max_last_events,
        )
        search_job_uuid = search["uuid"]

    query_status = client.query_events_status(event_search_job_uuid=search_job_uuid)
    finished_status = query_status["status"] == 2

    if not finished_status:
        return PollResult(
            response=None,
            continue_to_poll=True,
            args_for_next_run=(args | {"job_uuid": search_job_uuid}),
            partial_result=CommandResults(readable_output=f"Query is still running. Current state: {query_status['status']}."),
        )

    events = client.retrieve_events(event_search_job_uuid=search_job_uuid)
    total = max_last_events or events["total"]

    if len(events["items"]) > 0:
        if exclude_info_arg:
            headers = exclude_info_events(event_info=events, exclude_info=exclude_info_arg)
            headers = [header.replace(".", replace_symbol) for header in headers]
            undot(json_data=events)
            readable_output = tableToMarkdown(
                f"{total} events out of {str(events['total'])} retrieved for the {term}",
                events["items"],
                headers=headers,
            )
        elif exclude_info_param:
            headers = exclude_info_events(event_info=events, exclude_info=",".join(exclude_info_param))
            headers = [header.replace(".", replace_symbol) for header in headers]
            undot(json_data=events)
            readable_output = tableToMarkdown(
                f"{total} events out of {events['total']} retrieved for the {term}",
                events["items"],
                headers=headers,
            )
        else:
            undot(json_data=events)
            headers = list(events["items"][0].keys())
            readable_output = tableToMarkdown(
                f"{total} events out of {events['total']} retrieved for the {term}",
                events["items"],
                headers=headers,
            )
    else:
        readable_output = tableToMarkdown(
            f"{total} events out of {events['total']} retrieved for the {term}",
            events["items"],
        )

    return PollResult(
        response=CommandResults(
            readable_output=readable_output,
            outputs_prefix="SekoiaXDR.Events.Results",
            outputs_key_field="search_job_uuid",
            outputs=events["items"],
        ),
        continue_to_poll=False,
    )


def update_status_alert_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    alert_uuid, updated_status, comment = (
        args["id"],
        args["status"],
        args.get("comment"),
    )
    sekoia_transition = STATUS_TRANSITIONS.get(updated_status)
    readable_output = "Unknown alert"

    workflow = client.get_workflow_alert(alert_uuid=alert_uuid)

    for action in workflow["actions"]:
        if action["name"] == sekoia_transition:
            update = client.update_status_alert(alert_uuid=alert_uuid, action_uuid=action["id"], comment=comment)
            if update or update == {}:
                readable_output = f"### Alert {alert_uuid} updated to status: {updated_status}"
            else:
                raise DemistoException(
                    "Failure to update the status of the alert. \
                    Run the command !sekoia-xdr-get-workflow-alert to see the possible\
                    transitions and review the code."
                )

    return CommandResults(readable_output=readable_output, outputs=update)


def post_comment_alert_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    alert_uuid, comment, author = (
        args["id"],
        args["comment"],
        args.get("author"),
    )

    response = client.post_comment_alert(alert_uuid=alert_uuid, content=comment, author=author)
    response["date"] = timezone_format(response["date"])

    readable_output = tableToMarkdown(f"Alert {alert_uuid} updated with the comment: \n {comment}:", response)

    return CommandResults(readable_output=readable_output, outputs=response)


def get_comments_alert_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    alert_uuid = args["id"]

    response = client.get_comments_alert(alert_uuid=alert_uuid)

    for item in response["items"]:
        # Add author of the comment
        if item["author"].startswith("user"):
            item["user"] = f"User with id {item['created_by']}"
        elif item["author"].startswith("apikey"):
            item["user"] = "Commented via API"
        elif item["author"].startswith("application"):
            item["user"] = "Sekoia.io"
        else:
            item["user"] = item["author"]
        # Add formatted date of the comment
        item["date"] = timezone_format(item["date"])

    readable_output = tableToMarkdown(f"Alert {alert_uuid} have the following comments:", response["items"])

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.Comments",
        outputs_key_field="alert_uuid",
        outputs=response["items"],
    )


def get_workflow_alert_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    alert_uuid = args["id"]

    response = client.get_workflow_alert(alert_uuid=alert_uuid)
    readable_output = tableToMarkdown(
        f"Alert {alert_uuid} have the following available status transitions:",
        response["actions"],
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.StatusTransitions",
        outputs_key_field="alert_uuid",
        outputs=response["actions"],
    )


def get_cases_alert_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    alert_uuid, case_id = args["alert_id"], args.get("case_id")

    response = client.get_cases_alert(alert_uuid=alert_uuid, case_id=case_id)
    header = [
        "title",
        "description",
        "priority",
        "short_id",
        "status",
        "community_uuid",
    ]
    command_output = filter_list_by_keys(response["items"], header)
    readable_output = tableToMarkdown(f"Alert {alert_uuid} have the following cases:", command_output, headers=header)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.Cases",
        outputs_key_field="alert_uuid",
        outputs=response["items"],
    )


def get_asset_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    asset_uuid = args["asset_uuid"]

    asset = client.get_asset(asset_uuid=asset_uuid)
    header = ["name", "uuid", "description"]
    command_output = filter_dict_by_keys(asset, header)
    readable_output = tableToMarkdown(
        f"Asset {asset_uuid} have the following information:",
        command_output,
        headers=header,
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.Asset",
        outputs_key_field="uuid",
        outputs=asset,
    )


def list_asset_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    limit, assets_type = args.get("limit"), args.get("assets_type")

    assets = client.list_asset(limit=limit, assets_type=assets_type)
    header = ["name", "uuid", "description"]
    command_output = filter_list_by_keys(assets["items"], header)
    readable_output = tableToMarkdown(f"List of {assets['total']} assets found:", command_output, headers=header)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.Assets",
        outputs_key_field="asset_uuid",
        outputs=assets["items"],
    )


def get_user_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    user_uuid = args["user_uuid"]

    user = client.get_user(user_uuid=user_uuid)
    readable_output = tableToMarkdown(f"User {user_uuid} have the following information:", user)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.User",
        outputs_key_field="user_uuid",
        outputs=user,
    )


def add_attributes_asset_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    asset_uuid, name, value = (
        args["asset_uuid"],
        args["name"],
        args["value"],
    )

    asset_attributes = client.add_attributes_asset(asset_uuid=asset_uuid, name=name, value=value)
    readable_output = tableToMarkdown(f"Asset {asset_uuid} was updated with new attributes:", asset_attributes)

    return CommandResults(
        readable_output=readable_output,
        outputs_key_field="asset_uuid",
        outputs=asset_attributes,
    )


def add_keys_asset_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    asset_uuid, name, value = (
        args["asset_uuid"],
        args["name"],
        args["value"],
    )

    asset_keys = client.add_keys_asset(asset_uuid=asset_uuid, name=name, value=value)
    readable_output = tableToMarkdown(f"Asset {asset_uuid} was updated with new keys:", asset_keys)

    return CommandResults(
        readable_output=readable_output,
        outputs_key_field="asset_uuid",
        outputs=asset_keys,
    )


def remove_attribute_asset_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    asset_uuid, attribute_uuid = args["asset_uuid"], args["attribute_uuid"]

    client.remove_attribute_asset(asset_uuid=asset_uuid, attribute_uuid=attribute_uuid)
    readable_output = f"Asset {asset_uuid} had the following attribute removed:\n{attribute_uuid}"

    return CommandResults(readable_output=readable_output)


def remove_key_asset_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    asset_uuid, key_uuid = args["asset_uuid"], args["key_uuid"]

    client.remove_key_asset(asset_uuid=asset_uuid, key_uuid=key_uuid)
    readable_output = f"Asset {asset_uuid} had the following key removed:\n{key_uuid}"

    return CommandResults(readable_output=readable_output)


def get_asset_v2_command(client: Client, args: dict[str, Any]) -> CommandResults:
    asset_uuid = args["asset_uuid"]
    asset = client.get_asset_v2(asset_uuid=asset_uuid)

    return CommandResults(
        readable_output=tableToMarkdown(
            f"Asset {asset_uuid} have the following information:",
            asset,
            headers=["name", "uuid", "type", "criticality", "description", "atoms", "props"],
        ),
        outputs_prefix="SekoiaXDR.AssetV2",
        outputs_key_field="uuid",
        outputs=asset,
    )


def list_assets_v2_command(client: Client, args: dict[str, Any]) -> CommandResults:
    limit = arg_to_number(args.get("limit"), arg_name="limit")
    limit = DEFAULT_ASSETS_LIMIT if limit is None else limit
    if limit < 1:
        raise DemistoException("limit should be greater than 0")
    asset_type = ",".join(ASSET_TYPES_V1_TO_V2.get(name, name) for name in argToList(args.get("type")))

    assets: list[dict[str, Any]] = []
    total = 0
    while len(assets) < limit:
        page_size = min(limit - len(assets), MAX_ASSETS_PAGE_SIZE)
        response = client.list_assets_v2(limit=page_size, offset=len(assets), asset_type=asset_type, search=args.get("search"))
        items = response.get("items") or []
        assets.extend(items)
        total = response.get("total") or len(assets)
        if len(items) < page_size:
            break

    return CommandResults(
        readable_output=tableToMarkdown(
            f"{len(assets)} of {total} assets found:", assets, headers=["name", "uuid", "type", "criticality", "description"]
        ),
        outputs_prefix="SekoiaXDR.AssetV2",
        outputs_key_field="uuid",
        outputs=assets,
    )


def add_attributes_asset_v2_command(client: Client, args: dict[str, Any]) -> CommandResults:
    asset_uuid, name, value = args["asset_uuid"], args["name"], args["value"]
    client.set_asset_attribute_v2(asset_uuid=asset_uuid, name=name, value=value)
    return CommandResults(readable_output=f"The attribute {name} of the asset {asset_uuid} was set to: {value}")


def remove_attribute_asset_v2_command(client: Client, args: dict[str, Any]) -> CommandResults:
    asset_uuid, name = args["asset_uuid"], args["name"]
    if client.remove_asset_attribute_v2(asset_uuid=asset_uuid, name=name):
        return CommandResults(readable_output=f"The attribute {name} was removed from the asset {asset_uuid}.")
    return CommandResults(readable_output=f"The asset {asset_uuid} has no attribute {name}, nothing was removed.")


def add_keys_asset_v2_command(client: Client, args: dict[str, Any]) -> CommandResults:
    asset_uuid, value = args["asset_uuid"], args["value"]
    name = ASSET_KEYS_V1_TO_V2.get(args["name"], args["name"])
    if client.attach_asset_key_v2(asset_uuid=asset_uuid, name=name, value=value):
        return CommandResults(readable_output=f"The key {name} with the value {value} was added to the asset {asset_uuid}.")
    return CommandResults(readable_output=f"The asset {asset_uuid} already has the key {name} with the value {value}.")


def remove_key_asset_v2_command(client: Client, args: dict[str, Any]) -> CommandResults:
    asset_uuid, value = args["asset_uuid"], args["value"]
    name = ASSET_KEYS_V1_TO_V2.get(args["name"], args["name"])
    if client.detach_asset_key_v2(asset_uuid=asset_uuid, name=name, value=value):
        return CommandResults(readable_output=f"The key {name} with the value {value} was removed from the asset {asset_uuid}.")
    return CommandResults(
        readable_output=f"The asset {asset_uuid} has no key {name} with the value {value}, nothing was removed."
    )


def get_kill_chain_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    kill_chain_uuid = args["kill_chain_uuid"]

    kill_chain = client.get_kill_chain(kill_chain_uuid=kill_chain_uuid)
    readable_output = tableToMarkdown(f"Kill chain {kill_chain_uuid} have the following information:", kill_chain)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.KillChain",
        outputs_key_field="uuid",
        outputs=kill_chain,
    )


def http_request_command(client: Client, args: dict[str, Any]) -> CommandResults:
    """Parameters"""
    method = args["method"]
    url_suffix = args.get("url_suffix") or args.get("url_sufix")

    if not url_suffix:
        raise DemistoException("Either 'url_suffix' or 'url_sufix' parameter must be provided")

    params = args.get("parameters", {})
    data_arg = args.get("data", "")

    # Parse data if provided
    data = None
    if data_arg:
        try:
            data = json.loads(data_arg.replace("'", '"'))
        except json.JSONDecodeError as e:
            raise DemistoException(f"Data argument is not a valid JSON: {e}")

    # Make HTTP request with client
    http_response = client.http_request(method=method, params=params, url_suffix=url_suffix, data=data)

    # Extract response items if available
    response = http_response.get("items", http_response) if isinstance(http_response, dict) else http_response

    # Build output text based on what parameters were provided
    output_parts = [f"### HTTP {method} request to {url_suffix}"]
    if params:
        output_parts.append(f"with params {params}")
    if data:
        output_parts.append(f"with data {data}")
    output_parts.append("returned:")
    output_text = " ".join(output_parts)

    readable_output = tableToMarkdown(output_text, response)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.http_request",
        outputs_key_field="uuid",
        outputs=response,
    )


def trigger_query_execution_command(client: Client, args: dict[str, Any]) -> CommandResults:
    parent_uuid, parent_slug, parent_type = args.get("parent_uuid"), args.get("parent_slug"), args.get("parent_type")
    community_uuid, query_uuid = args.get("community_uuid"), args.get("query_uuid")

    try:
        query_definition = json.loads(args["query_definition"])

    except json.JSONDecodeError as e:
        raise DemistoException(f"query_definition argument is not a valid JSON: {e}")

    try:
        query_parameters = json.loads(args["query_parameters"]) if "query_parameters" in args else None

    except json.JSONDecodeError as e:
        raise DemistoException(f"query_parameters argument is not a valid JSON: {e}")

    result = client.trigger_query_execution(
        query_uuid=query_uuid,
        parent_uuid=parent_uuid,
        parent_slug=parent_slug,
        parent_type=parent_type,
        community_uuid=community_uuid,
        query_definition=query_definition,
        query_parameters=query_parameters,
    )

    readable_output = tableToMarkdown("Triggered query execution:", result)

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.QueryRun",
        outputs_key_field="uuid",
        outputs=result,
    )


def get_query_run_command(client: Client, args: dict[str, Any]) -> CommandResults:
    query_run_uuid = args["query_run_uuid"]
    status = client.get_query_run_by_uuid(query_run_uuid=query_run_uuid)

    readable_output = tableToMarkdown(
        f"Status of the query run {query_run_uuid}:",
        status,
        headers=[
            "community_uuid",
            "created_at",
            "created_by",
            "created_by_type",
            "duration",
            "error",
            "parent_slug",
            "parent_type",
            "parent_uuid",
            "status",
            "total",
        ],
    )

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.QueryRun",
        outputs_key_field="uuid",
        outputs=status,
    )


def download_query_result_command(client: Client, args: dict[str, Any]) -> dict[str, Any]:
    query_run_uuid = args["query_run_uuid"]
    result_format = args["result_format"]

    if result_format not in ("jsonl", "csv"):
        raise DemistoException("result_format should be either 'jsonl' or 'csv'")

    filename = "result.csv" if result_format == "csv" else "result.jsonl"
    result = client.download_query_result(query_run_uuid=query_run_uuid, result_format=result_format)

    return fileResult(
        filename=filename,
        data=result.content,
    )


def get_alert_sol_results_command(client: Client, args: dict[str, Any]) -> CommandResults:
    alert_short_id = args["id"]
    limit = arg_to_number(args.get("limit"), arg_name="limit")
    offset = arg_to_number(args.get("offset"), arg_name="offset") or 0
    limit = DEFAULT_SOL_RESULTS_LIMIT if limit is None else limit
    if not 1 <= limit <= MAX_SOL_RESULTS_LIMIT:
        raise DemistoException(f"limit should be between 1 and {MAX_SOL_RESULTS_LIMIT}")
    if offset < 0:
        raise DemistoException("offset should be greater than or equal to 0")

    results = undot(json_data=client.get_alert_sol_results(alert_short_id=alert_short_id, limit=limit, offset=offset))
    items = results["items"]
    if items:
        title = f"SOL results of alert {alert_short_id} (rows {offset + 1} to {offset + len(items)} of {results['total']}):"
        readable_output = tableToMarkdown(title, items)
    elif results.get("all_results_deleted"):
        readable_output = f"The SOL results of alert {alert_short_id} have expired and are no longer available."
    elif results["total"]:
        readable_output = f"No more SOL results for alert {alert_short_id} ({results['total']} rows in total)."
    else:
        readable_output = f"No SOL results for alert {alert_short_id}. Only alerts raised by a SOL rule have some."

    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="SekoiaXDR.SOLResults",
        outputs_key_field="alert_short_id",
        outputs={"alert_short_id": alert_short_id, **results},
    )


@polling_function(name="sekoia-xdr-run-query", requires_polling_arg=False)
def run_query_command(args: dict[str, Any], client: Client) -> PollResult:
    parent_uuid, parent_slug, parent_type = args.get("parent_uuid"), args.get("parent_slug"), args.get("parent_type")
    community_uuid, query_uuid = args.get("community_uuid"), args.get("query_uuid")

    result_format = args["result_format"]
    if result_format not in ("jsonl", "csv"):
        raise DemistoException("result_format should be either 'jsonl' or 'csv'")

    if not (query_run_uuid := args.get("query_run_uuid")):
        try:
            query_definition = json.loads(args["query_definition"])

        except json.JSONDecodeError as e:
            raise DemistoException(f"query_definition argument is not a valid JSON: {e}")

        try:
            query_parameters = json.loads(args["query_parameters"]) if "query_parameters" in args else None

        except json.JSONDecodeError as e:
            raise DemistoException(f"query_parameters argument is not a valid JSON: {e}")

        query_run_result = client.trigger_query_execution(
            query_uuid=query_uuid,
            parent_uuid=parent_uuid,
            parent_slug=parent_slug,
            parent_type=parent_type,
            community_uuid=community_uuid,
            query_definition=query_definition,
            query_parameters=query_parameters,
        )
        query_run_uuid = query_run_result["uuid"]

    query_run = client.get_query_run_by_uuid(query_run_uuid=query_run_uuid)
    query_run_status = query_run["status"]

    finished_status = query_run_status == "finished"
    if query_run_status == "error":
        return_error(f"The query run {query_run_uuid} failed with error.")

    elif not finished_status:
        return PollResult(
            response=None,
            continue_to_poll=True,
            args_for_next_run=(args | {"query_run_uuid": query_run_uuid}),
            partial_result=CommandResults(readable_output=f"Query is still running. Current state: {query_run_status}."),
        )

    filename = "result.csv" if result_format == "csv" else "result.jsonl"
    download_result = client.download_query_result(query_run_uuid=query_run_uuid, result_format=result_format)

    return PollResult(
        response=fileResult(
            filename=filename,
            data=download_result.content,
        ),
        continue_to_poll=False,
    )


def test_module(client: Client) -> str:
    """
    Tests API connectivity and authentication'
    When 'ok' is returned it indicates the integration works like it is supposed to and connection to the service is successful.
    Raises exceptions if something goes wrong.

    Args:
        client (Client): Sekoia XDR client to use.

    Returns:
        str: 'ok' if test passed, anything else will raise an exception and will fail the test.
    """
    # Check a JWT token's validity
    # https://docs.sekoia.io/develop/rest_api/identity_and_authentication/#tag/User-Authentication/operation/get_validate_resource

    try:
        client.get_validate_resource()
    except DemistoException as e:
        doc = """Please visit the API Key documentation for more information:
         https://docs.sekoia.io/getting_started/generate_api_keys/"""

        if "T300" in str(e):
            return f"Authorization Error: The token is invalid. {doc}"
        elif "T301" in str(e):
            return f"Authorization Error: The token has expired. {doc}"
        elif "T302" in str(e):
            return f"Authorization Error: The token has been revoked. {doc}"
        else:
            raise e
    return "ok"


def main() -> None:
    """
    main function, parses params and runs command functions
    """

    params, args, command = demisto.params(), demisto.args(), demisto.command()

    # get the service API url and api key
    api_key = params.get("credentials", {}).get("password")
    base_url = params.get("url")

    # if your Client class inherits from BaseClient, SSL verification is
    # handled out of the box by it, just pass ``verify_certificate`` and ``proxy`` to
    # the Client constructor
    verify_certificate = not params.get("insecure", False)
    proxy = params.get("proxy", False)

    # How much time before the first fetch to retrieve incidents
    first_fetch_time = arg_to_datetime(
        arg=params["first_fetch"],
        arg_name="First fetch time",
        required=True,
    )
    first_fetch_timestamp = int(first_fetch_time.timestamp()) if first_fetch_time else None

    demisto.debug(f"Command being called is {command}")
    try:
        sol_results_limit = get_sol_results_limit(params.get("sol_results_limit"))
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        client = Client(base_url=base_url, verify=verify_certificate, headers=headers, proxy=proxy)

        if command == "test-module":
            # This is the call made when pressing the integration Test button.
            result = test_module(client)
            return_results(result)

        elif command == "fetch-incidents":
            # Set and define the fetch incidents command to run after activated via integration settings.
            alerts_status = ",".join(params.get("alerts_status", ""))
            alerts_type = ",".join(params.get("alerts_type", ""))
            alerts_urgency = params.get("alerts_urgency", None)
            fetch_mode = params.get("fetch_mode")
            fetch_with_assets = params.get("fetch_with_assets")
            fetch_with_kill_chain = params.get("fetch_with_kill_chain")
            mirror_direction = params.get("mirror_direction", "None")

            # Convert the argument to an int using helper function or set to MAX_INCIDENTS_TO_FETCH
            max_results = arg_to_number(params["max_fetch"])
            last_run: dict[str, Any] = demisto.getLastRun()  # getLastRun() gets the last run dict

            next_run, incidents = fetch_incidents(
                client=client,
                max_results=max_results,
                last_run=last_run,
                first_fetch_time=first_fetch_timestamp,
                alert_status=alerts_status,
                alert_urgency=alerts_urgency,
                alert_type=alerts_type,
                fetch_mode=fetch_mode,
                mirror_direction=mirror_direction,
                fetch_with_assets=fetch_with_assets,
                fetch_with_kill_chain=fetch_with_kill_chain,
                sol_results_limit=sol_results_limit,
            )

            # saves next_run for the time fetch-incidents is invoked
            demisto.setLastRun(next_run)
            # fetch-incidents calls ``demisto.incidents()`` to provide the list of incidents to create
            demisto.incidents(incidents)

        elif command == "sekoia-xdr-list-alerts":
            return_results(list_alerts_command(client, args))
        elif command == "sekoia-xdr-get-alert":
            return_results(get_alert_command(client, args))
        elif command == "sekoia-xdr-events-execute-query":
            return_results(query_events_command(client, args))
        elif command == "sekoia-xdr-events-status-query":
            return_results(query_events_status_command(client, args))
        elif command == "sekoia-xdr-events-results-query":
            return_results(retrieve_events_command(client, args))
        elif command == "sekoia-xdr-search-events":
            return_results(search_events_command(args, client))
        elif command == "sekoia-xdr-update-status-alert":
            return_results(update_status_alert_command(client, args))
        elif command == "sekoia-xdr-post-comment-alert":
            return_results(post_comment_alert_command(client, args))
        elif command == "sekoia-xdr-get-comments":
            return_results(get_comments_alert_command(client, args))
        elif command == "sekoia-xdr-get-workflow-alert":
            return_results(get_workflow_alert_command(client, args))
        elif command == "sekoia-xdr-get-cases-alert":
            return_results(get_cases_alert_command(client, args))
        elif command == "sekoia-xdr-get-asset":
            return_results(get_asset_command(client, args))
        elif command == "sekoia-xdr-list-assets":
            return_results(list_asset_command(client, args))
        elif command == "sekoia-xdr-get-user":
            return_results(get_user_command(client, args))
        elif command == "sekoia-xdr-add-attributes-asset":
            return_results(add_attributes_asset_command(client, args))
        elif command == "sekoia-xdr-add-keys-asset":
            return_results(add_keys_asset_command(client, args))
        elif command == "sekoia-xdr-remove-attribute-asset":
            return_results(remove_attribute_asset_command(client, args))
        elif command == "sekoia-xdr-remove-key-asset":
            return_results(remove_key_asset_command(client, args))
        elif command == "sekoia-xdr-get-kill-chain":
            return_results(get_kill_chain_command(client, args))
        elif command == "sekoia-xdr-http-request":
            return_results(http_request_command(client, args))
        elif command == "sekoia-xdr-execute-query":
            return_results(trigger_query_execution_command(client, args))
        elif command == "sekoia-xdr-get-query-run":
            return_results(get_query_run_command(client, args))
        elif command == "sekoia-xdr-download-query-result":
            return_results(download_query_result_command(client, args))
        elif command == "sekoia-xdr-run-query":
            return_results(run_query_command(args, client))
        elif command == "sekoia-xdr-get-alert-sol-results":
            return_results(get_alert_sol_results_command(client, args))
        elif command == "sekoia-xdr-get-asset-v2":
            return_results(get_asset_v2_command(client, args))
        elif command == "sekoia-xdr-list-assets-v2":
            return_results(list_assets_v2_command(client, args))
        elif command == "sekoia-xdr-add-attributes-asset-v2":
            return_results(add_attributes_asset_v2_command(client, args))
        elif command == "sekoia-xdr-remove-attribute-asset-v2":
            return_results(remove_attribute_asset_v2_command(client, args))
        elif command == "sekoia-xdr-add-keys-asset-v2":
            return_results(add_keys_asset_v2_command(client, args))
        elif command == "sekoia-xdr-remove-key-asset-v2":
            return_results(remove_key_asset_v2_command(client, args))
        elif command == "get-remote-data":
            return_results(
                get_remote_data_command(
                    client,
                    args,
                    close_incident=demisto.params().get("close_incident"),  # type: ignore
                    close_note=demisto.params().get("close_notes", "Closed by Sekoia."),  # type: ignore
                    mirror_events=demisto.params().get("mirror_events"),  # type: ignore
                    mirror_kill_chain=demisto.params().get("mirror_kill_chain"),  # type: ignore
                    reopen_incident=demisto.params().get("reopen_incident"),  # type: ignore
                    sol_results_limit=sol_results_limit,
                )
            )
        elif command == "get-modified-remote-data":
            return_results(get_modified_remote_data_command(client, args))
        elif command == "get-mapping-fields":
            return_results(get_mapping_fields_command())
        else:
            raise NotImplementedError(f"Command {command} is not implemented")

    # Log exceptions and return errors
    except Exception as e:
        return_error(f"Failed to execute {command} command.\nError:\n{str(e)}")


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
