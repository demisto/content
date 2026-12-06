import demistomock as demisto  # noqa: F401
from CommonServerPython import *
from ContentClientApiModule import *

""" IMPORTS """
import base64
import email
import hashlib
import json
from collections.abc import Callable
from enum import Enum, IntEnum
from threading import Timer
from typing import Any
import traceback
import urllib.parse

import requests
import asyncio
import contextlib
import ctypes
import gc
import aiohttp
import gzip

# Disable insecure warnings
import urllib3
from gql import Client, gql
from gql.transport.requests import RequestsHTTPTransport

urllib3.disable_warnings()
""" GLOBALS/PARAMS """
VENDOR = "CrowdStrike"
PRODUCT = "Falcon_Event"
CNAPP_PRODUCT = "Falcon_CNAPP"
SPOTLIGHT_VULN_PRODUCT = "Falcon_Spotlight_Vulnerabilities"
SPOTLIGHT_ASSETS_PRODUCT = "Falcon_Spotlight_Assets"
INTEGRATION_NAME = "CrowdStrike Falcon"

# Incidents Type names - use for debugging and context save.
IDP_DETECTION = "IDP detection"
MOBILE_DETECTION = "MOBILE detection"
ON_DEMAND_SCANS_DETECTION = "On-Demand Scans detection"
OFP_DETECTION = "OFP detection"
NGSIEM_DETECTION = "ngsiem_detection"
NGSIEM_INCIDENT = "ngsiem_incident"
NGSIEM_AUTOMATED_LEAD = "ngsiem_automated_lead"
NGSIEM_CASE = "ngsiem_case"
THIRD_PARTY_DETECTION = "thirdparty_detection"
IOA_DETECTION = "ioa_detection"
RECON_NOTIFICATION = "Recon notifications"

# Fetch type names as they appear in the .yml instance configurations
DETECTION_FETCH_TYPES = ["Detections", "Endpoint Detection"]
IDP_DETECTION_FETCH_TYPE = "IDP Detection"
MOBILE_DETECTION_FETCH_TYPE = "Mobile Detection"
ON_DEMAND_SCANS_DETECTION_TYPE = "On-Demand Scans Detection"
OFP_DETECTION_TYPE = "OFP Detection"
IOM_FETCH_TYPE = "Indicator of Misconfiguration"
IOA_FETCH_TYPE = "Indicator of Attack"
NGSIEM_DETECTION_FETCH_TYPE = "NGSIEM Detection"
NGSIEM_INCIDENT_FETCH_TYPE = "NGSIEM Incident (XDR Alert)"
NGSIEM_AUTOMATED_LEADS_FETCH_TYPE = "NGSIEM Automated Lead"
NGSIEM_CASES_FETCH_TYPE = "NGSIEM Case"
THIRD_PARTY_DETECTION_FETCH_TYPE = "Third Party Detection"
RECON_FETCH_TYPE = "Recon notifications"

ENDPOINT_DETECTION = "detection"

SUPPORTED_DETECTIONS_TYPES = [
    IDP_DETECTION_FETCH_TYPE,
    ON_DEMAND_SCANS_DETECTION_TYPE,
    OFP_DETECTION_TYPE,
    NGSIEM_DETECTION_FETCH_TYPE,
    NGSIEM_INCIDENT_FETCH_TYPE,
    NGSIEM_AUTOMATED_LEADS_FETCH_TYPE,
    NGSIEM_CASES_FETCH_TYPE,
    THIRD_PARTY_DETECTION_FETCH_TYPE,
]

PARAMS = demisto.params()
PROXY = PARAMS.get("proxy", False)
CLIENT_ID = PARAMS.get("credentials", {}).get("identifier") or PARAMS.get("client_id")
SECRET = PARAMS.get("credentials", {}).get("password") or PARAMS.get("secret")

# Remove trailing slash to prevent wrong URL path to service
SERVER = PARAMS["url"].removesuffix("/")

# Should we use SSL
USE_SSL = not PARAMS.get("insecure", False)

# How much time before the first fetch to retrieve incidents
FETCH_TIME = "now" if demisto.command() == "fetch-events" else PARAMS.get("fetch_time", "3 days")

MAX_FETCH_SIZE = 10000
MAX_FETCH_DETECTION_PER_API_CALL = 10000  # fetch limit for get ids call - detections
MAX_FETCH_DETECTION_PER_API_CALL_ENTITY = 1000  # fetch limit for get entities call - detections
MAX_FETCH_SPOTLIGHT_ASSETS = 5000
# Each severity also holds a prefetched page, so peak memory is MAX_CONCURRENT_SEVERITIES x 2 x this.
SPOTLIGHT_PAGE_SIZE_LONG_RUNNING = 2500
# Large Spotlight pages can take over 60s; abandoning them invalidates the cursor.
SPOTLIGHT_REQUEST_TIMEOUT_SECONDS = 120
# Below the 5000 server-side maximum to keep payloads under XSOAR's auto-file threshold.
MAX_SPOTLIGHT_VULNERABILITY_PAGE_SIZE = 2500
# Page sizes tried, in order, when a page fails: the same page is re-requested (same after token)
# with progressively smaller limits. If the smallest still fails, the severity fetch fails.
SPOTLIGHT_PAGE_SIZE_SHRINK_LADDER = [MAX_FETCH_SPOTLIGHT_ASSETS, 2500, 1000, 500]
# Delay before each shrink-ladder retry; one entry per retry. Truncation offsets (~0.9-23 MB) point
# at a transient fault, not a size limit. The ~22s total stays inside the ~120s cursor lifetime.
SPOTLIGHT_PAGE_RETRY_BACKOFF_SECONDS = [2, 5, 15]
# Statuses worth re-requesting at a smaller page size. Mirrors RetryPolicy.retryable_status_codes in
# ContentClientApiModule; anything else (expired cursor 404, 401, 400) cannot be helped by shrinking.
SPOTLIGHT_TRANSIENT_HTTP_STATUS_CODES = {408, 413, 425, 429, 500, 502, 503, 504}
# Event-loop yields flush_remaining will spend waiting for send-task done-callbacks to run before
# it reads stored_assets_count for the seal. Callbacks are scheduled with call_soon, so one yield
# is normally enough; the bound only exists so a callback that never runs cannot hang the fetch.
_FLUSH_CALLBACK_DRAIN_MAX_YIELDS = 10
# Longest single blocking sleep in the long-running loop. The wait between cycles can be ~24h, and
# a one-shot sleep of that length leaves the container unable to answer a shutdown request or
# health check until it returns, so the wait is served in chunks of at most this many seconds.
LONG_RUNNING_SLEEP_CHUNK_SECONDS = 60
XSIAM_SEND_RETRY_BACKOFF_SECONDS = 1  # Spaced out so retries do not all hit the same gateway blip
MAX_PENDING_TASKS_PER_SEVERITY = 5  # Backpressure: max concurrent pending XSIAM send tasks per severity stream
MAX_PENDING_ASSET_TASKS = 5  # Backpressure: nothing else bounds enrichment until the cycle ends
# Severities fetched at once. Drives both peak memory and how long a cursor waits between requests.
MAX_CONCURRENT_SEVERITIES = 2
SPOTLIGHT_LOOKBACK_DAYS = 100  # Default and maximum lookback; an instance may only narrow it
# Not configurable, so it can never be set below the time a full fetch needs (~2.3h typical).
LONG_RUNNING_ASSETS_INTERVAL_MINUTES = 1440
# Retry delay after a FAILED cycle, doubling per consecutive failure up to the cap. Keeps a fast
# failure (bad credentials, tripped breaker) from idling the instance for the full ~24h interval.
LONG_RUNNING_FAILURE_RETRY_MINUTES = 5
LONG_RUNNING_FAILURE_RETRY_MAX_MINUTES = 60
RECON_API_LIMIT = 100
MAX_FETCH_RECON = 100

# Fetch order and reference set for the seal-completeness check (which compares sets, so order is
# irrelevant there). Ordered by typical record count, not severity, so a cut-short cycle leaves the
# heaviest severities unfinished rather than several lighter ones.
SPOTLIGHT_SEVERITIES = ["UNKNOWN", "NONE", "LOW", "CRITICAL", "MEDIUM", "HIGH"]

BYTE_CREDS = f"{CLIENT_ID}:{SECRET}".encode()

# Headers to be sent in requests
HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json",
    "Authorization": f"Basic {base64.b64encode(BYTE_CREDS).decode()}",
}

# Note: True life time of token is actually 30 mins
TOKEN_LIFE_TIME = 28
INCIDENTS_PER_FETCH = int(PARAMS.get("incidents_per_fetch", 15))
DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
DETECTION_DATE_FORMAT = IOM_DATE_FORMAT = RECON_DATE_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
DEFAULT_TIMEOUT = 30

DEFAULT_INTERVAL = 60
DEFAULT_TIMEOUT_NGSIEM_SEARCH = 600

DEFAULT_TIMEOUT_ON_GENERIC_HTTP_REQUEST = 60
TOTAL_RETRIES_ON_ENRICHMENT = 0
TIMEOUT_ON_ENRICHMENT = 15

""" KEY DICTIONARY """

LEGACY_DETECTIONS_BASE_KEY_MAP = {
    "device.hostname": "System",
    "device.cid": "CustomerID",
    "hostinfo.domain": "MachineDomain",
    "detection_id": "ID",
    "created_timestamp": "ProcessStartTime",
    "max_severity": "MaxSeverity",
    "show_in_ui": "ShowInUi",
    "status": "Status",
    "first_behavior": "FirstBehavior",
    "last_behavior": "LastBehavior",
    "max_confidence": "MaxConfidence",
}

DETECTIONS_BASE_KEY_MAP = {
    "device.hostname": "System",
    "device.cid": "CustomerID",
    "device.hostinfo.domain": "MachineDomain",
    "composite_id": "ID",
    "created_timestamp": "ProcessStartTime",
    "severity": "MaxSeverity",
    "show_in_ui": "ShowInUi",
    "status": "Status",
    "confidence": "MaxConfidence",
}

DETECTIONS_BEHAVIORS_KEY_MAP = {
    "filename": "FileName",
    "scenario": "Scenario",
    "md5": "MD5",
    "sha256": "SHA256",
    "ioc_type": "IOCType",
    "ioc_value": "IOCValue",
    "cmdline": "CommandLine",
    "user_name": "UserName",
    "behavior_id": "ID",
    "alleged_filetype": "AllegedFiletype",
    "confidence": "Confidence",
    "description": "Description",
    "display_name": "DisplayName",
    "filepath": "Filepath",
    "parent_md5": "ParentMD5",
    "parent_sha256": "ParentSHA256",
    "pattern_disposition": "PatternDisposition",
    "pattern_disposition_details": "PatternDispositionDetails",
    "tactic": "Tactic",
    "tactic_id": "TacticID",
    "technique": "Technique",
    "technique_id": "TechniqueId",
}

IOC_KEY_MAP = {
    "type": "Type",
    "value": "Value",
    "policy": "Policy",
    "source": "Source",
    "share_level": "ShareLevel",
    "expiration": "Expiration",
    "description": "Description",
    "created_on": "CreatedTime",
    "created_by": "CreatedBy",
    "modified_on": "ModifiedTime",
    "modified_by": "ModifiedBy",
    "id": "ID",
    "platforms": "Platforms",
    "action": "Action",
    "severity": "Severity",
    "tags": "Tags",
    "mobile_action": "MobileAction",
}

IOC_HEADERS = [
    "ID",
    "Action",
    "MobileAction",
    "Severity",
    "Type",
    "Value",
    "Expiration",
    "CreatedBy",
    "CreatedTime",
    "Description",
    "ModifiedBy",
    "ModifiedTime",
    "Platforms",
    "Policy",
    "ShareLevel",
    "Source",
    "Tags",
]

IOC_DEVICE_COUNT_MAP = {"id": "ID", "type": "Type", "value": "Value", "device_count": "DeviceCount"}
# Safety cap on the number of pages fetched from the IOC devices query endpoint (100 device IDs per page by default).
MAX_IOC_DEVICE_PAGES = 1000
# Per-execution cache of which IOC route family works for this API client ("modern" or "legacy").
# Deliberately NOT persisted in the integration context: scopes can change between executions, so the modern
# route is probed (at most once) in every execution.
IOC_ROUTE_MODE: str | None = None

SEARCH_DEVICE_KEY_MAP = {
    "device_id": "ID",
    "external_ip": "ExternalIP",
    "local_ip": "LocalIP",
    "hostname": "Hostname",
    "os_version": "OS",
    "mac_address": "MacAddress",
    "first_seen": "FirstSeen",
    "last_seen": "LastSeen",
    "status": "Status",
}

SEARCH_DEVICE_VERBOSE_KEY_MAP = {
    "agent_load_flags": "AgentLoadFlags",
    "agent_local_time": "AgentLocalTime",
    "agent_version": "AgentVersion",
    "bios_manufacturer": "BiosManufacturer",
    "bios_version": "BiosVersion",
    "cid": "CID",
    "config_id_base": "ConfigIdBase",
    "config_id_build": "ConfigIdBuild",
    "config_id_platform": "ConfigIdPlatform",
    "connection_ip": "ConnectionIp",
    "connection_mac_address": "ConnectionMacAddress",
    "cpu_signature": "CpuSignature",
    "default_gateway_ip": "DefaultGatewayIP",
    "device_id": "ID",
    "device_policies": "DevicePolicies",
    "external_ip": "ExternalIP",
    "first_seen": "FirstSeen",
    "group_hash": "GroupHash",
    "group_name": "GroupName",
    "group_names": "GroupNames",
    "groups": "Groups",
    "hostname": "Hostname",
    "kernel_version": "KernelVersion",
    "last_seen": "LastSeen",
    "local_ip": "LocalIP",
    "mac_address": "MacAddress",
    "major_version": "MajorVersion",
    "meta": "Meta",
    "minor_version": "MinorVersion",
    "modified_timestamp": "ModifiedTimestamp",
    "os_version": "OS",
    "platform_id": "PlatformID",
    "platform_name": "PlatformName",
    "policies": "Policies",
    "product_type_desc": "ProductTypeDesc",
    "provision_status": "ProvisionStatus",
    "reduced_functionality_mode": "ReducedFunctionalityMode",
    "serial_number": "SerialNumber",
    "status": "Status",
    "system_manufacturer": "SystemManufacturer",
    "system_product_name": "SystemProductName",
    "tags": "Tags",
}

ENDPOINT_KEY_MAP = {
    "device_id": "ID",
    "local_ip": "IPAddress",
    "os_version": "OS",
    "hostname": "Hostname",
    "status": "Status",
}

""" SPLIT KEY DICTIONARY """

"""
    Pattern:
    {
        'Path': 'Path to item',
        'NewKey': 'Value of output key',
        'Delim': 'Delimiter char',
        'Index': Split Array Index
    }
"""

DETECTIONS_BEHAVIORS_SPLIT_KEY_MAP = [
    {"Path": "parent_details.process_graph_id", "NewKey": "SensorID", "Delim": ":", "Index": 1},
    {"Path": "parent_details.process_graph_id", "NewKey": "ParentProcessID", "Delim": ":", "Index": 2},
    {"Path": "triggering_process_graph_id", "NewKey": "ProcessID", "Delim": ":", "Index": 2},
]

HOST_GROUP_HEADERS = [
    "id",
    "name",
    "group_type",
    "description",
    "assignment_rule",
    "created_by",
    "created_timestamp",
    "modified_by",
    "modified_timestamp",
]

""" MIRRORING DICTIONARIES & PARAMS """

STATUS_LIST_FOR_MULTIPLE_DETECTION_TYPES = {"new", "in_progress", "closed", "reopened"}

CS_FALCON_DETECTION_OUTGOING_ARGS = {
    "status": f'Updated detection status, one of {"/".join(STATUS_LIST_FOR_MULTIPLE_DETECTION_TYPES)}'
}

LEGACY_CS_FALCON_DETECTION_INCOMING_ARGS = [
    "status",
    "severity",
    "behaviors.tactic",
    "behaviors.scenario",
    "behaviors.objective",
    "behaviors.technique",
    "device.hostname",
    "detection_id",
    "behaviors.display_name",
]
CS_FALCON_DETECTION_INCOMING_ARGS = [
    "status",
    "severity",
    "tactic",
    "scenario",
    "objective",
    "technique",
    "device.hostname",
    "composite_id",
    "display_name",
    "tags",
    "comments",
    "assigned_to_uid",
]
CS_FALCON_DETECTION_INCOMING_ARGS_IDP = ["status", "id", "tags", "comments", "assigned_to_uid"]
NGSIEM_MIRRORING_FIELDS = ["status", "state"]
CS_FALCON_RECON_INCOMING_ARGS = ["notification.status"]

MIRROR_DIRECTION_DICT = {"None": None, "Incoming": "In", "Outgoing": "Out", "Incoming And Outgoing": "Both"}

HOST_STATUS_DICT = {"online": "Online", "offline": "Offline", "unknown": "Unknown"}

NO_QUARANTINED_FILES_MSG = "The arguments/filters you provided did not match any files."

QUARANTINE_FILES_OUTPUT_HEADERS = [
    "id",
    "aid",
    "cid",
    "sha256",
    "paths",
    "state",
    "detect_ids",
    "alert_ids",
    "hostname",
    "username",
    "date_updated",
    "date_created",
    "extracted",
    "release_path_for_removable_media",
    "primary_module",
    "is_on_removable_disk",
    "sandbox_report_id",
    "sandbox_report_state",
]

CPU_UTILITY_INT_TO_STR_KEY_MAP = {
    1: "Lowest",
    2: "Low",
    3: "Medium",
    4: "High",
    5: "Highest",
}
CPU_UTILITY_STR_TO_INT_KEY_MAP = {value: key for key, value in CPU_UTILITY_INT_TO_STR_KEY_MAP.items()}

SCHEDULE_INTERVAL_STR_TO_INT = {
    "never": 0,
    "daily": 1,
    "weekly": 7,
    "every other week": 14,
    "every four weeks": 28,
    "monthly": 30,
}

TOTAL_FETCH_TYPE_XSOAR = 14  # Matches the total number of fetch types for XSOAR in the LastRunIndex class
TOTAL_FETCH_TYPE_XSIAM = 6  # Matches the total number of fetch types for XSIAM in the LastRunIndex class


class LastRunIndex(IntEnum):
    """
    The last_run object is defined as a list of dictionaries.
    Each index in the list represents a different fetch type.
    The last_run object is supported only in the following scenario:
    The fetch_incidents command runs on XSOAR (and not on XSIAM),
    while the fetch_events command runs on XSIAM (and not on XSOAR).
    """

    # Common fetch types for fetch-incidents and fetch-events.
    DETECTIONS = 0
    _RESERVED_INCIDENTS = 1  # Formerly Endpoint Incidents. Do not reuse.
    IDP_DETECTIONS = 2
    MOBILE_DETECTIONS = 3
    ON_DEMAND_DETECTIONS = 4
    OFP_DETECTION = 5

    # Fetch types only for fetch-incidents
    IOM = 6
    IOA = 7
    THIRD_PARTY_DETECTIONS = 8
    NGSIEM_DETECTIONS = 9
    NGSIEM_INCIDENTS = 10
    NGSIEM_AUTOMATED_LEADS = 11
    NGSIEM_CASES = 12
    RECON_NOTIFICATIONS = 13


class IncidentType(Enum):
    LEGACY_ENDPOINT_DETECTION = "ldt"
    ENDPOINT_OR_IDP_OR_MOBILE_OR_OFP_DETECTION = ":ind:"  # OFP was joined here since it has ':ind:' too in its id
    IOM_CONFIGURATIONS = "iom_configurations"
    IOA_TYPE_TAG = "cloud-ioa"
    ON_DEMAND = "ods"
    OFP = "ofp"
    THIRD_PARTY = ":thirdparty:"
    RECON = ":recon:"
    NGSIEM_DETECTION = ":ngsiem:"
    NGSIEM_AUTOMATED_LEAD = ":automated-lead:"
    NGSIEM_CASE = ":case"


MIRROR_DIRECTION = MIRROR_DIRECTION_DICT.get(demisto.params().get("mirror_direction"))
INTEGRATION_INSTANCE = demisto.integrationInstance()

""" HELPER FUNCTIONS """


def is_detection_fetch_type_selected(selected_types: list):
    return any(detection_type in selected_types for detection_type in DETECTION_FETCH_TYPES)


def disable_for_xsiam():
    """Validates if command is not running on an unsupported Cortex platform.

    Raises:
        DemistoException: If command is being run on XSIAM.
    """
    if is_xsiam() or is_platform():
        raise DemistoException("This command is not supported on this Cortex platform.")


def truncate_long_time_str(detections: List[Dict], time_key: str) -> List[Dict]:
    """
    Truncates the time string in each detection to a maximum of 26 characters, to prevent an error when parsing the time.

    Args:
        detections (List[Dict]): The list of detections, each represented as a dictionary.
        time_key (str): The key in each detection dictionary that corresponds to the time string.

    Returns:
        List[Dict]: The list of detections with the time string truncated.
    """
    for event in detections:
        long_time_str = event.get(time_key)
        if long_time_str and len(long_time_str) > 26:
            event[time_key] = long_time_str[:26] + "Z"
    return detections


def modify_detection_outputs(detection):
    """
    Modifies the detection outputs in the newer version (raptor release) to be in the same format as the legacy version.
    Args:
        detection: The detection to modify.
    Returns:
        The nested modified detection.
    """
    behavior = {key: detection.pop(key, None) for key in DETECTIONS_BEHAVIORS_KEY_MAP}
    behavior.update(
        {
            "parent_details": detection.pop("parent_details", None),
            "triggering_process_graph_id": detection.pop("triggering_process_graph_id", None),
        }
    )
    detection["behaviors"] = [behavior]
    return detection


def error_handler(res):
    reason = res.reason
    demisto.debug(f"CrowdStrike Falcon error handler {res.status_code=} {reason=}")
    try:
        res_json = res.json()
    except ValueError:
        # Non-JSON response (common for NGSIEM errors: text/plain)
        body = (res.text or "").strip()
        # keep it short to avoid huge war-room errors
        body = body[:4000]
        raise DemistoException(f"Error in API call to CrowdStrike Falcon: code: {res.status_code} - reason: {reason}\n{body}")
    resources = res_json.get("resources", {})
    extracted_error_message = ""
    if resources:
        if isinstance(resources, list):
            extracted_error_message += f"\n{resources!s}"
        else:
            for host_id, resource in resources.items():
                errors = resource.get("errors", []) if isinstance(resource, dict) else ""  # type: ignore[union-attr]
                if errors:
                    error_message = errors[0].get("message")  # type: ignore[union-attr]
                    extracted_error_message += f"\nHost ID {host_id} - {error_message}"
    elif res_json.get("errors") and not extracted_error_message:
        errors = res_json.get("errors", [])
        for error in errors:
            extracted_error_message += f"\n{error.get('message')}"
    reason += extracted_error_message
    raise DemistoException(f"Error in API call to CrowdStrike Falcon: code: {res.status_code} - reason: {reason}")


def http_request(
    method,
    url_suffix,
    params=None,
    data=None,
    files=None,
    headers=HEADERS,
    get_token_flag=True,
    no_json=False,
    json=None,
    status_code=None,
    timeout=None,
    refresh_token_on_forbidden: bool = True,
):
    """
    A wrapper for requests lib to send our requests and handle requests and responses better.

    :param json: JSON body
    :type json ``dict`` or ``list``

    :type method: ``str``
    :param method: HTTP method for the request.

    :type url_suffix: ``str``
    :param url_suffix: The suffix of the URL (endpoint)

    :type params: ``dict``
    :param params: The URL params to be passed.

    :type data: ``str``
    :param data: The body data of the request.

    :type headers: ``dict``
    :param headers: Request headers

    :type get_token_flag: ``bool``
    :param get_token_flag: If set to True will call get_token()

    :type no_json: ``bool``
    :param no_json: If set to true will not parse the content and will return the raw response object for successful
    response

    :type status_code: ``int``
    :param: status_code: The request codes to accept as OK.

    :type timeout: ``float``
    :param: timeout: The timeout for the request.

    :type refresh_token_on_forbidden: ``bool``
    :param refresh_token_on_forbidden: If False, an HTTP 403 response is passed straight to the error handler without
        requesting a new token and retrying. 401 and 429 responses are not affected.

    :return: Returns the http request response json
    :rtype: ``dict``
    """
    # Work on a copy so the module-level HEADERS (the default) and the caller's dict are never mutated.
    headers = (headers or {}).copy()
    if get_token_flag:
        token = get_token()
        headers["Authorization"] = f"Bearer {token}"
        retries = 0
        status_list_to_retry = []
        # in case of 401,403,429 status codes we want to return the response, generate a new token and try again with retries.
        valid_status_codes = [200, 201, 202, 204, 401, 403, 429]
    else:
        # get_token_flag=False means that get_token_request() called http_request() with /oauth2/token, and we want to retry
        # to create the token in case of 429 in the first call to generic_http_request and not in the second call to avoid a
        # loop of calls to get_token_request().
        retries = 5
        # error code 401 - isn't relevant for requesting a token.
        # error code 403 - The IP is missing from the IP allowlist, no need to retry.
        status_list_to_retry = [429]
        valid_status_codes = [200, 201, 202, 204]
        demisto.debug(f"In http_request {get_token_flag=} updated retries, status_list_to_retry, valid_status_codes")

    headers["User-Agent"] = "PANW-XSOAR"

    if is_time_sensitive():
        demisto.debug("Changing timeout to 15 seconds and retries to 0 due to time_sensitive=True")
        retries = TOTAL_RETRIES_ON_ENRICHMENT
        request_timeout = TIMEOUT_ON_ENRICHMENT
    else:
        request_timeout = int(timeout) if timeout else DEFAULT_TIMEOUT_ON_GENERIC_HTTP_REQUEST

    # Handling a case when we want to return an entry for 404 status code.
    if status_code:
        # To cover the condition when status_code is a list of status codes
        if isinstance(status_code, list):
            valid_status_codes = valid_status_codes + status_code
        else:
            valid_status_codes.append(status_code)

    try:
        res = generic_http_request(
            method=method,
            server_url=SERVER,
            headers=headers,
            url_suffix=url_suffix,
            data=data,
            files=files,
            params=params,
            proxy=PROXY,
            resp_type="response",
            verify=USE_SSL,
            error_handler=error_handler,
            json_data=json,
            timeout=request_timeout,
            ok_codes=valid_status_codes,
            retries=retries,
            status_list_to_retry=status_list_to_retry,
        )
        demisto.debug(f"In http_request after the first call to generic_http_request {res=} {res.status_code=}")
    except requests.exceptions.RequestException as e:
        return_error(f"Error in connection to the server. Please make sure you entered the URL correctly. Exception is {e!s}.")
    try:
        if get_token_flag:
            # removing 401,403,429 status codes, now we want to generate a new token and try again
            valid_status_codes.remove(401)
            valid_status_codes.remove(403)
            valid_status_codes.remove(429)
        if res.status_code not in valid_status_codes:
            # try to create a new token
            skip_forbidden_refresh = res.status_code == 403 and not refresh_token_on_forbidden
            if res.status_code in (401, 403, 429) and get_token_flag and not skip_forbidden_refresh:
                demisto.debug(f"Try to create a new token because {res.status_code=}")
                token = get_token(new_token=True)
                headers["Authorization"] = f"Bearer {token}"
                demisto.debug(f"calling generic_http_request with retries={retries} and status_list_to_retry=[429]")  # noqa: E501
                res = generic_http_request(
                    method=method,
                    server_url=SERVER,
                    headers=headers,
                    url_suffix=url_suffix,
                    data=data,
                    files=files,
                    params=params,
                    proxy=PROXY,
                    retries=5,
                    status_list_to_retry=[429],
                    resp_type="response",
                    error_handler=error_handler,
                    json_data=json,
                    timeout=request_timeout,
                    ok_codes=valid_status_codes,
                )
                demisto.debug(f"In http_request after the second call to generic_http_request {res=} {res.status_code=}")
                return res if no_json else res.json()
            else:
                demisto.debug(f"In invalid status code and {get_token_flag=}")
                error_handler(res)
        demisto.debug("In http_request end")
        return res if no_json else res.json()
    except ValueError as exception:
        # type: ignore[str-bytes-safe]
        raise ValueError(f"Failed to parse json object from response: {exception} - {res.content}")


def create_relationships(cve: dict) -> list:
    """
    creates relationships between the cve and each actor from 'actors' field
    : args: cve contains the cve id and the actors field if it is exists.
    : return: a list of relationships by type THREAT_ACTOR.
    """
    list_with_actors_field = []
    if not cve.get("actors"):
        return []
    for actor in cve.get("actors", {}):
        list_with_actors_field.append(actor)
    relationships_list: list[EntityRelationship] = []
    # need to create entity
    for entity_b in list_with_actors_field:
        relationships_list.append(
            EntityRelationship(
                entity_a=cve.get("id"),
                entity_a_type=FeedIndicatorType.CVE,
                name=EntityRelationship.Relationships.TARGETED_BY,
                entity_b=entity_b,
                entity_b_type=ThreatIntel.ObjectsNames.THREAT_ACTOR,
                brand=INTEGRATION_NAME,
                reverse_name=EntityRelationship.Relationships.TARGETS,
            )
        )

    return relationships_list


def create_dbot_Score(cve: dict, reliability: str) -> Common.DBotScore:
    """
    Creates DBotScore CVE indicator, for get_cve_command.
    """
    return Common.DBotScore(
        indicator=cve.get("id"),
        indicator_type=DBotScoreType.CVE,
        integration_name=INTEGRATION_NAME,
        score=Common.DBotScore.NONE,
        reliability=reliability,
    )


def create_publications(cve: dict) -> list:
    """
    Creates publications list from CVE, while using get_cve_command.
    """
    publications = []
    if cve.get("references"):
        for reference in cve.get("references", {}):
            publications.append(Common.Publications(title="references", link=reference))
    if cve.get("vendor_advisory"):
        for vendor_advisory in cve.get("vendor_advisory", {}):
            publications.append(Common.Publications(title="vendor_advisory", link=vendor_advisory))
    return publications


def build_query_params(query_params: dict) -> str:
    r"""
    Gets a dict of {property: value} and returns a string to use as an FQL ``q`` parameter.

    For example::

        {}                                     => ""
        {'name': 'test', 'os_name': 'WINDOWS'} => "name:'test'+os_name:'WINDOWS'"
        {'filename': ['a.txt']}                => "filename:'a.txt'"
        {'filename': ['a.txt', 'b.txt']}       => "filename:['a.txt','b.txt']"
        {'filename': []}                       => ""        # empty list is skipped

    List values are unwrapped (single element) or rendered in FQL multi-value bracket
    notation (multiple elements). Without this, a list value would be interpolated as a
    Python ``repr`` (e.g. ``filename:'['a.txt']'``), which CrowdStrike's FQL parser does
    not match against. Single quotes inside values are escaped with a backslash so values
    like ``O'Brien.txt`` do not break the FQL syntax.

    Args:
        query_params: dict of property: value (value may be scalar or list).
            ``None`` values and empty lists are ignored.
    Returns:
        String to use as the FQL ``q`` query param (``""`` if no usable values).
    """

    def _fql_quote(v: Any) -> str:
        # Escape single quotes inside the value so they don't terminate the FQL string.
        return "'" + str(v).replace("'", "\\'") + "'"

    parts: list[str] = []

    for key, value in query_params.items():
        if value is None:
            continue
        if isinstance(value, list):
            if not value:
                # Empty list: nothing to filter on for this key.
                continue
            if len(value) == 1:
                parts.append(f"{key}:{_fql_quote(value[0])}")
            else:
                joined = ",".join(_fql_quote(v) for v in value)
                parts.append(f"{key}:[{joined}]")
        else:
            parts.append(f"{key}:{_fql_quote(value)}")

    return "+".join(parts)


def modify_detection_summaries_outputs(detection: dict):
    """
    Modifies the detection summaries outputs in the new version (raptor release) to be in the same format as the legacy version.

    Args:
        detection: The detection to modify.
    Returns:
        The modified detection.
    """
    keys_to_move = [
        "pattern_disposition_details",
        "timestamp",
        "device_id",
        "filename",
        "alleged_filetype",
        "cmdline",
        "scenario",
        "objective",
        "tactic",
        "technique",
        "severity",
        "confidence",
        "ioc_type",
        "ioc_value",
        "user_name",
        "user_id",
        "control_graph_id",
        "triggering_process_graph_id",
        "sha256",
        "pattern_disposition",
        "parent_details",
        "md5",
        "filepath",
    ]

    # rename before adding to a nested dict
    parent_details = detection.get("parent_details", {})
    parent_keys = ["sha256", "cmdline", "md5", "process_graph_id"]
    for key in parent_keys:
        if key in parent_details:
            new_key = f"parent_{key}"
            parent_details[new_key] = parent_details.pop(key)

    # change from a flat dict to nested dict
    nested_dict = {key: detection.pop(key, None) for key in keys_to_move if key in detection}
    nested_dict["device_id"] = detection.get("device", {}).get("device_id")
    detection["behaviors"] = nested_dict

    # change from nested to flat
    detection["hostinfo"] = detection.get("device", {}).get("hostinfo")

    # rename without moving to a nested dict
    detection["detection_id"] = detection.pop("composite_id", None)

    return detection


def log_falcon_assets(log_line: str, log_type="debug", asset="Spotlight"):
    """Wrapper for log line for spotlight asset collector"""
    full_log_line = f"[Falcon Asset Collector] [{asset}] {log_line}"
    if log_type == "debug":
        demisto.debug(full_log_line)
    elif log_type == "info":
        demisto.info(full_log_line)
    else:
        demisto.error(full_log_line)


def _get_process_memory_mb() -> str:
    """Get current and peak process RSS, for the memory lines in the fetch logs.

    Returns:
        Formatted string with current and peak RSS in MB.
    """
    # Import locally to avoid shadowing the `resource` loop variable used in other functions
    import resource as resource_mod  # noqa: F811
    import sys

    # Current RSS: VmRSS in /proc/self/status is the physical memory in use right now (Linux only).
    current_rss_mb = 0.0
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    # VmRSS is reported in KB in /proc/self/status
                    current_rss_mb = int(line.split()[1]) / 1024
                    break
    except (FileNotFoundError, ValueError):
        pass  # Not on Linux or parse error — current RSS will show 0

    # Peak RSS: the maximum RSS ever reached during the process lifetime
    # On Linux ru_maxrss is in KB, on macOS it's in bytes
    rusage = resource_mod.getrusage(resource_mod.RUSAGE_SELF)
    if sys.platform == "darwin":
        peak_rss_mb = rusage.ru_maxrss / (1024 * 1024)
    else:
        peak_rss_mb = rusage.ru_maxrss / 1024

    return f"current={current_rss_mb:.1f} MB, peak={peak_rss_mb:.1f} MB"


def _normalize_data_to_str(data: Union[str, list, None], data_type: str) -> str | None:
    """Convert data to a newline-separated JSON string for XSIAM ingestion.

    Handles multiple input types (list of dicts, list of strings, raw string, or None)
    and returns a unified string representation ready for chunking and sending.

    Args:
        data: The data to normalize. Can be a list of dicts/strings, a raw string, or None.
        data_type: The type of data being sent (e.g., "assets", "events").

    Returns:
        The normalized string, or None if the data cannot be converted
        (signals the caller to skip sending).
    """
    if isinstance(data, list):
        log_falcon_assets(f"Sending {len(data)} {data_type} (data type) to XSIAM")
        if data and isinstance(data[0], dict):
            data = [json.dumps(item) for item in data]
        return "\n".join(data)
    elif isinstance(data, str):
        return data
    elif not data and data_type == "assets":
        # Handle explicit None for assets seal
        return ""
    # Unknown type or empty data for non-assets
    return None


""" API FUNCTIONS """


def create_entry_object(contents: list[Any] | dict[str, Any] = {}, ec: list[Any] | dict[str, Any] | None = None, hr: str = ""):
    """
    Creates an entry object

    :type contents: ``dict``
    :param contents: Raw response to output

    :type ec: ``dict``
    :param ec: Entry context of the entry object

    :type hr: ``str``
    :param hr: Human readable

    :return: Entry object
    :rtype: ``dict``
    """
    return {
        "Type": entryTypes["note"],
        "Contents": contents,
        "ContentsFormat": formats["json"],
        "ReadableContentsFormat": formats["markdown"],
        "HumanReadable": hr,
        "EntryContext": ec,
    }


def add_mirroring_fields(incident: dict):
    """
    Updates the given incident to hold the needed mirroring fields.
    """
    incident["mirror_direction"] = MIRROR_DIRECTION
    incident["mirror_instance"] = INTEGRATION_INSTANCE


def extract_response_to_dataset_raw(resp: dict, raw: dict) -> None:
    """
    Adds response data info to specific dataset raw.

    This function processes response keys and adds them to the raw ad new column.
    The "name" column is typically used for displaying "(fetched type) ID: (id)" format,
    The function renames the "name" key to "_name" column to avoid conflicts.

    Args:
        resp (dict): Response dictionary to process (events/incident)
        raw (dict): Target dataset raw to update
    """
    for key, val in resp.items():
        column_name = "_name" if key == "name" else key
        value = val if isinstance(val, str) else json.dumps(val)
        raw[column_name] = value


def detection_to_incident(detection, is_fetch_events: bool = False):
    """
    Creates an incident of a detection.

    :type detection: ``dict``
    :param detection: Single detection object

    :return: Incident representation of a detection
    :rtype ``dict``
    """
    add_mirroring_fields(detection)
    # detection_id and severity key names change between the legacy and the new version
    detection_id = detection.get("detection_id") or detection.get("composite_id")
    severity = detection.get("max_severity_displayname") or detection.get("severity_name")
    incident = {
        "name": "Detection ID: " + str(detection_id),
        "occurred": str(detection.get("created_timestamp")),
        "severity": severity_string_to_int(severity),
        "rawJSON": json.dumps(detection),
    }
    if is_fetch_events:
        incident["_source_log_type"] = detection.get("incident_type")
        extract_response_to_dataset_raw(resp=detection, raw=incident)
        # new detection
        if not detection.get("updated_timestamp") or (detection.get("updated_timestamp") == detection.get("timestamp")):
            incident["_time"] = detection.get("timestamp")
            incident["_entry_status"] = "new"
        # updated detection
        else:
            incident["_time"] = detection.get("updated_timestamp")
            incident["_entry_status"] = "updated"
    return incident


def fix_time_field(detection: dict, time_key: str):
    """
    Fix the value of the date to have only 6 figures after the ".".
    The string representation of the created_timestamp value can contain from 6 to 9 figures after the dot,
    for example: 2024-02-22T14:16:04.973070837Z. The template supports only 6 digits, so there is a need to remove the extra
    digits to use datetime.strptime().

    Args:
        detection (dict): the detection.
        time_key (str): the key of the wanted date&time field.
    """
    demisto.debug(f"fix_time_field {time_key=}")
    str_date = detection[time_key]
    split_date = str_date.split(".")
    relevant_microseconds = split_date[1][:6]
    # if 'Z' isn't in relevant_microseconds it means that it was removed since there was more than 5 digits in the microseconds.
    fixed_date = f"{split_date[0]}.{relevant_microseconds}Z" if "Z" not in relevant_microseconds else str_date
    demisto.debug(f"fix_time_field, the original value in {time_key=} is {str_date} the updated value is {fixed_date} ")
    detection[time_key] = fixed_date


def detection_to_incident_context(detection, detection_type, start_time_key: str = "start_time", is_fetch_events: bool = False):
    """
    Creates an incident context from multiple detection types.

    :type detection: ``dict``
    :param detection: Single detection object.

    :return: The incident context for the detection.
    :rtype ``dict``
    """
    add_mirroring_fields(detection)
    demisto.debug(f"detection_to_incident_context, {detection_type=}")
    if detection_type in (
        IDP_DETECTION_FETCH_TYPE,
        NGSIEM_DETECTION_FETCH_TYPE,
        THIRD_PARTY_DETECTION_FETCH_TYPE,
        NGSIEM_INCIDENT_FETCH_TYPE,
        NGSIEM_AUTOMATED_LEADS_FETCH_TYPE,
        IOA_FETCH_TYPE,
    ):
        demisto.debug(f"detection_to_incident_context, {detection_type=} calling fix_time_field")
        fix_time_field(detection, start_time_key)

    incident_context = {"occurred": detection.get(start_time_key), "rawJSON": json.dumps(detection)}
    if detection_type in SUPPORTED_DETECTIONS_TYPES:
        incident_context["name"] = f'{detection_type} ID: {detection.get("composite_id")}'
        incident_context["last_updated"] = detection.get("updated_timestamp")
    elif detection_type == MOBILE_DETECTION_FETCH_TYPE:
        incident_context["name"] = f'{detection_type} ID: {detection.get("mobile_detection_id")}'
        incident_context["severity"] = detection.get("severity")
    elif detection_type == IOA_FETCH_TYPE:
        incident_context["name"] = f'{detection_type} ID: {detection.get("composite_id")}'
        incident_context["severity"] = severity_string_to_int(detection.get("severity_name"))

    if is_fetch_events:
        incident_context["_source_log_type"] = "detection"
        extract_response_to_dataset_raw(resp=detection, raw=incident_context)
        # new detection
        if not detection.get("updated_timestamp") or (detection.get("updated_timestamp") == detection.get("timestamp")):
            incident_context["_time"] = detection.get("timestamp")
            incident_context["_entry_status"] = "new"
        # updated detection
        else:
            incident_context["_time"] = detection.get("updated_timestamp")
            incident_context["_entry_status"] = "updated"
    return incident_context


def severity_string_to_int(severity):
    """
    Converts a severity string to DBot score representation

    :type severity: ``str``
    :param severity: String representation of a severity

    :return: DBot score representation of the severity
    :rtype ``int``
    """
    if severity in ("Critical", "High"):
        return 3
    elif severity in ("Medium", "Low"):
        return 2
    return 0


def get_trasnformed_dict(old_dict, transformation_dict):
    """
    Returns a dictionary with the same values as old_dict, with the correlating key:value in transformation_dict

    :type old_dict: ``dict``
    :param old_dict: Old dictionary to pull values from

    :type transformation_dict: ``dict``
    :param transformation_dict: Transformation dictionary that contains oldkeys:newkeys

    :return Transformed dictionart (according to transformation_dict values)
    :rtype ``dict``
    """
    new_dict = {}
    for k in list(old_dict.keys()):
        if k in transformation_dict:
            new_dict[transformation_dict[k]] = old_dict[k]
    return new_dict


def extract_transformed_dict_with_split(old_dict, transformation_dict_arr):
    """
    Extracts new values out of old_dict using a json structure of:
    {'Path': 'Path to item', 'NewKey': 'Value of output key', 'Delim': 'Delimiter char', 'Index': Split Array Index}
    """
    new_dict = {}
    for trans_dict in transformation_dict_arr:
        try:
            val = demisto.get(old_dict, trans_dict["Path"])
            if "split" in dir(val):
                i = trans_dict["Index"]
                new_dict[trans_dict["NewKey"]] = val.split(trans_dict["Delim"])[i]
        except Exception as ex:
            LOG(f"Error {ex} with: {trans_dict}")
    return new_dict


def get_passed_mins(start_time, end_time_str):
    """
    Returns the time passed in mins
    :param start_time: Start time in datetime
    :param end_time_str: End time in str
    :return: The passed mins in int
    """
    time_delta = start_time - datetime.fromtimestamp(end_time_str)
    return time_delta.seconds / 60


def handle_response_errors(raw_res: dict, err_msg: str | None = None):
    """
    Raise exception if raw_res is empty or contains errors
    """
    if not err_msg:
        err_msg = "The server was unable to return a result, please run the command again."
    if not raw_res:
        raise DemistoException(err_msg)
    if raw_res.get("errors"):
        raise DemistoException(raw_res.get("errors"))


def create_json_iocs_list(
    ioc_type: str,
    iocs_value: list[str],
    action: str,
    platforms: list[str],
    severity: str | None = None,
    source: str | None = None,
    description: str | None = None,
    expiration: str | None = None,
    applied_globally: bool | None = None,
    host_groups: list[str] | None = None,
    tags: list[str] | None = None,
    file_name: str | None = None,
    mobile_action: str | None = None,
) -> list[dict]:
    """
    Get a list of iocs values and create a list of Json objects with the iocs data.
    This function is used for uploading multiple indicator with same arguments with different values.
    :param ioc_type: The type of the indicator.
    :param iocs_value: List of the indicator.
    :param action: Action to take when a host observes the custom IOC.
    :param platforms: The platforms that the indicator applies to.
    :param severity: The severity level to apply to this indicator.
    :param source: The source where this indicator originated.
    :param description: A meaningful description of the indicator.
    :param expiration: The date on which the indicator will become inactive.
    :param applied_globally: Whether the indicator is applied globally.
    :param host_groups: List of host group IDs that the indicator applies to.
    :param tags: List of tags to apply to the indicator.
    :param file_name: Name of the file for file indicators.
    :param mobile_action: Action to take on mobile when a host observes the custom IOC.
    """
    iocs_list = []
    for ioc_value in iocs_value:
        iocs_list.append(
            assign_params(
                type=ioc_type,
                value=ioc_value,
                action=action,
                platforms=platforms,
                severity=severity,
                source=source,
                description=description,
                expiration=expiration,
                applied_globally=applied_globally,
                host_groups=host_groups,
                tags=tags,
                mobile_action=mobile_action,
                metadata=assign_params(filename=file_name) if ioc_type in {"sha256", "md5"} else None,
            )
        )

    return iocs_list


def list_workflow_definitions(filter_query: str = "", offset: str = "0", limit: int = 50, sort: str = "") -> dict:
    """
    List workflow definitions from CrowdStrike Falcon.

    Args:
        filter_query: FQL filter query string.
        offset: The offset to start retrieving records from.
        limit: The maximum number of records to return.
        sort: The property to sort by (e.g., name.desc).

    Returns:
        Response JSON containing workflow definitions.
    """
    params = assign_params(filter=filter_query, offset=offset, limit=limit, sort=sort)
    demisto.debug(f"[Workflow] list_workflow_definitions: calling API with {params=}")
    return http_request("GET", "/workflows/combined/definitions/v1", params=params)


def execute_workflow(
    definition_id: list[str] | None = None,
    name: str | None = None,
    execution_cid: list[str] | None = None,
    key: str | None = None,
    source_event_url: str | None = None,
    body: str = "{}",
) -> dict:
    """
    Execute an on-demand workflow.

    Args:
        definition_id: Workflow definition ID(s).
        name: Workflow name.
        execution_cid: CID(s) to execute the workflow on.
        key: Deduplication key.
        source_event_url: URL reference to the source that triggered the workflow.
        body: JSON body to pass to the workflow execution.

    Returns:
        Response JSON from the workflow execution.
    """
    params = assign_params(
        definition_id=definition_id,
        name=name,
        execution_cid=execution_cid,
        key=key,
        source_event_url=source_event_url,
    )
    try:
        json_body = json.loads(body)
    except json.JSONDecodeError as e:
        raise DemistoException(f"Invalid JSON in 'body' argument: {e}")
    demisto.debug(f"[Workflow] execute_workflow: calling API with {params=}, body_keys={list(json_body.keys())}")
    return http_request("POST", "/workflows/entities/execute/v1", params=params, json=json_body)


def list_workflow_executions(filter_query: str = "", offset: str = "0", limit: int = 50, sort: str = "") -> dict:
    """
    List workflow executions from CrowdStrike Falcon.

    Args:
        filter_query: FQL filter query string.
        offset: The offset to start retrieving records from.
        limit: The maximum number of records to return.
        sort: The property to sort by (e.g., created_at.desc).

    Returns:
        Response JSON containing workflow executions.
    """
    params = assign_params(filter=filter_query, offset=offset, limit=limit, sort=sort)
    demisto.debug(f"[Workflow] list_workflow_executions: calling API with {params=}")
    return http_request("GET", "/workflows/combined/executions/v1", params=params)


def get_workflow_execution_results(ids: list[str]) -> dict:
    """
    Get detailed results for specific workflow executions.

    Args:
        ids: List of workflow execution IDs.

    Returns:
        Response JSON containing execution results.
    """
    params = {"ids": ids}
    return http_request("GET", "/workflows/entities/execution-results/v1", params=params, status_code=404)


def perform_workflow_execution_action(ids: list[str], action_name: str) -> dict:
    """
    Perform an action (cancel or resume) on workflow executions.

    Args:
        ids: List of workflow execution IDs.
        action_name: The action to perform ('cancel' or 'resume').

    Returns:
        Response JSON from the action.
    """
    params = {"action_name": action_name}
    body = {"ids": ids}
    return http_request("POST", "/workflows/entities/execution-actions/v1", params=params, json=body, status_code=404)


""" COMMAND SPECIFIC FUNCTIONS """


def init_rtr_single_session(host_id: str, queue_offline: bool = False) -> str:
    """
    Start a session with single host.
    :param host_id: Host agent ID to initialize a RTR session on.
    :return: The session ID to execute the command on
    """
    endpoint_url = "/real-time-response/entities/sessions/v1"
    body = json.dumps({"device_id": host_id, "queue_offline": queue_offline})
    response = http_request("POST", endpoint_url, data=body)
    resources = response.get("resources")
    if resources and isinstance(resources, list) and isinstance(resources[0], dict):
        session_id = resources[0].get("session_id")
        if isinstance(session_id, str):
            return session_id
    raise ValueError("No session id found in the response")


def init_rtr_batch_session(host_ids: list, offline=False) -> str:
    """
    Start a session with one or more hosts
    :param host_ids: List of host agent ID’s to initialize a RTR session on.
    :return: The session batch ID to execute the command on
    """
    endpoint_url = "/real-time-response/combined/batch-init-session/v1"
    body = json.dumps({"host_ids": host_ids, "queue_offline": offline})
    response = http_request("POST", endpoint_url, data=body)
    return response.get("batch_id")


def refresh_session(host_id: str) -> dict:
    """
    Refresh a session timeout on a single host.
    :param host_id: Host agent ID to run RTR command on.
    :return: Response JSON which contains errors (if exist) and retrieved resources
    """
    endpoint_url = "/real-time-response/entities/refresh-session/v1"

    body = json.dumps({"device_id": host_id})
    response = http_request("POST", endpoint_url, data=body)
    return response


def batch_refresh_session(batch_id: str) -> None:
    """
    Batch refresh a RTR session on multiple hosts.
    :param batch_id:  Batch ID to execute the command on.
    """
    demisto.debug("Starting session refresh")
    endpoint_url = "/real-time-response/combined/batch-refresh-session/v1"

    body = json.dumps({"batch_id": batch_id})
    response = http_request("POST", endpoint_url, data=body)
    demisto.debug(f"Refresh session response: {response}")
    demisto.debug("Finished session refresh")


def run_batch_read_cmd(batch_id: str, command_type: str, full_command: str, timeout: int = 30) -> dict:
    """
    Sends RTR command scope with read access
    :param batch_id:  Batch ID to execute the command on.
    :param command_type: Read-only command type we are going to execute, for example: ls or cd.
    :param full_command: Full command string for the command.
    :param timeout: The timeout for the request.
    :return: Response JSON which contains errors (if exist) and retrieved resources
    """
    endpoint_url = "/real-time-response/combined/batch-command/v1"

    body = json.dumps({"base_command": command_type, "batch_id": batch_id, "command_string": full_command})
    params = {"timeout": timeout}
    response = http_request("POST", endpoint_url, data=body, params=params, timeout=timeout)
    return response


def run_batch_write_cmd(
    batch_id: str, command_type: str, full_command: str, optional_hosts: list | None = None, timeout: int = DEFAULT_TIMEOUT
) -> dict:
    """
    Sends RTR command scope with write access
    :param batch_id:  Batch ID to execute the command on.
    :param command_type: Read-only command type we are going to execute, for example: ls or cd.
    :param full_command: Full command string for the command.
    :param optional_hosts: The hosts ids to run the command on.
    :param timeout: The timeout for the request.
    :return: Response JSON which contains errors (if exist) and retrieved resources
    """
    endpoint_url = "/real-time-response/combined/batch-active-responder-command/v1"

    default_body = {"base_command": command_type, "batch_id": batch_id, "command_string": full_command}
    params = {"timeout": timeout if timeout else DEFAULT_TIMEOUT}
    if optional_hosts:
        default_body["optional_hosts"] = optional_hosts  # type:ignore

    body = json.dumps(default_body)
    response = http_request("POST", endpoint_url, data=body, timeout=timeout, params=params)
    return response


def run_batch_admin_cmd(
    batch_id: str, command_type: str, full_command: str, timeout: int = 30, optional_hosts: list | None = None
) -> dict:
    """
    Sends RTR command scope with write access
    :param batch_id:  Batch ID to execute the command on.
    :param command_type: Read-only command type we are going to execute, for example: ls or cd.
    :param full_command: Full command string for the command.
    :param timeout: Timeout for how long to wait for the request in seconds.
    :param optional_hosts: The hosts ids to run the command on.
    :return: Response JSON which contains errors (if exist) and retrieved resources
    """
    endpoint_url = "/real-time-response/combined/batch-admin-command/v1"

    params = {"timeout": timeout}

    default_body = {"base_command": command_type, "batch_id": batch_id, "command_string": full_command}
    if optional_hosts:
        default_body["optional_hosts"] = optional_hosts  # type:ignore

    body = json.dumps(default_body)
    response = http_request("POST", endpoint_url, data=body, params=params, timeout=timeout)
    return response


def run_batch_get_cmd(
    host_ids: list,
    file_path: str,
    optional_hosts: list | None = None,
    timeout: int | None = None,
    timeout_duration: str | None = None,
    offline: bool = False,
) -> dict:
    """
      Batch executes `get` command across hosts to retrieve files.
      After this call is made `/real-time-response/combined/batch-get-command/v1` is used to query for the results.

    :param host_ids: List of host agent ID’s to run RTR command on.
    :param file_path: Full path to the file that is to be retrieved from each host in the batch.
    :param optional_hosts: List of a subset of hosts we want to run the command on.
                           If this list is supplied, only these hosts will receive the command.
    :param timeout: Timeout for how long to wait for the request in seconds
    :param timeout_duration: Timeout duration for for how long to wait for the request in duration syntax
    :param offline: Whether the command will run against an offline-queued session for execution when the host comes online.
    :return: Response JSON which contains errors (if exist) and retrieved resources
    """
    endpoint_url = "/real-time-response/combined/batch-get-command/v1"
    batch_id = init_rtr_batch_session(host_ids, offline)

    body = assign_params(batch_id=batch_id, file_path=f'"{file_path}"', optional_hosts=optional_hosts)
    params = assign_params(timeout=timeout, timeout_duration=timeout_duration)
    response = http_request("POST", endpoint_url, data=json.dumps(body), params=params)
    return response


def status_get_cmd(request_id: str, timeout: int | None = None, timeout_duration: str | None = None) -> dict:
    """
      Retrieves the status of the specified batch get command. Will return successful files when they are finished processing.

    :param request_id: ID to the request of `get` command.
    :param timeout: Timeout for how long to wait for the request in seconds
    :param timeout_duration: Timeout duration for how long to wait for the request in duration syntax
    :return: Response JSON which contains errors (if exist) and retrieved resources
    """
    endpoint_url = "/real-time-response/combined/batch-get-command/v1"

    params = assign_params(timeout=timeout, timeout_duration=timeout_duration, batch_get_cmd_req_id=request_id)
    response = http_request("GET", endpoint_url, params=params)
    return response


def run_single_read_cmd(host_id: str, command_type: str, full_command: str, queue_offline: bool, timeout: int = 30) -> dict:
    """
    Sends RTR command scope with read access
    :param host_id: Host agent ID to run RTR command on.
    :param command_type: Active-Responder command type we are going to execute, for example: get or cp.
    :param full_command: Full command string for the command.
    :param queue_offline: Whether the command will run against an offline-queued session and be queued for execution
                          when the host comes online.  # noqa: E501
    :param timeout: The timeout for the request.
    :return: Response JSON which contains errors (if exist) and retrieved resources
    """
    endpoint_url = "/real-time-response/entities/command/v1"
    session_id = init_rtr_single_session(host_id, queue_offline)

    body = json.dumps({"base_command": command_type, "command_string": full_command, "session_id": session_id})
    params = {"timeout": timeout}
    response = http_request("POST", endpoint_url, data=body, timeout=timeout, params=params)
    return response


def run_single_write_cmd(host_id: str, command_type: str, full_command: str, queue_offline: bool, timeout: int = 30) -> dict:
    """
    Sends RTR command scope with write access
    :param host_id: Host agent ID to run RTR command on.
    :param command_type: Active-Responder command type we are going to execute, for example: get or cp.
    :param full_command: Full command string for the command.
    :param queue_offline: Whether the command will run against an offline-queued session and be queued for execution
                          when the host comes online.  # noqa: E501
    :param timeout: The timeout for the request.
    :return: Response JSON which contains errors (if exist) and retrieved resources
    """
    endpoint_url = "/real-time-response/entities/active-responder-command/v1"
    session_id = init_rtr_single_session(host_id, queue_offline)
    body = json.dumps({"base_command": command_type, "command_string": full_command, "session_id": session_id})
    params = {"timeout": timeout}
    response = http_request("POST", endpoint_url, data=body, timeout=timeout, params=params)
    return response


def run_single_admin_cmd(host_id: str, command_type: str, full_command: str, queue_offline: bool, timeout: int = 30) -> dict:
    """
    Sends RTR command scope with admin access
    :param host_id: Host agent ID to run RTR command on.
    :param command_type: Active-Responder command type we are going to execute, for example: get or cp.
    :param full_command: Full command string for the command.
    :param queue_offline: Whether the command will run against an offline-queued session and be queued for execution
                          when the host comes online.  # noqa: E501
    :param timeout: The timeout for the request.
    :return: Response JSON which contains errors (if exist) and retrieved resources
    """
    endpoint_url = "/real-time-response/entities/admin-command/v1"
    session_id = init_rtr_single_session(host_id, queue_offline)

    body = json.dumps({"base_command": command_type, "command_string": full_command, "session_id": session_id})
    params = {"timeout": timeout}
    response = http_request("POST", endpoint_url, data=body, timeout=timeout, params=params)
    return response


def status_read_cmd(request_id: str, sequence_id: int | None) -> dict:
    """
    Get status of an executed command with read access on a single host.

    :param request_id: Cloud Request ID of the executed command to query
    :param sequence_id: Sequence ID that we want to retrieve. Command responses are chunked across sequences
    """
    endpoint_url = "/real-time-response/entities/command/v1"

    params = {"cloud_request_id": request_id, "sequence_id": sequence_id or 0}

    response = http_request("GET", endpoint_url, params=params)
    return response


def status_write_cmd(request_id: str, sequence_id: int | None) -> dict:
    """
    Get status of an executed command with write access on a single host.

    :param request_id: Cloud Request ID of the executed command to query
    :param sequence_id: Sequence ID that we want to retrieve. Command responses are chunked across sequences
    """
    endpoint_url = "/real-time-response/entities/active-responder-command/v1"

    params = {"cloud_request_id": request_id, "sequence_id": sequence_id or 0}

    response = http_request("GET", endpoint_url, params=params)
    return response


def status_admin_cmd(request_id: str, sequence_id: int | None) -> dict:
    """
    Get status of an executed command with admin access on a single host.

    :param request_id: Cloud Request ID of the executed command to query
    :param sequence_id: Sequence ID that we want to retrieve. Command responses are chunked across sequences
    """
    endpoint_url = "/real-time-response/entities/admin-command/v1"

    params = {"cloud_request_id": request_id, "sequence_id": sequence_id or 0}

    response = http_request("GET", endpoint_url, params=params)
    return response


def list_host_files(host_id: str, session_id: str | None = None) -> dict:
    """
    Get a list of files for the specified RTR session on a host.
    :param host_id: Host agent ID to run RTR command on.
    :param session_id: optional session_id for the command, if not provided a new session_id will generate
    :return: Response JSON which contains errors (if exist) and retrieved resources
    """
    endpoint_url = "/real-time-response/entities/file/v2"
    if not session_id:
        session_id = init_rtr_single_session(host_id)

    params = {"session_id": session_id}
    response = http_request("GET", endpoint_url, params=params)
    return response


def upload_script(name: str, permission_type: str, content: str, entry_id: str) -> dict:
    """
    Uploads a script by either given content or file
    :param name: Script name to upload
    :param permission_type: Permissions type of script to upload
    :param content: PowerShell script content
    :param entry_id: Script file to upload
    :return: Response JSON which contains errors (if exist) and how many resources were affected
    """
    endpoint_url = "/real-time-response/entities/scripts/v1"
    body: dict[str, tuple[Any, Any]] = {"name": (None, name), "permission_type": (None, permission_type)}
    temp_file = None
    try:
        if content:
            body["content"] = (None, content)
        else:  # entry_id was provided
            file_ = demisto.getFilePath(entry_id)
            file_name = file_.get("name")  # pylint: disable=E1101
            temp_file = open(file_.get("path"), "rb")  # pylint: disable=E1101
            body["file"] = (file_name, temp_file)

        headers = {"Authorization": HEADERS["Authorization"], "Accept": "application/json"}

        response = http_request("POST", endpoint_url, files=body, headers=headers)

        return response
    finally:
        if temp_file:
            temp_file.close()


def get_script(script_id: list) -> dict:
    """
    Retrieves a script given its ID
    :param script_id: ID of script to get
    :return: Response JSON which contains errors (if exist) and retrieved resource
    """
    endpoint_url = "/real-time-response/entities/scripts/v2"
    params = {"ids": script_id}
    response = http_request("GET", endpoint_url, params=params)
    return response


def delete_script(script_id: str) -> dict:
    """
    Deletes a script given its ID
    :param script_id: ID of script to delete
    :return: Response JSON which contains errors (if exist) and how many resources were affected
    """
    endpoint_url = "/real-time-response/entities/scripts/v1"
    params = {"ids": script_id}
    response = http_request("DELETE", endpoint_url, params=params)
    return response


def list_scripts() -> dict:
    """
    Retrieves list of scripts
    :return: Response JSON which contains errors (if exist) and retrieved resources
    """
    endpoint_url = "/real-time-response/entities/scripts/v2"
    response = http_request("GET", endpoint_url)
    return response


def get_extracted_file(host_id: str, sha256: str, filename: str | None = None, timeout=None):
    """
    Get RTR extracted file contents for specified session and sha256.
    :param host_id: The host agent ID to initialize the RTR session on.
    :param sha256: Extracted SHA256
    :param filename: Filename to use for the archive name and the file within the archive.
    """
    endpoint_url = "/real-time-response/entities/extracted-file-contents/v1"
    session_id = init_rtr_single_session(host_id)
    params = {"session_id": session_id, "sha256": sha256}
    if filename:
        params["filename"] = filename

    response = http_request("GET", endpoint_url, params=params, no_json=True, timeout=timeout)
    return response


def upload_file(entry_id: str, description: str) -> tuple:
    """
    Uploads a file given entry ID
    :param entry_id: The entry ID of the file to upload
    :param description: String description of file to upload
    :return: Response JSON which contains errors (if exist) and how many resources were affected and the file name
    """
    endpoint_url = "/real-time-response/entities/put-files/v1"
    temp_file = None
    try:
        file_ = demisto.getFilePath(entry_id)
        file_name = file_.get("name")  # pylint: disable=E1101
        temp_file = open(file_.get("path"), "rb")  # pylint: disable=E1101
        body = {"name": (None, file_name), "description": (None, description), "file": (file_name, temp_file)}
        headers = {"Authorization": HEADERS["Authorization"], "Accept": "application/json"}
        response = http_request("POST", endpoint_url, files=body, headers=headers)
        return response, file_name
    finally:
        if temp_file:
            temp_file.close()


def delete_file(file_id: str) -> dict:
    """
    Delete a put-file based on the ID given
    :param file_id: ID of file to delete
    :return: Response JSON which contains errors (if exist) and how many resources were affected
    """
    endpoint_url = "/real-time-response/entities/put-files/v1"
    params = {"ids": file_id}
    response = http_request("DELETE", endpoint_url, params=params)
    return response


def get_file(file_id: list) -> dict:
    """
    Get put-files based on the ID's given
    :param file_id: ID of file to get
    :return: Response JSON which contains errors (if exist) and retrieved resources
    """
    endpoint_url = "/real-time-response/entities/put-files/v2"
    params = {"ids": file_id}
    response = http_request("GET", endpoint_url, params=params)
    return response


def get_file_id_by_name(file_name: str) -> str:
    """
    Retrieve the file ID for a put-file by its name.
    :param file_name: Name of the file to search for
    :return: File ID that matches the given name, or empty string if none found
    """
    endpoint_url = "/real-time-response/queries/put-files/v1"
    params = {"filter": f"name:'{file_name}'"}
    response = http_request("GET", endpoint_url, params=params)
    return response.get("resources", "")


def list_files() -> dict:
    """
    Get a list of put-file ID's that are available to the user for the put command.
    :return: Response JSON which contains errors (if exist) and retrieved resources
    """
    endpoint_url = "/real-time-response/entities/put-files/v2"
    response = http_request("GET", endpoint_url)
    return response


PARENT_CID_TOKEN_CACHE_KEY = "parent"


def resolve_member_cid(member_cid: str | None = None) -> str | None:
    """
    Resolves the CrowdStrike Flight Control child CID to authenticate against.

    Precedence: explicit argument -> command argument -> instance parameter.

    :param member_cid: An explicit child CID, overrides the command argument and the instance parameter.

    :rtype: ``str | None``
    :return: The stripped child CID, or None when the parent CID should be used.
    """
    for candidate in (member_cid, demisto.args().get("member_cid"), PARAMS.get("member_cid")):
        if candidate and str(candidate).strip():
            return str(candidate).strip()
    return None


def get_cached_token(ctx: dict, cache_key: str) -> dict:
    """
    Returns the cached token entry for the given cache key.

    Instances that cached a token before per-CID caching was added stored it in flat top-level
    "auth_token"/"time" keys. That token was always issued for the parent CID, so it is still used for it.

    :param ctx: The integration context.
    :param cache_key: The child CID, or PARENT_CID_TOKEN_CACHE_KEY for the parent CID.

    :rtype: ``dict``
    :return: A dict with "auth_token" and "time", or an empty dict when nothing is cached.
    """
    tokens = ctx.get("tokens")
    cached = tokens.get(cache_key) if isinstance(tokens, dict) else None
    if isinstance(cached, dict) and cached.get("auth_token"):
        return cached
    if cache_key == PARENT_CID_TOKEN_CACHE_KEY and ctx.get("auth_token"):
        return {"auth_token": ctx.get("auth_token"), "time": ctx.get("time")}
    return {}


def save_token_to_context(cache_key: str, auth_token: str, now: datetime) -> None:
    """
    Stores a token for a CID under the "tokens" key, keeping every other integration context key.

    The context is read again right before writing, so keys written while the token was being
    requested (for example "spotlight_assets") are not lost.

    :param cache_key: The child CID, or PARENT_CID_TOKEN_CACHE_KEY for the parent CID.
    :param auth_token: The access token.
    :param now: The time the token was requested.
    """
    ctx = demisto.getIntegrationContext() or {}
    tokens = ctx.get("tokens")
    if not isinstance(tokens, dict):
        tokens = {}
    tokens[cache_key] = {"auth_token": auth_token, "time": date_to_timestamp(now) / 1000}
    ctx["tokens"] = tokens
    if cache_key == PARENT_CID_TOKEN_CACHE_KEY:
        # The legacy flat keys now duplicate tokens["parent"]; drop them so a stale token is never read.
        ctx.pop("auth_token", None)
        ctx.pop("time", None)
    demisto.setIntegrationContext(ctx)


def get_token(new_token: bool = False, member_cid: str | None = None) -> str:
    """
    Retrieves a token for the resolved CID, requesting a new one if it is missing or expired.
    Tokens are cached per CID in the integration context.

    :param new_token: If set to True will generate a new token regardless of time passed
    :param member_cid: CrowdStrike Flight Control child CID. Falls back to the command argument, then the instance parameter.

    :rtype: ``str``
    :return: Token
    """
    resolved_member_cid = resolve_member_cid(member_cid)
    cache_key = resolved_member_cid or PARENT_CID_TOKEN_CACHE_KEY
    now = datetime.now()
    cached = {} if new_token else get_cached_token(demisto.getIntegrationContext() or {}, cache_key)
    if cached:
        passed_mins = get_passed_mins(now, cached.get("time"))
        demisto.debug(f"{cache_key=} {passed_mins=}")
        if passed_mins < TOKEN_LIFE_TIME:
            demisto.debug("token hasn't expired")
            return cached["auth_token"]
        demisto.debug("token expired")
    else:
        demisto.debug(f"there is no cached token for {cache_key=} or a new token was requested")
    auth_token = get_token_request(member_cid=resolved_member_cid)
    save_token_to_context(cache_key, auth_token, now)
    return auth_token


def get_token_request(member_cid: str | None = None) -> str:
    """
    Sends token request

    :param member_cid: CrowdStrike Flight Control child CID. Falls back to the command argument, then the instance parameter.

    :rtype ``str``
    :return: Access token
    """
    body = {"client_id": CLIENT_ID, "client_secret": SECRET}
    resolved_member_cid = resolve_member_cid(member_cid)
    if resolved_member_cid:
        body["member_cid"] = resolved_member_cid
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    token_res = http_request("POST", "/oauth2/token", data=body, headers=headers, get_token_flag=False)
    demisto.debug(f"In get_token_request, token_res is not None {token_res is not None}, {resolved_member_cid=}")
    if not token_res:
        err_msg = (
            "Authorization Error: User has no authorization to create a token. Please make sure you entered the"
            " credentials correctly."
        )
        raise Exception(err_msg)
    demisto.debug(f'{token_res.get("expires_in")=}')
    return token_res.get("access_token")


def get_ioarules(rule_ids: list[str]) -> dict:
    """
    Sends ioa rules entities request
    :param rule_ids: IDs of the requested ioa rule.
    :return: Response json of the get ioa rule entities endpoint (ioa rule objects)
    """
    params = {"ids": rule_ids}

    return http_request(
        "GET",
        "/ioarules/entities/rules/v1",
        params=params,
    )


def get_detections(last_behavior_time=None, behavior_id=None, filter_arg=None):
    """
    Sends detections request. The function will ignore the arguments passed according to priority:
    filter_arg > behavior_id > last_behavior_time

    :param last_behavior_time: 3rd priority. The last behavior time of results will be greater than this value
    :param behavior_id: 2nd priority. The result will only contain the detections with matching behavior id
    :param filter_arg: 1st priority. The result will be filtered using this argument.
    :return: Response json of the get detection endpoint (IDs of the detections)
    """
    params = {"sort": "first_behavior.asc"}
    if filter_arg:
        params["filter"] = filter_arg
    elif behavior_id:
        params["filter"] = f"behaviors.behavior_id:'{behavior_id}'"
    elif last_behavior_time:
        params["filter"] = f"first_behavior:>'{last_behavior_time}'"

    endpoint_url = "alerts/queries/alerts/v2?filter="
    if filter_arg:
        # in the new version we send only the filter_arg argument as encoded string without the params
        endpoint_url += urllib.parse.quote_plus(filter_arg)
    demisto.debug(f"In get_detections: {endpoint_url=}")
    return http_request("GET", endpoint_url, {"sort": "created_timestamp.asc"})


def get_fetch_detections(
    last_created_timestamp=None,
    filter_arg=None,
    offset: int = 0,
    last_updated_timestamp=None,
    has_limit=True,
    limit: int = INCIDENTS_PER_FETCH,
):
    """Sends detection request, based on the created_timestamp field. Used for fetch-incidents
    Args:
        last_created_timestamp: last created timestamp of the results will be greater than this value.
        filter_arg: The result will be filtered using this argument.
    Returns:
        Response json of the get detection endpoint (IDs of the detections)
    """
    sort_key = "created_timestamp.asc"
    params = {
        "sort": sort_key,
        "offset": offset,
    }
    if has_limit:
        params["limit"] = limit

    if filter_arg:
        params["filter"] = filter_arg
    elif last_created_timestamp:
        params["filter"] = f"created_timestamp:>'{last_created_timestamp}'"
    elif last_updated_timestamp:
        timestamp_key = "updated_timestamp"
        params["filter"] = f"{timestamp_key}:>'{last_updated_timestamp}'"

    endpoint_url = "/alerts/queries/alerts/v2?filter=product"

    if params.get("filter"):
        endpoint_url += urllib.parse.quote_plus(f":'epp'+type:'ldt'+{params.pop('filter')}")
    else:
        endpoint_url += urllib.parse.quote_plus(":'epp'+type:'ldt'")
    demisto.debug(f"In get_fetch_detections: {endpoint_url=}, {params=}")
    response = http_request("GET", endpoint_url, params)

    return response


def get_detections_entities(detections_ids: list):
    """
    Sends detection entities request
    :param detections_ids: IDs of the requested detections.
    :return: Response json of the get detection entities endpoint (detection objects)
    """
    if not detections_ids:
        return detections_ids

    combined_resources = []

    url = "/alerts/entities/alerts/v2"

    # Iterate through the detections_ids list in chunks of 1000 (According to API documentation).
    for i in range(0, len(detections_ids), MAX_FETCH_DETECTION_PER_API_CALL_ENTITY):
        batch_ids = detections_ids[i : i + MAX_FETCH_DETECTION_PER_API_CALL_ENTITY]

        ids_json = {"composite_ids": batch_ids}
        demisto.debug(f"Getting detections entities from {url} with {ids_json=} " f"with batch_ids len {len(batch_ids)}.")

        # Make the API call with the current batch.
        response = http_request("POST", url, data=json.dumps(ids_json))

        if "resources" in response:
            # Combine the resources from each response.
            combined_resources.extend(response["resources"])

    # Return the combined result.
    return {"resources": combined_resources}


def get_cases_data(url_filter: str = "", limit: int = 100, offset: int = 0) -> tuple[int, list[str]]:
    """
    Fetches NGSIEM Case ids with provided filter
    :param url_filter: URL filter
    :param limit: number of cases to fetch
    :param offset: the fetch offset

    Returns:
        tuple[int, list[str]]: The number of total cases in the filter and the list of cases ids.
    """
    params = {"sort": "created_timestamp.asc", "offset": offset, "limit": limit}
    if url_filter:
        params["filter"] = url_filter
    endpoint_url = "/cases/queries/cases/v1"
    response = http_request("GET", endpoint_url, params)
    total_cases: int = demisto.get(response, "meta.pagination.total")
    ids: list[str] = demisto.get(response, "resources", [])

    return total_cases, ids


def get_detections_ids(filter_arg=None, offset: int = 0, limit=INCIDENTS_PER_FETCH, product_type="idp"):
    """
    Send a request to retrieve IDP/ODS detections IDs.

    :type filter_arg: ``str``
    :param filter_arg: The filter to add to the query.
    :type offset: ``int``
    :param offset: The offset for the query.
    :type limit: ``int``
    :param limit: limit of idp/ods detections to retrieve each request.

    :return: The response.
    :rtype ``dict``
    """
    params = {"sort": "created_timestamp.asc", "offset": offset, "filter": filter_arg}
    if limit:
        params["limit"] = limit
    endpoint_url = "/alerts/queries/alerts/v2?filter="
    # in the new version we need to add the product type to the filter to the url as encoded string
    if params.get("filter"):
        endpoint_url += urllib.parse.quote_plus(params.pop("filter"))

    response = http_request("GET", endpoint_url, params)

    demisto.debug(f"CrowdStrikeFalconMsg: Getting {product_type} detections from {endpoint_url} with {params=}. {response=}.")

    return response


def get_cases_entities(cases_ids: list):
    """
    Sends case entities request
    :param cases_ids: IDs of the requested cases.
    :return: Response json of the get case entities endpoint (case objects)
    """
    ids_json = {"ids": cases_ids}
    raw_res = http_request("POST", "/cases/entities/cases/v2", data=json.dumps(ids_json))
    return raw_res["resources"]


def get_cases_details(ids: list[str]) -> list[dict[str, Any]]:
    """
    Get details on cases by providing case IDs
    Args:
        ids: List of case IDs to get details on
    Returns:
        list[dict[str, Any]]: Response data
    """
    full_cases = []

    for i in range(0, len(ids), MAX_FETCH_DETECTION_PER_API_CALL_ENTITY):
        batch_ids = ids[i : i + MAX_FETCH_DETECTION_PER_API_CALL_ENTITY]
        batch_cases = get_cases_entities(batch_ids)

        if batch_cases:
            # Combine the resources from each response.
            full_cases.extend(batch_cases)

    # Return the combined result.
    return full_cases


def add_case_tags(case_id: str, tags: list[str]) -> dict:
    """
    Add tags to a case.
    Args:
        case_id: The ID of the case to add tags to.
        tags: The list of tags to add.
    Returns:
        dict: The response from the API.
    """
    body = {"id": case_id, "tags": tags}
    return http_request("POST", "/cases/entities/case-tags/v1", json=body)


def delete_case_tags(case_id: str, tag: str) -> dict:
    """
    Delete a tag from a case.
    Args:
        case_id: The ID of the case to delete the tag from.
        tag: The tag to delete.
    Returns:
        dict: The response from the API.
    """
    params = {"id": case_id, "tag": tag}
    return http_request("DELETE", "/cases/entities/case-tags/v1", params=params)


def get_detection_entities(incidents_ids: list):
    """
    Send a request to retrieve IDP/ODS/OFP and mobile detection entities.

    :type incidents_ids: ``list``
    :param incidents_ids: The list of ids to search their entities.

    :return: The response.
    :rtype ``dict``
    """
    combined_resources = []

    url = "/alerts/entities/alerts/v2"

    for i in range(0, len(incidents_ids), MAX_FETCH_DETECTION_PER_API_CALL_ENTITY):
        batch_ids = incidents_ids[i : i + MAX_FETCH_DETECTION_PER_API_CALL_ENTITY]

        ids_json = {"composite_ids": batch_ids}
        demisto.debug(f"In get_detection_entities: Getting detection entities from\
            {url} with {ids_json=} and with batch_ids len {len(batch_ids)}.")

        # Make the API call with the current batch.
        raw_res = http_request("POST", url, data=json.dumps(ids_json))

        if "resources" in raw_res:
            # Combine the resources from each response.
            combined_resources.extend(raw_res["resources"])

    # Return the combined result.
    return {"resources": combined_resources}


def get_users(offset: int, limit: int, query_filter: str | None = None) -> dict:
    """
    Get a list of users using pagination.

    Note:
        The result will include all collected paginated data, but the 'meta' key will only include information of the first page.

    Args:
        offset (int): The offset to begin from.
        limit (int): The maximum number of records to return.
        query_filter (str): Filter to use for the API request.

    Returns:
        dict: The response from the API (a combination of all paginated data).
    """

    def generate_paginated_request(_offset: int, _limit: int) -> dict:
        result: dict = {
            "method": "GET",
            "url_suffix": "/user-management/queries/users/v1",
            "params": {
                "offset": _offset,
                "limit": _limit,
                # We need to use sort since the API doesn't guarantee a consistent order,
                # which can cause issues when using the offset parameter (repetitive & missing values)
                "sort": "uid",
            },
        }

        if query_filter:
            result["params"]["filter"] = query_filter

        return result

    response = http_request(**generate_paginated_request(_offset=offset, _limit=limit))

    total_results = response.get("meta", {}).get("pagination", {}).get("total", 0)
    fetched_results_count = len(response.get("resources", []))

    while fetched_results_count < limit and fetched_results_count + offset < total_results:
        current_offset = offset + fetched_results_count
        remaining_results_count = min(limit, total_results) - fetched_results_count

        if remaining_results_count > 500:
            current_limit = 500

        else:
            current_limit = remaining_results_count

        current_response = http_request(**generate_paginated_request(_offset=current_offset, _limit=current_limit))

        response["resources"].extend(current_response.get("resources", []))
        fetched_results_count += len(current_response.get("resources", []))

    return response


def get_users_data(user_ids: list[str]) -> dict:
    return http_request(
        "POST",
        "/user-management/entities/users/GET/v1",
        data=json.dumps({"ids": user_ids}),
    )


def upload_ioc(ioc_type, value, policy=None, expiration_days=None, share_level=None, description=None, source=None):
    """
    Create a new IOC (or replace an existing one)
    """
    payload = assign_params(
        type=ioc_type,
        value=value,
        policy=policy,
        share_level=share_level,
        expiration_days=expiration_days,
        source=source,
        description=description,
    )

    return http_request("POST", "/indicators/entities/iocs/v1", json=[payload])


def update_ioc(ioc_type, value, policy=None, expiration_days=None, share_level=None, description=None, source=None):
    """
    Update an existing IOC
    """
    body = assign_params(
        type=ioc_type,
        value=value,
        policy=policy,
        share_level=share_level,
        expiration_days=expiration_days,
        source=source,
        description=description,
    )
    params = assign_params(type=ioc_type, value=value)

    return http_request("PATCH", "/indicators/entities/iocs/v1", json=body, params=params)


def search_iocs(
    types=None,
    values=None,
    policies=None,
    sources=None,
    expiration_from=None,
    expiration_to=None,
    limit=None,
    share_levels=None,
    ids=None,
    sort=None,
    offset=None,
):
    """
    :param types: A list of indicator types. Separate multiple types by comma.
    :param values: Comma-separated list of indicator values
    :param policies: Comma-separated list of indicator policies
    :param sources: Comma-separated list of IOC sources
    :param expiration_from: Start of date range to search (YYYY-MM-DD format).
    :param expiration_to: End of date range to search (YYYY-MM-DD format).
    :param share_levels: A list of share levels. Only red is supported.
    :param limit: The maximum number of records to return. The minimum is 1 and the maximum is 500. Default is 100.
    :param sort: The order of the results. Format
    :param offset: The offset to begin the list from
    """
    if not ids:
        payload = assign_params(
            types=argToList(types),
            values=argToList(values),
            policies=argToList(policies),
            sources=argToList(sources),
            share_levels=argToList(share_levels),
            sort=sort,
            offset=offset,
            limit=limit or "50",
        )
        if expiration_from:
            payload["from.expiration_timestamp"] = expiration_from
        if expiration_to:
            payload["to.expiration_timestamp"] = expiration_to

        ids = http_request("GET", "/indicators/queries/iocs/v1", payload).get("resources")
        if not ids:
            return None
    else:
        ids = str(ids)
    payload = {"ids": ids}
    return http_request("GET", "/indicators/entities/iocs/v1", params=payload)


def enrich_ioc_dict_with_ids(ioc_dict):
    """
    Enriches the provided ioc_dict with IOC ID
    :param ioc_dict: IOC dict transformed using the SEARCH_IOC_KEY_MAP
    :return: ioc_dict with its ID key:value updated
    """
    for ioc in ioc_dict:
        ioc["ID"] = "{type}:{val}".format(type=ioc.get("Type"), val=ioc.get("Value"))
    return ioc_dict


def delete_ioc(ioc_type, value):
    """
    Delete an IOC
    """
    payload = assign_params(type=ioc_type, value=value)
    return http_request("DELETE", "/indicators/entities/iocs/v1", payload)


def search_custom_iocs(
    types: list | str | None = None,
    values: list | str | None = None,
    sources: list | str | None = None,
    expiration: str | None = None,
    limit: str = "50",
    sort: str | None = None,
    offset: str | None = None,
    after: str | None = None,
) -> dict:
    """
    :param types: A list of indicator types. Separate multiple types by comma.
    :param values: Comma-separated list of indicator values
    :param sources: Comma-separated list of IOC sources
    :param expiration: The date on which the indicator will become inactive. (YYYY-MM-DD format).
    :param limit: The maximum number of records to return. The minimum is 1 and the maximum is 500. Default is 100.
    :param sort: The order of the results. Format
    :param offset: The offset to begin the list from
    :param after: A pagination token used with the limit parameter to manage pagination of results.
                  On your first request, don't provide an 'after' token. On subsequent requests, provide
                  the 'after' token from the previous response to continue from that place in the results.
                  To access more than 10k indicators, use the 'after' parameter instead of 'offset'.
    """
    filter_list = []
    if types:
        filter_list.append(f"type:{types}")
    if values:
        filter_list.append(f"value:{values}")
    if sources:
        filter_list.append(f"source:{sources}")
    if expiration:
        filter_list.append(f'expiration:"{expiration}"')

    params = {
        "filter": "+".join(filter_list),
        "sort": sort,
        "offset": offset,
        "limit": limit,
        "after": after,
    }

    return http_request("GET", "/iocs/combined/indicator/v1", params=params)


def get_custom_ioc(ioc_id: str) -> dict:
    params = {"ids": ioc_id}
    return http_request("GET", "/iocs/entities/indicators/v1", params=params)


def update_custom_ioc(
    ioc_id: str,
    action: str | None = None,
    platforms: str | None = None,
    severity: str | None = None,
    source: str | None = None,
    description: str | None = None,
    expiration: str | None = None,
    file_name: str | None = None,
    mobile_action: str | None = None,
) -> dict:
    """
    Update an IOC
    """
    payload = {
        "indicators": [
            {
                "id": ioc_id,
            }
            | assign_params(
                action=action,
                platforms=platforms,
                severity=severity,
                source=source,
                description=description,
                expiration=expiration,
                mobile_action=mobile_action,
                metadata=assign_params(filename=file_name),
            )
        ]
    }

    return http_request("PATCH", "/iocs/entities/indicators/v1", json=payload)


def delete_custom_ioc(ids: str) -> dict:
    """
    Delete an IOC
    """
    params = {"ids": ids}
    return http_request("DELETE", "/iocs/entities/indicators/v1", params=params)


def _legacy_ioc_request(
    modern_url_suffix: str,
    legacy_url_suffix: str,
    params: dict[str, Any] | None,
    status_code: int | list[int] | None,
    modern_error: DemistoException | None,
) -> dict[str, Any]:
    """
    Calls the legacy Custom IOC route (with the normal token-refresh behavior) after the modern route returned HTTP 403.
    Responses accepted through `status_code` (e.g. 404 = no results) are returned as is. If the legacy call raises,
    a clear error explaining the missing modern scope is raised instead.

    :param modern_error: The 403 error raised by the modern route in this call, or None if the 403 was cached earlier.
    """
    try:
        return http_request("GET", legacy_url_suffix, params=params, status_code=status_code)
    except DemistoException as legacy_error:
        modern_status = "returned HTTP 403" if modern_error else "returned HTTP 403 earlier in this execution"
        raise DemistoException(
            f"Access denied to the CrowdStrike IOC endpoints. The modern route {modern_url_suffix} {modern_status} and the "
            f"legacy fallback route {legacy_url_suffix} also failed ({legacy_error}). Make sure the API client has the "
            "'IOC Manager - Read' (iocs:read) scope, which the modern route needs. The legacy 'IOCs - Read' scope is "
            "retired. Also check the API client's IP allowlist.",
            exception=legacy_error,
        ) from (modern_error or legacy_error)


def _request_with_legacy_ioc_fallback(
    modern_url_suffix: str,
    legacy_url_suffix: str,
    params: dict[str, Any] | None,
    status_code: int | list[int] | None = None,
) -> dict[str, Any]:
    """
    Calls the modern IOC Management endpoint first and falls back to the legacy Custom IOC endpoint
    if an HTTP 403 Forbidden error is returned (e.g., when an API client only has legacy IOC scopes).
    The modern 403 does not trigger a token refresh, and the selected route is cached in IOC_ROUTE_MODE
    for the rest of the execution so the modern route is probed at most once.
    """
    global IOC_ROUTE_MODE
    if IOC_ROUTE_MODE == "legacy":
        return _legacy_ioc_request(modern_url_suffix, legacy_url_suffix, params, status_code, modern_error=None)
    try:
        response = http_request(
            "GET", modern_url_suffix, params=params, status_code=status_code, refresh_token_on_forbidden=False
        )
    except DemistoException as modern_error:
        if "code: 403" not in str(modern_error):
            raise
        IOC_ROUTE_MODE = "legacy"
        demisto.debug(f"Received HTTP 403 on {modern_url_suffix}, using legacy route {legacy_url_suffix} for this execution")
        return _legacy_ioc_request(modern_url_suffix, legacy_url_suffix, params, status_code, modern_error=modern_error)
    IOC_ROUTE_MODE = "modern"
    return response


def get_ioc_device_count(ioc_type, value):
    """
    Gets the devices that encountered the IOC
    """
    payload = assign_params(type=ioc_type, value=value)
    response = _request_with_legacy_ioc_fallback(
        "/iocs/aggregates/indicators/device-count/v1",
        "/indicators/aggregates/devices-count/v1",
        payload,
        status_code=404,
    )
    errors = response.get("errors", [])
    for error in errors:
        if error.get("code") == 404:
            return f"No results found for {ioc_type} - {value}"
    return response


def get_process_details(ids):
    """
    Get given processes details
    """
    payload = assign_params(ids=ids)
    return http_request("GET", "/processes/entities/processes/v1", payload)


def get_proccesses_ran_on(ioc_type, value, device_id):
    """
    Get processes ids that ran on the given device_id that encountered the ioc
    """
    payload = assign_params(type=ioc_type, value=value, device_id=device_id)
    return http_request("GET", "/indicators/queries/processes/v1", payload)


def search_device(filter_operator="AND"):
    """
    Searches for devices using the argument provided by the command execution. Returns empty
    result if no device was found

    :param: filter_operator: the operator that should be used between filters, default is 'AND'
    :param: exact_hostname: Whether to return exact hostname

    :return: Search device response json
    """
    args = demisto.args()
    input_arg_dict = {
        "device_id": str(args.get("ids", "")).split(","),
        "status": str(args.get("status", "")).split(","),
        "hostname": str(args.get("hostname", "")).split(","),
        "platform_name": str(args.get("platform_name", "")).split(","),
        "site_name": str(args.get("site_name", "")).split(","),
        "local_ip": str(args.get("ip", "")).split(","),
    }
    limit = int(args.get("limit", 50))
    offset = int(args.get("offset", 0))
    sort = args.get("sort", "")
    url_filter = "{}".format(str(args.get("filter", "")))
    op = "," if filter_operator == "OR" else "+"
    # In Falcon Query Language, '+' stands for AND and ',' for OR
    # (https://falcon.crowdstrike.com/documentation/45/falcon-query-language-fql)

    for k, arg in input_arg_dict.items():
        if arg:
            if type(arg) is list:
                arg_filter = ""
                for arg_elem in arg:
                    if arg_elem:
                        first_arg = f"{arg_filter},{k}" if arg_filter else k
                        arg_filter = f"{first_arg}:'{arg_elem}'"
                if arg_filter:
                    url_filter = "{url_filter}{arg_filter}".format(
                        url_filter=url_filter + op if url_filter else "", arg_filter=arg_filter
                    )
            else:
                # All args should be a list. this is a fallback
                url_filter = f"{url_filter}{op}{k}:'{arg}'"
    raw_res = http_request(
        "GET", "/devices/queries/devices/v1", params={"filter": url_filter, "limit": limit, "offset": offset, "sort": sort}
    )
    device_ids = raw_res.get("resources")
    if not device_ids:
        return None
    demisto.debug(f"number of devices returned from the api call is: {len(device_ids)}")
    return http_request("POST", "/devices/entities/devices/v2", json={"ids": device_ids})


def behavior_to_entry_context(behavior):
    """
    Transforms a behavior to entry context representation
    :param behavior: Behavior dict in the format of crowdstrike's API response
    :return: Behavior in entry context representation
    """
    raw_entry = get_trasnformed_dict(behavior, DETECTIONS_BEHAVIORS_KEY_MAP)
    split_key_map = DETECTIONS_BEHAVIORS_SPLIT_KEY_MAP
    raw_entry.update(extract_transformed_dict_with_split(behavior, split_key_map))
    return raw_entry


def resolve_detection(ids, status, assigned_to_uuid, username, show_in_ui, comment, tag):
    """
    Sends a resolve detection request
    :param ids: Single or multiple ids in an array string format.
    :param status: New status of the detection.
    :param assigned_to_uuid: uuid to assign the detection to.
    :param username: Username to assign the detection to.
    :param show_in_ui: Boolean flag in string format (true/false).
    :param comment: Optional comment to add to the detection.
    :param The tag to add.
    :return: Resolve detection response json
    """
    payload = {"ids": ids}
    if status:
        payload["status"] = status
    if assigned_to_uuid:
        payload["assigned_to_uuid"] = assigned_to_uuid
    if show_in_ui:
        payload["show_in_ui"] = show_in_ui
    if comment:
        payload["comment"] = comment
    demisto.debug(f"in resolve_detection: {payload=}")
    # modify the payload to match the Raptor API
    ids = payload.pop("ids")
    payload["assign_to_uuid"] = payload.pop("assigned_to_uuid") if "assigned_to_uuid" in payload else None
    payload["assign_to_user_id"] = username if username else None
    payload["update_status"] = payload.pop("status") if "status" in payload else None
    payload["append_comment"] = payload.pop("comment") if "comment" in payload else None
    if tag:
        payload["add_tag"] = tag

    data = json.dumps(resolve_detections_prepare_body_request(ids, payload))
    url = "/alerts/entities/alerts/v3"
    return http_request("PATCH", url, data=data)


def contain_host(ids):
    """
    Contains host(s) with matching ids
    :param ids: IDs of host to contain
    :return: Contain host response json
    """
    payload = {"ids": ids}
    data = json.dumps(payload)
    params = {"action_name": "contain"}
    return http_request("POST", "/devices/entities/devices-actions/v2", data=data, params=params)


def lift_host_containment(ids, action_name: str = "lift_containment"):
    """
    Lifts off containment from host(s) with matching ids
    :param ids: IDs of host to lift off containment from
    :param action_name: The action to perform. Either 'lift_containment' or 'lift_filesystem_containment_all'.
    :return: Lift off containment response json
    """
    payload = {"ids": ids}
    data = json.dumps(payload)
    params = {"action_name": action_name}
    return http_request("POST", "/devices/entities/devices-actions/v2", data=data, params=params)


def timestamp_length_equalization(timestamp1, timestamp2):
    """
        Makes sure the timestamps are of the same length.
    Args:
        timestamp1: First timestamp to compare.
        timestamp2: Second timestamp to compare.
    Returns:
        the two timestamps in the same length (the longer one)
    """
    diff_len = len(str(timestamp1)) - len(str(timestamp2))

    # no difference in length
    if diff_len == 0:
        return int(timestamp1), int(timestamp2)

    # length of timestamp1 > timestamp2
    if diff_len > 0:
        ten_times = pow(10, diff_len)
        timestamp2 = int(timestamp2) * ten_times

    # length of timestamp2 > timestamp1
    else:
        ten_times = pow(10, diff_len * -1)
        timestamp1 = int(timestamp1) * ten_times

    return int(timestamp1), int(timestamp2)


def change_host_group(
    is_post: bool,
    host_group_id: str | None = None,
    name: str | None = None,
    group_type: str | None = None,
    description: str | None = None,
    assignment_rule: str | None = None,
) -> dict:
    method = "POST" if is_post else "PATCH"
    data = {
        "resources": [
            {
                "id": host_group_id,
                "name": name,
                "description": description,
                "group_type": group_type,
                "assignment_rule": assignment_rule,
            }
        ]
    }
    response = http_request(method=method, url_suffix="/devices/entities/host-groups/v1", json=data)
    return response


def change_host_group_members(action_name: str, host_group_id: str, host_ids: list[str]) -> dict:
    allowed_actions = {"add-hosts", "remove-hosts"}
    if action_name not in allowed_actions:
        raise DemistoException(f"CrowdStrike Falcon error: action name should be in {allowed_actions}")
    data = {"action_parameters": [{"name": "filter", "value": f"(device_id:{host_ids!s})"}], "ids": [host_group_id]}
    response = http_request(
        method="POST", url_suffix="/devices/entities/host-group-actions/v1", params={"action_name": action_name}, json=data
    )
    return response


def host_group_members(filter: str | None, host_group_id: str | None, limit: str | None, offset: str | None, sort: str | None):
    params = {"id": host_group_id, "filter": filter, "offset": offset, "limit": limit, "sort": sort}
    response = http_request(method="GET", url_suffix="/devices/combined/host-group-members/v1", params=params)
    return response


def update_detection_request(ids: list[str], status: str) -> dict:
    list_of_stats = STATUS_LIST_FOR_MULTIPLE_DETECTION_TYPES
    if status not in list_of_stats:
        raise DemistoException(f"CrowdStrike Falcon Error: Status given is {status} and it is not in {list_of_stats}")
    return resolve_detection(
        ids=ids, status=status, assigned_to_uuid=None, username=None, show_in_ui=None, comment=None, tag=None
    )


def update_request_for_multiple_detection_types(ids: list[str], status: str) -> dict:
    """
    Manage the status to send to update to for IDP/Mobile detections.
    :type ids: ``list``
    :param ids: The list of ids to update.
    :type status: ``str``
    :param status: The new status to set.
    :return: The response.
    :rtype ``dict``
    """
    if status not in STATUS_LIST_FOR_MULTIPLE_DETECTION_TYPES:
        raise DemistoException(
            f"CrowdStrike Falcon Error: Status given is {status} and it is not in {STATUS_LIST_FOR_MULTIPLE_DETECTION_TYPES}"
        )
    return resolve_detections_request(ids=ids, update_status=status)


def list_host_groups(filter: str | None, limit: str | None, offset: str | None) -> dict:
    params = {"filter": filter, "offset": offset, "limit": limit}
    response = http_request(method="GET", url_suffix="/devices/combined/host-groups/v1", params=params)
    return response


def delete_host_groups(host_group_ids: list[str]) -> dict:
    params = {"ids": host_group_ids}
    response = http_request(method="DELETE", url_suffix="/devices/entities/host-groups/v1", params=params)
    return response


def upload_batch_custom_ioc(ioc_batch: list[dict], timeout: float | None = None) -> dict:
    """
    Upload a list of IOC
    """
    payload = {"indicators": ioc_batch}

    return http_request("POST", "/iocs/entities/indicators/v1", json=payload, timeout=timeout)


def create_exclusion(exclusion_type: str, body: dict) -> dict:
    """
    Creates an exclusions based on a given json object.

    Args:
        exclusion_type: The exclusion type can be either ml (machine learning) or IOA`.
        exclusion_ids: A dict contains the exclusion data.
    Returns:
        Info about the created exclusion.
    """
    return http_request(method="POST", url_suffix=f"/policy/entities/{exclusion_type}-exclusions/v1", json=body)


def update_exclusion(exclusion_type: str, body: dict) -> dict:
    """
    Updates an exclusions based on its ID and a given json object.

    Args:
        exclusion_type: The exclusion type can be either ml (machine learning) or IOA`.
        exclusion_ids: A dict contains the exclusion data.
    Returns:
        Info about the updated exclusion.
    """
    return http_request("PATCH", f"/policy/entities/{exclusion_type}-exclusions/v1", json=body)


def delete_exclusion(exclusion_type: str, exclusion_ids: list) -> dict:
    """
    Deletes an exclusions based on its ID.

    Args:
        exclusion_type: The exclusion type can be either ml (machine learning) or IOA`.
        exclusion_ids: A list of exclusion IDs to delete.
    Returns:
        Info about the deleted exclusion.
    """
    return http_request(
        method="DELETE", url_suffix=f'/policy/entities/{exclusion_type}-exclusions/v1{"?ids=" + "&ids=".join(exclusion_ids)}'
    )


def get_exclusions(exclusion_type: str, filter_query: str | None, params: dict) -> dict:
    """
    Returns IDs of exclusions that match the filter / value

    Args:
        exclusion_type: The exclusion type can be either ml (machine learning) or IOA`.
        filter_query: Custom filter, For example `value:'<value>'`.
        params: API query params (sort, limit, offset).
    Returns:
        List of exclusion IDs.
    """
    return http_request(
        method="GET",
        url_suffix=f"/policy/queries/{exclusion_type}-exclusions/v1",
        params=assign_params(filter=filter_query, **params),
    )


def get_exclusion_entities(exclusion_type: str, exclusion_ids: list) -> dict:
    """
    Returns the exclusions based on a list of IDs.

    Args:
        exclusion_type: The exclusion type can be either ml (machine learning) or IOA`.
        exclusion_ids: A list of exclusion IDs to retrieve.
    Returns:
        List of exclusions.
    """
    return http_request(
        method="GET", url_suffix=f'/policy/entities/{exclusion_type}-exclusions/v1{"?ids=" + "&ids=".join(exclusion_ids)}'
    )


def list_quarantined_files_id(files_filter: dict | None, query: dict, pagination: dict) -> dict:
    """
    Returns the files ID's that match the filter / value.

    Args:
        files_filter: The exclusion type can be either ml (machine learning) or IOA`.
        query: The exclusion type can be either ml (machine learning) or IOA`.
        pagination: API query params for pagination (limit, offset).
    Returns:
        list: List of exclusions.
    """

    return http_request(
        method="GET",
        url_suffix="/quarantine/queries/quarantined-files/v1",
        params=assign_params(filter=files_filter, q=build_query_params(query), **pagination),
    )


def list_quarantined_files(ids: list) -> dict:
    """
    Returns the file's metadata based a list of IDs.

    Args:
        ids: A list of the IDs of the files.
    Returns:
        A list contains metadata about the files.
    """
    return http_request(method="POST", url_suffix="/quarantine/entities/quarantined-files/GET/v1", json={"ids": ids})


def apply_quarantined_files_action(body: dict) -> dict:
    """
    Applies action to quarantined files.

    Args:
        body: The request body with the parameters to update.
    Returns:
        A list contains metadata about the updated files.
    """
    return http_request(method="PATCH", url_suffix="/quarantine/entities/quarantined-files/v1", json=body)


""" MIRRORING COMMANDS """


def get_remote_data_command(args: dict[str, Any]):
    """
    get-remote-data command: Returns an updated remote incident or detection.
    Args:
        args:
            id: incident or detection id to retrieve.
            lastUpdate: when was the last time we retrieved data.

    Returns:
        GetRemoteDataResponse object, which contain the incident or detection data to update.
    """
    remote_args = GetRemoteDataArgs(args)
    remote_incident_id = remote_args.remote_incident_id
    reopen_statuses_list = argToList(demisto.params().get("reopen_statuses", ""))
    demisto.debug(f"In get_remote_data_command {reopen_statuses_list=}")

    mirrored_data = {}
    entries: list = []
    try:
        demisto.debug(
            f"Performing get-remote-data command with incident or detection id: {remote_incident_id} "
            f"and last_update: {remote_args.last_update}"
        )
        incident_type = find_incident_type(remote_incident_id)
        demisto.debug(f"Successfully identified incident type: {incident_type} for remote incident id: {remote_incident_id}")
        # for legacy endpoint detections
        if incident_type == IncidentType.LEGACY_ENDPOINT_DETECTION:
            mirrored_data, updated_object = get_remote_detection_data(remote_incident_id)
            if updated_object:
                demisto.debug(f"Update detection {remote_incident_id} with fields: {updated_object}")
                detection_type = "Detection"
                set_xsoar_entries(
                    updated_object, entries, remote_incident_id, detection_type, reopen_statuses_list
                )  # sets in place
        elif incident_type == IncidentType.NGSIEM_CASE:
            mirrored_data, updated_object = get_remote_ngsiem_case_data(remote_incident_id)
            if updated_object:
                demisto.debug(f"Update ngsiem case {remote_incident_id} with fields: {updated_object}")
                set_xsoar_entries(updated_object, entries, remote_incident_id, NGSIEM_CASE, reopen_statuses_list)  # sets in place
        # for endpoint in the new version
        elif incident_type in (
            IncidentType.ENDPOINT_OR_IDP_OR_MOBILE_OR_OFP_DETECTION,
            IncidentType.ON_DEMAND,
            IncidentType.THIRD_PARTY,
            IncidentType.NGSIEM_DETECTION,
            IncidentType.NGSIEM_AUTOMATED_LEAD,
        ):
            mirrored_data, updated_object, detection_type = get_remote_detection_data_for_multiple_types(remote_incident_id)
            if updated_object:
                demisto.debug(f"Update {detection_type} detection {remote_incident_id} with fields: {updated_object}")
                set_xsoar_entries(
                    updated_object, entries, remote_incident_id, detection_type, reopen_statuses_list
                )  # sets in place
        elif incident_type == IncidentType.RECON:
            mirrored_data, updated_object, incident_type = get_remote_recon_data(remote_incident_id)
            if updated_object:
                demisto.debug(f"Recon-Log Update {incident_type} incident {remote_incident_id} with fields: {updated_object}")
                set_xsoar_entries(updated_object, entries, remote_incident_id, incident_type, reopen_statuses_list)
        elif incident_type is None and remote_incident_id.startswith("inc:"):
            demisto.debug(
                f"Skipping get-remote-data for deprecated Endpoint Incident {remote_incident_id}. "
                "Endpoint Incident mirroring is no longer supported."
            )
            return GetRemoteDataResponse(mirrored_object=mirrored_data, entries=entries)
        else:
            # this is here as prints can disrupt mirroring
            raise Exception(f"Executed get-remote-data command with undefined id: {remote_incident_id}")

        if not updated_object:
            demisto.debug(f"No delta was found for detection {remote_incident_id}.")
        return GetRemoteDataResponse(mirrored_object=updated_object, entries=entries)

    except Exception as e:
        demisto.debug(
            f"Error in CrowdStrike Falcon incoming mirror for incident or detection: {remote_incident_id}\n"
            f"Error message: {e!s}"
        )

        if not mirrored_data:
            mirrored_data = {"id": remote_incident_id}
        mirrored_data["in_mirror_error"] = str(e)

        return GetRemoteDataResponse(mirrored_object=mirrored_data, entries=[])


def find_incident_type(remote_incident_id: str):
    if IncidentType.LEGACY_ENDPOINT_DETECTION.value in remote_incident_id:
        return IncidentType.LEGACY_ENDPOINT_DETECTION
    if IncidentType.ENDPOINT_OR_IDP_OR_MOBILE_OR_OFP_DETECTION.value in remote_incident_id:
        return IncidentType.ENDPOINT_OR_IDP_OR_MOBILE_OR_OFP_DETECTION
    if IncidentType.ON_DEMAND.value in remote_incident_id:
        return IncidentType.ON_DEMAND
    if IncidentType.NGSIEM_DETECTION.value in remote_incident_id:
        return IncidentType.NGSIEM_DETECTION
    if IncidentType.THIRD_PARTY.value in remote_incident_id:
        return IncidentType.THIRD_PARTY
    if IncidentType.RECON.value in remote_incident_id:
        return IncidentType.RECON
    if IncidentType.NGSIEM_AUTOMATED_LEAD.value in remote_incident_id:
        return IncidentType.NGSIEM_AUTOMATED_LEAD
    if IncidentType.NGSIEM_CASE.value in remote_incident_id:
        return IncidentType.NGSIEM_CASE
    demisto.debug(f"Unable to determine incident type for remote incident id: {remote_incident_id}")
    return None


def get_remote_ngsiem_case_data(remote_case_id: str):
    """
    Called every time get-remote-data command runs on a NGSIEM case.
    Gets the relevant case entity from the remote system (CrowdStrike Falcon).
    We take from this entity only the relevant incoming mirroring fields, in order to do the mirroring.
    """
    # We remove the prefix IncidentType to make the API call, since the CS API does not recognize our internal prefix
    original_remote_case_id = remote_case_id.replace(f"{IncidentType.NGSIEM_CASE.value}:", "", 1)
    mirrored_case_list = get_cases_details([original_remote_case_id])
    if not mirrored_case_list:
        raise DemistoException(f"Could not find ngsiem case with {original_remote_case_id=}")
    mirrored_case = mirrored_case_list[0]
    updated_object = {"incident_type": NGSIEM_CASE}
    set_updated_object(updated_object, mirrored_case, NGSIEM_MIRRORING_FIELDS)
    return mirrored_case, updated_object


def get_remote_detection_data(remote_incident_id: str):
    """
    Called every time get-remote-data command runs on an detection.
    Gets the relevant detection entity from the remote system (CrowdStrike Falcon). The remote system returns a list with this
    entity in it. We take from this entity only the relevant incoming mirroring fields, in order to do the mirroring.
    """
    mirrored_data_list = get_detections_entities([remote_incident_id]).get("resources", [])  # a list with one dict in it
    mirrored_data = mirrored_data_list[0]
    # severity key name is different in the raptor version
    severity = mirrored_data.get("severity_name")
    mirrored_data["severity"] = severity_string_to_int(severity)
    demisto.debug(f"In get_remote_detection_data {remote_incident_id=} {mirrored_data=}")

    incoming_args = CS_FALCON_DETECTION_INCOMING_ARGS
    updated_object: dict[str, Any] = {"incident_type": "detection"}
    set_updated_object(updated_object, mirrored_data, incoming_args)
    demisto.debug(f"After set_updated_object {updated_object=}")
    return mirrored_data, updated_object


def get_remote_detection_data_for_multiple_types(remote_incident_id):
    """
    Gets the relevant detection entity from the remote system (CrowdStrike Falcon).
    This function handles the following detection types:
    - IDP (Identity Protection)
    - Mobile
    - Detection (not legacy)
    - OFP (Other File Protection)
    - ODS (On-Demand Scans)
    - NGSIEM (Next-Generation Security Information and Event Management)
    - THIRD PARTY Detection

    :type remote_incident_id: ``str``
    :param remote_incident_id: The incident id to return its information.

    :return: The detection entity.
    :rtype ``dict``
    :return: The object with the updated fields.
    :rtype ``dict``
    :return: The detection type.
    :rtype ``str``
    """
    mirrored_data_list = get_detection_entities([remote_incident_id]).get("resources", [])  # a list with one dict in it
    mirrored_data = mirrored_data_list[0]
    detection_type = ""
    mirroring_fields = ["status"]
    updated_object: dict[str, Any] = {}
    # Check type-based conditions first (more specific) before product-based conditions (more generic).
    # ODS and OFP detections carry product=epp but must be classified by their type, not their product.
    if "ofp" in mirrored_data["type"]:
        updated_object = {"incident_type": OFP_DETECTION}
        detection_type = "ofp"
        mirroring_fields = CS_FALCON_DETECTION_INCOMING_ARGS
    elif "ods" in mirrored_data["type"]:
        updated_object = {"incident_type": ON_DEMAND_SCANS_DETECTION}
        detection_type = "ods"
        mirroring_fields = CS_FALCON_DETECTION_INCOMING_ARGS
    elif "idp" in mirrored_data["product"]:
        updated_object = {"incident_type": IDP_DETECTION}
        detection_type = "IDP"
        mirroring_fields = CS_FALCON_DETECTION_INCOMING_ARGS_IDP
    elif "mobile" in mirrored_data["product"]:
        updated_object = {"incident_type": MOBILE_DETECTION}
        detection_type = "Mobile"
        mirroring_fields.append("mobile_detection_id")
    elif "epp" in mirrored_data["product"]:
        updated_object = {"incident_type": ENDPOINT_DETECTION}
        detection_type = "Detection"
        mirroring_fields = CS_FALCON_DETECTION_INCOMING_ARGS
    elif "ngsiem" in mirrored_data["product"]:
        updated_object = {"incident_type": NGSIEM_DETECTION}
        detection_type = "ngsiem"
        mirroring_fields = CS_FALCON_DETECTION_INCOMING_ARGS
    elif "xdr" in mirrored_data["product"]:
        updated_object = {"incident_type": NGSIEM_INCIDENT}
        detection_type = "xdr"
        mirroring_fields = CS_FALCON_DETECTION_INCOMING_ARGS
    elif "automated-lead" in mirrored_data["product"]:
        updated_object = {"incident_type": NGSIEM_AUTOMATED_LEAD}
        detection_type = "automated-lead"
        mirroring_fields = CS_FALCON_DETECTION_INCOMING_ARGS
    elif "thirdparty" in mirrored_data["product"]:
        updated_object = {"incident_type": THIRD_PARTY_DETECTION}
        detection_type = "thirdparty"
        mirroring_fields = CS_FALCON_DETECTION_INCOMING_ARGS
    set_updated_object(updated_object, mirrored_data, mirroring_fields)
    demisto.debug(f"in get_remote_detection_data_for_multiple_types {mirrored_data=} { mirroring_fields=} {updated_object=}")
    return mirrored_data, updated_object, detection_type


def get_remote_recon_data(remote_incident_id: str):
    """
    Called every time get-remote-data command runs on a Recon notification.
    Gets the relevant Recon notification entity from the remote system (CrowdStrike Falcon).
    We take from this entity only the relevant incoming mirroring fields, in order to do the mirroring.

    :param remote_incident_id: The remote incident ID.
    :return: The mirrored data, the updated object, and the incident type.
    """
    demisto.debug(f"Recon-Log in get_remote_recon_data {remote_incident_id=}")
    remote_id = remote_incident_id.replace(f"{IncidentType.RECON.value}", "", 1)
    mirrored_data_list = get_recon_notifications_detailed([remote_id])
    if not mirrored_data_list:
        raise DemistoException(f"No Recon notification found for ID: {remote_incident_id}")
    mirrored_data = mirrored_data_list[0]
    demisto.debug(f"Recon-Log in get_remote_recon_data {mirrored_data=}")
    updated_object = {"incident_type": RECON_NOTIFICATION}
    set_updated_object(updated_object, mirrored_data, CS_FALCON_RECON_INCOMING_ARGS)
    if "notification.status" in updated_object:
        updated_object["status"] = updated_object["notification.status"]
    demisto.debug(f"Recon-Log in get_remote_recon_data {mirrored_data=} {CS_FALCON_RECON_INCOMING_ARGS=} {updated_object=}")
    return mirrored_data, updated_object, RECON_NOTIFICATION


def update_remote_recon_notification(delta: Dict[str, Any], inc_status: int, remote_incident_id: str) -> str:
    """
    Updates the status of a CrowdStrike Falcon Recon Notification via PATCH API call (Mirror Out)
    using the generic http_request function.

    :type delta: ``dict``
    :param delta: Dictionary of fields changed in the local XSOAR incident.
    :type inc_status: ``int``
    :param inc_status: The current status of the local XSOAR incident (0=Closed, 1=Active).
    :type remote_incident_id: ``str``
    :param remote_incident_id: The ID of the Recon Notification in CrowdStrike.
    :return: The API response payload on success, or empty string if no relevant change found.
    :type: ``str``
    """
    demisto.debug(f"Recon-Log in update_remote_recon_notification {delta=} {inc_status=} {remote_incident_id=}")
    remote_id = remote_incident_id.replace(f"{IncidentType.RECON.value}", "", 1)
    if inc_status == IncidentStatus.DONE and close_in_cs_falcon(delta):
        demisto.debug(f"Recon-Log Closing Recon Notification: {remote_id} in remote system.")
        close_reason = delta.get("closeReason")
        status = "closed-true-positive" if close_reason in ("True Positive", "Resolved") else "closed-false-positive"
        result = str(patch_remote_entity(remote_id, status=status, is_recon_type=True))
        demisto.debug(f"Recon-Log result closing Recon Notification: {remote_id} in remote system. {result=}")
        return result
    elif "status" in delta:
        demisto.debug(f"Recon-Log Updating Recon Notification: {remote_id} with status: {delta.get('status')} in remote system.")
        result = str(patch_remote_entity(remote_id, status=delta.get("status"), is_recon_type=True))
        demisto.debug(f"Recon-Log result closing Recon Notification: {remote_id} in remote system. {result=}")
        return result
    demisto.debug(f"Recon-Log No relevant change found for Recon Notification: {remote_id}")
    return ""


def get_modified_recon_ids(last_update_timestamp: str) -> List[str]:
    """
    Fetches the IDs of Recon notifications that have been modified (status update)
    since the last synchronization timestamp.

    :param last_update_timestamp: The last update timestamp.
    :return: A list of modified Recon notification IDs.
    """
    mirror_status_filter = (
        f"status:['in-progress','closed-false-positive','closed-true-positive']+updated_date:>'{last_update_timestamp}'"
    )
    demisto.debug(f"Recon-Log get_modified_recon_ids filter: {mirror_status_filter=}")

    try:
        ids, _, _ = recon_notifications_pagination(
            filter=mirror_status_filter,
            api_limit=RECON_API_LIMIT,
            recon_offset=0,
            fetch_limit=MAX_FETCH_RECON,
            is_fetch=False,
        )
        prefixed_incident_ids = [f"{IncidentType.RECON.value}{id}" for id in ids]
        demisto.debug(f"Recon-Log get_modified_recon_ids return: {prefixed_incident_ids}")
        return prefixed_incident_ids

    except Exception as e:
        error_msg = f"Failed to fetch modified Recon IDs. Filter: {mirror_status_filter}. Error: {str(e)}"
        demisto.error(error_msg)
        return []


def set_xsoar_entries(
    updated_object: dict[str, Any], entries: list, remote_detection_id: str, incident_type_name: str, reopen_statuses_list: list
):
    """
    Send the updated object to the relevant status handler

    :type updated_object: ``dict``
    :param updated_object: The updated object.
    :type entries: ``list``
    :param entries: The list of entries to add the new entry into.
    :type remote_detection_id: ``str``
    :param remote_detection_id: the remote detection id
    :type reopen_statuses_list: ``list``
    :param reopen_statuses_list: the set of statuses that should reopen an incident in XSOAR.

    :return: The response.
    :rtype ``dict``
    """
    reopen_statuses_set = {str(status).lower().strip().replace(" ", "_").replace("-", "_") for status in reopen_statuses_list}
    demisto.debug(f"In set_xsoar_entries {reopen_statuses_set=} {remote_detection_id=}")
    if demisto.params().get("close_incident"):
        status = updated_object.get("status", "").lower()
        if status.startswith("closed"):
            close_in_xsoar(entries, remote_detection_id, incident_type_name)
        elif updated_object.get("status", "").lower().replace("-", "_") in reopen_statuses_set:
            reopen_in_xsoar(entries, remote_detection_id, incident_type_name)
        else:
            demisto.debug(
                f"In set_xsoar_entries not closing and not reopening {remote_detection_id=}"
                f" since {updated_object.get('status')=} and {reopen_statuses_set=}."
            )


def close_in_xsoar(entries: list, remote_incident_id: str, incident_type_name: str):
    demisto.debug(f"{incident_type_name} is closed: {remote_incident_id}")
    entries.append(
        {
            "Type": EntryType.NOTE,
            "Contents": {"dbotIncidentClose": True, "closeReason": f"{incident_type_name} was closed on CrowdStrike Falcon"},
            "ContentsFormat": EntryFormat.JSON,
        }
    )


def reopen_in_xsoar(entries: list, remote_incident_id: str, incident_type_name: str):
    demisto.debug(f"{incident_type_name} is reopened: {remote_incident_id}")
    entries.append({"Type": EntryType.NOTE, "Contents": {"dbotIncidentReopen": True}, "ContentsFormat": EntryFormat.JSON})


def set_updated_object(updated_object: dict[str, Any], mirrored_data: dict[str, Any], mirroring_fields: list[str]):
    """
    Sets the updated object (in place) for the incident or detection we want to mirror in, from the mirrored data, according to
    the mirroring fields. In the mirrored data, the mirroring fields might be nested in a dict or in a dict inside a list (if so,
    their name will have a dot in it).
    Note that the fields that we mirror right now may have only one dot in them, so we only deal with this case.

    :param updated_object: The dictionary to set its values, so it will hold the fields we want to mirror in, with their values.
    :param mirrored_data: The data of the incident or detection we want to mirror in.
    :param mirroring_fields: The mirroring fields that we want to mirror in, given according to whether we want to mirror an
        incident or a detection.
    """
    for field in mirroring_fields:
        if mirrored_data.get(field):
            updated_object[field] = mirrored_data.get(field)

        # if the field is not in mirrored_data, it might be a nested field - that has a . in its name
        elif "." in field:
            field_name_parts = field.split(".")
            nested_mirrored_data = mirrored_data.get(field_name_parts[0])

            if isinstance(nested_mirrored_data, list):
                # if it is a list, it should hold a dictionary in it because it is a json structure
                for nested_field in nested_mirrored_data:
                    if nested_field.get(field_name_parts[1]):
                        updated_object[field] = nested_field.get(field_name_parts[1])
                        # finding the field in the first time it is satisfying
                        break
            elif isinstance(nested_mirrored_data, dict) and nested_mirrored_data.get(field_name_parts[1]):
                updated_object[field] = nested_mirrored_data.get(field_name_parts[1])


def get_modified_remote_data_command(args: dict[str, Any]):
    """
    Gets the modified remote incidents and detections IDs.
    Args:
        args:
            last_update: the last time we retrieved modified incidents and detections.

    Returns:
        GetModifiedRemoteDataResponse object, which contains a list of the retrieved incidents and detections IDs.
    """
    remote_args = GetModifiedRemoteDataArgs(args)

    last_update_utc = dateparser.parse(remote_args.last_update, settings={"TIMEZONE": "UTC"})  # convert to utc format
    assert last_update_utc is not None, f"could not parse{remote_args.last_update}"
    last_update_timestamp = last_update_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    demisto.debug(f"Remote arguments last_update in UTC is {last_update_timestamp}")
    fetch_types = demisto.params().get("fetch_incidents_or_detections", "")

    raw_ids = []

    if "Detections" in fetch_types or "Endpoint Detection" in fetch_types:
        raw_ids += get_fetch_detections(last_updated_timestamp=last_update_timestamp, has_limit=False).get("resources", [])
    if IDP_DETECTION_FETCH_TYPE in fetch_types:
        raw_ids += get_detections_ids(
            filter_arg=f"updated_timestamp:>'{last_update_utc.strftime(DETECTION_DATE_FORMAT)}'+product:'idp'"
        ).get("resources", [])

    if MOBILE_DETECTION_FETCH_TYPE in fetch_types:
        raw_ids += get_detections_ids(
            filter_arg=f"updated_timestamp:>'{last_update_utc.strftime(DETECTION_DATE_FORMAT)}'+product:'mobile'"
        ).get("resources", [])
    if ON_DEMAND_SCANS_DETECTION_TYPE in fetch_types:
        raw_ids += get_detections_ids(
            filter_arg=f"updated_timestamp:>'{last_update_utc.strftime(DETECTION_DATE_FORMAT)}'+type:'ods'"
        ).get("resources", [])
    if OFP_DETECTION_TYPE in fetch_types:
        raw_ids += get_detections_ids(
            filter_arg=f"updated_timestamp:>'{last_update_utc.strftime(DETECTION_DATE_FORMAT)}'+type:'ofp'"
        ).get("resources", [])
    if NGSIEM_DETECTION_FETCH_TYPE in fetch_types:
        raw_ids += get_detections_ids(
            filter_arg=f"updated_timestamp:>'{last_update_utc.strftime(DETECTION_DATE_FORMAT)}'+product:'ngsiem'"
        ).get("resources", [])
    if NGSIEM_INCIDENT_FETCH_TYPE in fetch_types:
        demisto.debug("fetching ngsiem incident ids")
        raw_ids += get_detections_ids(
            filter_arg=f"updated_timestamp:>'{last_update_utc.strftime(DETECTION_DATE_FORMAT)}'+product:'xdr'"
        ).get("resources", [])
        demisto.debug(f"new {raw_ids=}")
    if NGSIEM_AUTOMATED_LEADS_FETCH_TYPE in fetch_types:
        raw_ids += get_detections_ids(
            filter_arg=f"updated_timestamp:>'{last_update_utc.strftime(DETECTION_DATE_FORMAT)}'+product:'automated-lead'"
        ).get("resources", [])
    if THIRD_PARTY_DETECTION_FETCH_TYPE in fetch_types:
        raw_ids += get_detections_ids(
            filter_arg=f"updated_timestamp:>'{last_update_utc.strftime(DETECTION_DATE_FORMAT)}'+product:'thirdparty'"
        ).get("resources", [])
    if RECON_FETCH_TYPE in fetch_types:
        raw_ids += get_modified_recon_ids(last_update_timestamp=last_update_timestamp)
    if NGSIEM_CASES_FETCH_TYPE in fetch_types:
        _, case_ids = get_cases_data(
            url_filter=f"updated_timestamp:>'{last_update_utc.strftime(DETECTION_DATE_FORMAT)}'",
            limit=INCIDENTS_PER_FETCH,
            offset=0,
        )
        raw_ids += [f"{IncidentType.NGSIEM_CASE.value}:{case_id}" for case_id in case_ids]

    modified_ids_to_mirror = list(map(str, raw_ids))
    demisto.debug(f"All ids to mirror in are: {modified_ids_to_mirror}")
    return GetModifiedRemoteDataResponse(modified_ids_to_mirror)


def update_remote_system_command(args: dict[str, Any]) -> str:
    """
    Mirrors out local changes to the remote system.
    Args:
        args: A dictionary containing the data regarding a modified incident, including: data, entries, incident_changed,
         remote_incident_id, inc_status, delta

    Returns:
        The remote incident id that was modified. This is important when the incident is newly created remotely.
    """
    parsed_args = UpdateRemoteSystemArgs(args)
    delta = parsed_args.delta
    remote_incident_id = parsed_args.remote_incident_id
    demisto.debug(f"Got the following data {parsed_args.data}, and delta {delta} for the following {remote_incident_id=}.")
    if delta:
        demisto.debug(f"Got the following delta keys {list(delta.keys())}.")

    try:
        incident_type = find_incident_type(remote_incident_id)
        demisto.debug(f"Successfully identified incident type: {incident_type} for remote incident id: {remote_incident_id}")
        if parsed_args.incident_changed:
            if incident_type in (IncidentType.ON_DEMAND, IncidentType.LEGACY_ENDPOINT_DETECTION):
                result = update_remote_detection(delta, parsed_args.inc_status, remote_incident_id)
                if result:
                    demisto.debug(f"Detection updated successfully. Result: {result}")

            elif incident_type in (
                IncidentType.ENDPOINT_OR_IDP_OR_MOBILE_OR_OFP_DETECTION,
                IncidentType.NGSIEM_DETECTION,
                IncidentType.THIRD_PARTY,
                IncidentType.NGSIEM_AUTOMATED_LEAD,
            ):
                result = update_remote_for_multiple_detection_types(delta, parsed_args.inc_status, remote_incident_id)
                if result:
                    demisto.debug(f"IDP/Mobile/NGSIEM/Third Party Detection updated successfully. Result: {result}")
            elif incident_type == IncidentType.NGSIEM_CASE:
                result = update_remote_ngsiem_case(delta, parsed_args.inc_status, remote_incident_id)
                if result:
                    demisto.debug(f"NGSIEM case updated successfully. Result: {result}")
            elif incident_type == IncidentType.RECON:
                result = update_remote_recon_notification(delta, parsed_args.inc_status, remote_incident_id)
                if result:
                    demisto.debug(f"Recon-Log Recon notification updated successfully. Result: {result}")
            elif incident_type is None and remote_incident_id.startswith("inc:"):
                demisto.debug(
                    f"Skipping update-remote-system for deprecated Endpoint Incident {remote_incident_id}. "
                    "Endpoint Incident mirroring is no longer supported."
                )
            else:
                raise Exception(f"Executed update-remote-system command with undefined id: {remote_incident_id}")

        else:
            demisto.debug(f"Skipping updating remote incident or detection {remote_incident_id} as it didn't change.")

    except Exception as e:
        demisto.error(
            f"Error in CrowdStrike Falcon outgoing mirror for incident or detection {remote_incident_id}. "
            f"Error message: {e!s}"
        )

    return remote_incident_id


def close_in_cs_falcon(delta: dict[str, Any]) -> bool:
    """
    Closing in the remote system should happen only when both:
        1. The user asked for it
        2. One of the closing fields appears in the delta

    The second is mandatory so we will not send a closing request at all of the mirroring requests that happen after closing an
    incident (in case where the incident is updated so there is a delta, but it is not the status that was changed).
    """
    closing_fields = {"closeReason", "closingUserId", "closeNotes"}
    return demisto.params().get("close_in_cs_falcon") and any(field in delta for field in closing_fields)


def update_remote_detection(delta, inc_status: IncidentStatus, detection_id: str) -> str:
    if inc_status == IncidentStatus.DONE and close_in_cs_falcon(delta):
        demisto.debug(f"Closing detection with remote ID {detection_id} in remote system.")
        return str(update_detection_request([detection_id], "closed"))

    # status field in CS Falcon is mapped to State field in XSOAR
    elif "status" in delta:
        demisto.debug(f'Detection with remote ID {detection_id} status will change to "{delta.get("status")}" in remote system.')
        return str(update_detection_request([detection_id], delta.get("status")))

    return ""


def update_remote_ngsiem_case(delta, inc_status: IncidentStatus, ngsiem_case_id: str) -> str:
    """
    Sends the request to update the relevant NGSIEM case entity.
    :type delta: ``dict``
    :param delta: The modified fields.
    :type inc_status: ``IncidentStatus``
    :param inc_status: The NGSIEM case status.
    :type ngsiem_case_id: ``str``
    :param ngsiem_case_id: The NGSIEM case ID to update.
    :return: The response.
    :rtype ``str``
    """
    remote_id = ngsiem_case_id.replace(f"{IncidentType.NGSIEM_CASE.value}:", "", 1)
    if inc_status == IncidentStatus.DONE and close_in_cs_falcon(delta):
        demisto.debug(f"Closing case with remote ID {remote_id} in remote system.")
        return str(patch_remote_entity(remote_id, status="closed"))
    elif "status" in delta:
        return str(patch_remote_entity(remote_id, status=delta.get("status")))
    return ""


def update_remote_for_multiple_detection_types(delta, inc_status: IncidentStatus, detection_id: str) -> str:
    """
    Sends the request to update the relevant IDP/Mobile/NGSIEM/Third Party/Recon Notifications entity.

    :type delta: ``dict``
    :param delta: The modified fields.
    :type inc_status: ``IncidentStatus``
    :param inc_status: The IDP/Mobile/NGSIEM/Third Party/Recon Notifications status.
    :type detection_id: ``str``
    :param detection_id: The IDP/Mobile/NGSIEM/Third Party/Recon Notifications ID to update.
    """
    if inc_status == IncidentStatus.DONE and close_in_cs_falcon(delta):
        demisto.debug(
            f"Closing IDP/Mobile/NGSIEM/Third Party/Recon Notifications with remote ID {detection_id} in remote system."
        )
        return str(update_request_for_multiple_detection_types([detection_id], "closed"))

    # status field in CS Falcon is mapped to State field in XSOAR
    elif "status" in delta:
        demisto.debug(f'Detection with remote ID {detection_id} status will change to "{delta.get("status")}" in remote system.')
        return str(update_request_for_multiple_detection_types([detection_id], delta.get("status")))

    return ""


def get_mapping_fields_command() -> GetMappingFieldsResponse:
    """
    Returns the list of fields to map in outgoing mirroring, for incidents and detections.
    """
    mapping_response = GetMappingFieldsResponse()

    # Supported only in the new version (Raptor) and not in the legacy version
    detection_types = [
        "CrowdStrike Falcon Detection",
        "CrowdStrike Falcon OFP Detection",
        "CrowdStrike Falcon On-Demand Scans Detection",
    ]

    for detection_type in detection_types:
        detection_type_scheme = SchemeTypeMapping(type_name=detection_type)
        for argument, description in CS_FALCON_DETECTION_OUTGOING_ARGS.items():
            detection_type_scheme.add_field(name=argument, description=description)
        mapping_response.add_scheme_type(detection_type_scheme)
    return mapping_response


""" COMMANDS FUNCTIONS """


def migrate_last_run(last_run: dict[str, str] | list[dict], is_fetch_events: bool = False) -> list[dict]:
    """This function migrated from old last run object to new last run object

    Args:
        last_run (dict[str, str]): Old last run object.

    Returns:
        list[dict]: New last run object.
    """
    if isinstance(last_run, list):
        return last_run
    else:
        updated_last_run_detections: dict[str, str | None] = {}
        if (detection_time := last_run.get("first_behavior_detection_time")) and (
            detection_time_date := dateparser.parse(detection_time)
        ):
            updated_last_run_detections["time"] = detection_time_date.strftime(DATE_FORMAT)

        updated_last_run_incidents: dict[str, str | None] = {}
        if (incident_time := last_run.get("first_behavior_incident_time")) and (
            incident_time_date := dateparser.parse(incident_time)
        ):
            updated_last_run_incidents["time"] = incident_time_date.strftime(DATE_FORMAT)

        last_run_length = TOTAL_FETCH_TYPE_XSIAM if is_fetch_events else TOTAL_FETCH_TYPE_XSOAR
        result = [updated_last_run_detections, updated_last_run_incidents]
        current_length = len(result)
        result.extend([{} for _ in range(last_run_length - current_length)])
        return result


def fetch_endpoint_detections(current_fetch_info_detections, look_back, is_fetch_events):
    """
    Fetch detections from CrowdStrike Falcon api.

    Args:
        current_fetch_info_detections (dict): The last_run for detection fetch type, Contains information about the last fetch run
        look_back (int): Number of days to look back for detection
        is_fetch_events: Flag to determine whether it's for fetch-events command (XSIAM) or fetch-incidents command (XSOAR).

    Returns:
        tuple: A tuple containing a list of detections and the updated fetch information dictionary.
    """
    detections = []
    # The configured per-run limit (10000 for XSIAM, "Max incidents per fetch" for XSOAR).
    base_fetch_limit = MAX_FETCH_DETECTION_PER_API_CALL if is_fetch_events else INCIDENTS_PER_FETCH

    detections_offset: int = current_fetch_info_detections.get("offset") or 0
    start_fetch_time, end_fetch_time = get_fetch_run_time_range(
        last_run=current_fetch_info_detections, first_fetch=FETCH_TIME, look_back=look_back, date_format=DETECTION_DATE_FORMAT
    )
    fetch_limit = current_fetch_info_detections.get("limit") or base_fetch_limit
    incident_type = "detection"

    # The API rejects requests where offset + limit exceeds MAX_FETCH_SIZE. With look_back, fetch_limit can grow
    # past that bound, so cap the value sent to the API while keeping fetch_limit for dedup and last_run bookkeeping.
    api_limit = min(fetch_limit, MAX_FETCH_SIZE - detections_offset)

    fetch_query = demisto.params().get("fetch_query")
    if fetch_query:
        fetch_query = f"(created_timestamp:>'{start_fetch_time}')+({fetch_query})"
        response = get_fetch_detections(filter_arg=fetch_query, limit=api_limit, offset=detections_offset)
    else:
        response = get_fetch_detections(last_created_timestamp=start_fetch_time, limit=api_limit, offset=detections_offset)

    detections_ids: list[dict] = demisto.get(response, "resources", [])
    total_detections = demisto.get(response, "meta.pagination.total")
    detections_offset = calculate_new_offset(detections_offset, len(detections_ids), total_detections)
    if detections_offset:
        if detections_offset + fetch_limit > MAX_FETCH_SIZE:
            demisto.debug(
                f"CrowdStrikeFalconMsg: The new offset: {detections_offset} + limit: {fetch_limit} reached "
                f"{MAX_FETCH_SIZE}, resetting the offset to 0"
            )
            detections_offset = 0
        demisto.debug(f"CrowdStrikeFalconMsg: The new detections offset is {detections_offset}")
    raw_res = get_detections_entities(detections_ids)

    if raw_res is not None and "resources" in raw_res:
        full_detections = demisto.get(raw_res, "resources")
        # detection_id is for the old version of the API, composite_id is for the new version (Raptor)
        for detection in full_detections:
            detection_id = detection.get("composite_id")
            detection["incident_type"] = incident_type
            demisto.debug(
                f"CrowdStrikeFalconMsg: Detection {detection_id} "
                f"was fetched which was created in {detection['created_timestamp']}"
            )
            incident = detection_to_incident(detection, is_fetch_events=is_fetch_events)
            detections.append(incident)

    detections = filter_incidents_by_duplicates_and_limit(
        incidents_res=detections, last_run=current_fetch_info_detections, fetch_limit=fetch_limit, id_field="name"
    )

    for detection in detections:
        occurred = dateparser.parse(detection["occurred"])
        if occurred:
            detection["occurred"] = occurred.strftime(DETECTION_DATE_FORMAT)
            demisto.debug(f"CrowdStrikeFalconMsg: Detection {detection['name']} occurred at {detection['occurred']}")

    current_fetch_info_detections = update_last_run_object(
        last_run=current_fetch_info_detections,
        incidents=detections,
        fetch_limit=base_fetch_limit,
        start_fetch_time=start_fetch_time,
        end_fetch_time=end_fetch_time,
        look_back=look_back,
        created_time_field="occurred",
        id_field="name",
        date_format=DETECTION_DATE_FORMAT,
        new_offset=detections_offset,
    )
    demisto.debug(f"CrowdStrikeFalconMsg: Ending fetch endpoint_detections. Fetched {len(detections) if detections else 0}")

    return detections, current_fetch_info_detections


def fetch_iom_incidents(iom_last_run):
    demisto.debug("Fetching Indicator of Misconfiguration incidents")
    demisto.debug(f"{iom_last_run=}")
    fetch_query = demisto.params().get("iom_fetch_query", "")
    validate_iom_fetch_query(iom_fetch_query=fetch_query)

    last_resource_ids, iom_next_token, last_scan_time, first_fetch_timestamp = get_current_fetch_data(
        last_run_object=iom_last_run,
        date_format=IOM_DATE_FORMAT,
        last_date_key="last_scan_time",
        next_token_key="iom_next_token",
        last_fetched_ids_key="last_resource_ids",
    )
    filter = create_iom_filter(
        is_paginating=bool(iom_next_token),
        last_fetch_filter=iom_last_run.get("last_fetch_filter", ""),
        last_scan_time=last_scan_time,
        first_fetch_timestamp=first_fetch_timestamp,
        configured_fetch_query=fetch_query,
    )
    demisto.debug(f"IOM {filter=}")
    iom_resource_ids, iom_new_next_token = iom_ids_pagination(
        filter=filter, iom_next_token=iom_next_token, fetch_limit=INCIDENTS_PER_FETCH, api_limit=500
    )
    demisto.debug(f'Fetched the following IOM resource IDS: {", ".join(iom_resource_ids)}')
    iom_incidents, fetched_resource_ids, new_scan_time = parse_ioa_iom_incidents(
        fetched_data=get_iom_resources(iom_resource_ids=iom_resource_ids),
        last_date=last_scan_time,
        last_fetched_ids=last_resource_ids,
        date_key="scan_time",
        id_key="id",
        date_format=IOM_DATE_FORMAT,
        is_paginating=bool(iom_new_next_token or iom_next_token),
        to_incident_context=iom_resource_to_incident,
        incident_type="iom_configurations",
    )

    iom_last_run = {
        "iom_next_token": iom_new_next_token,
        "last_scan_time": new_scan_time,
        "last_fetch_filter": filter,
        "last_resource_ids": fetched_resource_ids or last_resource_ids,
    }

    return iom_incidents, iom_last_run


def set_last_run_per_type(last_run: list, index: LastRunIndex, data: dict, is_fetch_events=False) -> None:
    """
    Safely set the specific sub last_run dictionary in the main last_run list.

    Args:
        last_run: The last_run list of dictionaries, where each index represents a last_run object for different fetch type.
        fetch_type: The fetch type index enum
        data: The data to set for the specified fetch type
        is_fetch_events: Flag to determine whether it's for fetch-events command (XSIAM) or fetch-incidents command (XSOAR).

    Returns:
        The updated last_run list.
    """
    demisto.debug(f"CrowdStrikeFalconMsg: set_last_run_per_type with {index=}")
    if not isinstance(data, dict):
        return_error(f"Invalid data type : last_run is a list of dictionary, expected dictionary, got {type(data).__name__}")
    last_run_length = TOTAL_FETCH_TYPE_XSIAM if is_fetch_events else TOTAL_FETCH_TYPE_XSOAR
    if index >= last_run_length:
        return_error(f"Invalid last_run index {index}, cannot exceed {last_run_length - 1}")
    if index < 0:
        return_error(f"Invalid last_run index {index}, index cannot be negative")
    # Extend the list if necessary to accommodate the fetch_type index
    while len(last_run) <= index:
        last_run.append({})
    last_run[index] = data
    demisto.debug(f"CrowdStrikeFalconMsg: {last_run}")


def get_last_run_per_type(last_run: list, fetch_type: LastRunIndex) -> dict:
    """
    Safely get the specific sub last_run dictionary from the main last_run list.

    Args:
        last_run: The last_run list of dictionaries, where each index represents a last_run object for different fetch type.
        fetch_type: The fetch type index enum
        default: Default value if not present (defaults to empty dict)

    Returns:
        The last_run dict from the list for the requested type.
    """

    if len(last_run) <= fetch_type:
        return {}

    return last_run[fetch_type]


def fetch_items(command="fetch-incidents"):
    """
    Fetch incidents or events from CrowdStrike Falcon based on configuration.

    Args:
        command (str): Either 'fetch-incidents' or 'fetch-events'

    Returns:
        tuple: (last_run, items) where last_run is the updated state and items are the fetched incidents/events
    """

    is_fetch_events = command == "fetch-events"
    items = []
    params = demisto.params()

    # Initialize and migrate last_run
    last_run = demisto.getLastRun()
    last_run_length = TOTAL_FETCH_TYPE_XSIAM if is_fetch_events else TOTAL_FETCH_TYPE_XSOAR
    if not last_run:
        last_run = [{} for _ in range(last_run_length)]
    last_run = migrate_last_run(last_run, is_fetch_events)

    # last_run objects - common for fetch_incident and fetch_events
    detections_last_run: dict = get_last_run_per_type(last_run, LastRunIndex.DETECTIONS)
    idp_detections_last_run: dict = get_last_run_per_type(last_run, LastRunIndex.IDP_DETECTIONS)
    mobile_detections_last_run: dict = get_last_run_per_type(last_run, LastRunIndex.MOBILE_DETECTIONS)
    on_demand_detections_last_run: dict = get_last_run_per_type(last_run, LastRunIndex.ON_DEMAND_DETECTIONS)
    ofp_detection_last_run: dict = get_last_run_per_type(last_run, LastRunIndex.OFP_DETECTION)

    # last_run objects - fetch types only for fetch-incidents
    iom_last_run: dict[str, Any] = {}
    ioa_last_run: dict[str, Any] = {}
    third_party_detection_last_run: dict[str, Any] = {}
    ngsiem_detection_last_run: dict[str, Any] = {}
    recon_last_run: dict[str, Any] = {}
    ngsiem_incident_last_run: dict[str, Any] = {}
    ngsiem_automated_lead_last_run: dict[str, Any] = {}
    ngsiem_case_last_run: dict[str, Any] = {}

    if is_fetch_events:
        fetch_incidents_or_detections = params.get("fetch_events_or_detections", "")
        look_back = int(params.get("look_back_xsiam") or 2)
    else:
        fetch_incidents_or_detections = params.get("fetch_incidents_or_detections", "")
        look_back = int(params.get("look_back") or 2)

        # last_run object - Only for fetch_incident
        iom_last_run = get_last_run_per_type(last_run, LastRunIndex.IOM)
        ioa_last_run = get_last_run_per_type(last_run, LastRunIndex.IOA)
        third_party_detection_last_run = get_last_run_per_type(last_run, LastRunIndex.THIRD_PARTY_DETECTIONS)
        ngsiem_detection_last_run = get_last_run_per_type(last_run, LastRunIndex.NGSIEM_DETECTIONS)
        recon_last_run = get_last_run_per_type(last_run, LastRunIndex.RECON_NOTIFICATIONS)
        ngsiem_incident_last_run = get_last_run_per_type(last_run, LastRunIndex.NGSIEM_INCIDENTS)
        ngsiem_automated_lead_last_run = get_last_run_per_type(last_run, LastRunIndex.NGSIEM_AUTOMATED_LEADS)
        ngsiem_case_last_run = get_last_run_per_type(last_run, LastRunIndex.NGSIEM_CASES)

    demisto.debug(f"CrowdstrikeFalconMsg: Selected fetch types: {fetch_incidents_or_detections}")

    # Fetch Endpoint Detections
    if is_detection_fetch_type_selected(selected_types=fetch_incidents_or_detections):
        # if "Detections" in fetch_incidents_or_detections or "Endpoint Detection" in fetch_incidents_or_detections:
        demisto.debug("CrowdStrikeFalconMsg: Start fetch Detections")
        demisto.debug(f"CrowdStrikeFalconMsg: Current detections_last_run object: {detections_last_run}")

        fetched_detections, detections_last_run = fetch_endpoint_detections(detections_last_run, look_back, is_fetch_events)
        items.extend(fetched_detections)

    # Fetch IDP Detections
    if IDP_DETECTION_FETCH_TYPE in fetch_incidents_or_detections:
        demisto.debug("CrowdStrikeFalconMsg: Start fetch IDP Detection")
        demisto.debug(f"CrowdStrikeFalconMsg: Current IDP Detection last_run object: {idp_detections_last_run}")

        fetched_idp_detections, idp_detections_last_run = fetch_detections_by_product_type(
            idp_detections_last_run,
            look_back=look_back,
            fetch_query=params.get("idp_detections_fetch_query", ""),
            detections_type=IDP_DETECTION,
            product_type="idp",
            detection_name_prefix=IDP_DETECTION_FETCH_TYPE,
            start_time_key="created_timestamp",
            is_fetch_events=is_fetch_events,
        )
        items.extend(fetched_idp_detections)

    # Fetch Mobile Detections
    if MOBILE_DETECTION_FETCH_TYPE in fetch_incidents_or_detections:
        demisto.debug("CrowdStrikeFalconMsg: Start fetch Mobile Detection")
        demisto.debug(f"CrowdStrikeFalconMsg: Current Mobile Detection last_run object: {mobile_detections_last_run}")

        fetched_mobile_detections, mobile_detections_last_run = fetch_detections_by_product_type(
            mobile_detections_last_run,
            look_back=look_back,
            fetch_query=params.get("mobile_detections_fetch_query", ""),
            detections_type=MOBILE_DETECTION,
            product_type="mobile",
            detection_name_prefix=MOBILE_DETECTION_FETCH_TYPE,
            start_time_key="timestamp",
            is_fetch_events=is_fetch_events,
        )
        items.extend(fetched_mobile_detections)

    # Fetch On-Demand Scan Detections
    if ON_DEMAND_SCANS_DETECTION_TYPE in fetch_incidents_or_detections:
        demisto.debug("CrowdStrikeFalconMsg: Start fetch ODS Detection")
        demisto.debug(f"CrowdStrikeFalconMsg: Current ODS Detection last_run object: {on_demand_detections_last_run}")

        fetched_on_demand_detections, on_demand_detections_last_run = fetch_detections_by_product_type(
            on_demand_detections_last_run,
            look_back=look_back,
            fetch_query=params.get("on_demand_fetch_query", ""),
            detections_type=ON_DEMAND_SCANS_DETECTION,
            product_type="ods",
            detection_name_prefix=ON_DEMAND_SCANS_DETECTION_TYPE,
            start_time_key="created_timestamp",
            is_fetch_events=is_fetch_events,
        )
        items.extend(fetched_on_demand_detections)

    # Fetch OFP Detections
    if OFP_DETECTION_TYPE in fetch_incidents_or_detections:
        demisto.debug("CrowdStrikeFalconMsg: Start fetch OFP Detection")
        demisto.debug(f"CrowdStrikeFalconMsg: Current OFP Detection last_run object: {ofp_detection_last_run}")

        fetched_ofp_detections, ofp_detection_last_run = fetch_detections_by_product_type(
            ofp_detection_last_run,
            look_back=look_back,
            fetch_query=params.get("ofp_detection_fetch_query", ""),
            detections_type=OFP_DETECTION,
            product_type="ofp",
            detection_name_prefix=OFP_DETECTION_TYPE,
            start_time_key="created_timestamp",
            is_fetch_events=is_fetch_events,
        )
        items.extend(fetched_ofp_detections)

    if NGSIEM_INCIDENT_FETCH_TYPE in fetch_incidents_or_detections:
        demisto.debug("CrowdstrikeFalconMsg: Start fetch NGSIEM Incident Detection")
        demisto.debug(f"CrowdStrikeFalconMsg: Current NGSIEM Incident last_run_object: {ngsiem_incident_last_run}")

        fetched_ngsiem_incidents, ngsiem_incident_last_run = fetch_detections_by_product_type(
            ngsiem_incident_last_run,
            look_back=look_back,
            fetch_query=params.get("ngsiem_incidents_fetch_query", ""),
            detections_type=NGSIEM_INCIDENT,
            product_type="xdr",
            detection_name_prefix=NGSIEM_INCIDENT_FETCH_TYPE,
            start_time_key="created_timestamp",
            is_fetch_events=False,
        )
        items.extend(fetched_ngsiem_incidents)

    if NGSIEM_AUTOMATED_LEADS_FETCH_TYPE in fetch_incidents_or_detections:
        demisto.debug("CrowdstrikeFalconMsg: Start fetch NGSIEM Automated Lead")
        demisto.debug(f"CrowdStrikeFalconMsg: Current NGSIEM Automated Lead last_run_object: {ngsiem_automated_lead_last_run}")

        fetched_ngsiem_automated_leads, ngsiem_automated_lead_last_run = fetch_detections_by_product_type(
            ngsiem_automated_lead_last_run,
            look_back=look_back,
            fetch_query=params.get("automated_leads_fetch_query", ""),
            detections_type=NGSIEM_AUTOMATED_LEAD,
            product_type="automated-lead",
            detection_name_prefix=NGSIEM_AUTOMATED_LEADS_FETCH_TYPE,
            start_time_key="created_timestamp",
            is_fetch_events=False,
        )
        demisto.debug(f"Extending items with Automated Leads: {fetched_ngsiem_automated_leads}")
        items.extend(fetched_ngsiem_automated_leads)

    if NGSIEM_CASES_FETCH_TYPE in fetch_incidents_or_detections:
        demisto.debug("CrowdstrikeFalconMsg: Start fetch NGSIEM Cases")
        demisto.debug(f"CrowdStrikeFalconMsg: Current NGSIEM Cases last_run_object: {ngsiem_case_last_run}")

        fetched_ngsiem_cases, ngsiem_case_last_run = fetch_ngsiem_cases(
            ngsiem_case_last_run, look_back, params.get("ngsiem_cases_fetch_query", "")
        )
        items.extend(fetched_ngsiem_cases)

    # Fetch Indicators of Misconfiguration (IOM) - supported for fetch-incidents command only.
    if not is_fetch_events and IOM_FETCH_TYPE in fetch_incidents_or_detections:
        demisto.debug("CrowdStrikeFalconMsg: Start fetch IOM")
        demisto.debug(f"CrowdStrikeFalconMsg: Current IOM last_run object: {iom_last_run}")

        fetched_iom_incidents, iom_last_run = fetch_iom_incidents(iom_last_run)
        items.extend(fetched_iom_incidents)

    # Fetch Indicators of Attack (IOA) - supported for fetch-incidents command only.
    if not is_fetch_events and IOA_FETCH_TYPE in fetch_incidents_or_detections:
        demisto.debug("CrowdStrikeFalconMsg: Start fetch IOA")
        demisto.debug(f"CrowdStrikeFalconMsg: Current IOA last_run object: {ioa_last_run}")

        fetched_ioa_incidents, ioa_last_run = fetch_detections_by_product_type(
            ioa_last_run,
            look_back=look_back,
            fetch_query=params.get("ioa_fetch_query", ""),
            detections_type=IOA_DETECTION,
            product_type=IncidentType.IOA_TYPE_TAG.value,
            detection_name_prefix=IOA_FETCH_TYPE,
            start_time_key="created_timestamp",
            is_fetch_events=False,
        )
        items.extend(fetched_ioa_incidents)

    if not is_fetch_events and NGSIEM_DETECTION_FETCH_TYPE in fetch_incidents_or_detections:
        demisto.debug("CrowdStrikeFalconMsg: Start fetch NGSIEM Detection")
        demisto.debug(f"CrowdStrikeFalconMsg: Current NGSIEM Detection last_run object: {ngsiem_detection_last_run}")

        fetched_ngsiem_detections, ngsiem_detection_last_run = fetch_detections_by_product_type(
            ngsiem_detection_last_run,
            look_back=look_back,
            fetch_query=params.get("ngsiem_detection_fetch_query", ""),
            detections_type=NGSIEM_DETECTION,
            product_type="ngsiem",
            detection_name_prefix=NGSIEM_DETECTION_FETCH_TYPE,
            start_time_key="created_timestamp",
            is_fetch_events=is_fetch_events,
        )
        items.extend(fetched_ngsiem_detections)

    if not is_fetch_events and THIRD_PARTY_DETECTION_FETCH_TYPE in fetch_incidents_or_detections:
        demisto.debug("CrowdStrikeFalconMsg: Start fetch THIRD PARTY Detection")
        demisto.debug(f"CrowdStrikeFalconMsg: Current THIRD PARTY Detection last_run object: {third_party_detection_last_run}")

        fetched_third_party_detections, third_party_detection_last_run = fetch_detections_by_product_type(
            third_party_detection_last_run,
            look_back=look_back,
            fetch_query=params.get("third_party_detection_fetch_query", ""),
            detections_type=THIRD_PARTY_DETECTION,
            product_type="thirdparty",
            detection_name_prefix=THIRD_PARTY_DETECTION_FETCH_TYPE,
            start_time_key="created_timestamp",
            is_fetch_events=is_fetch_events,
        )
        items.extend(fetched_third_party_detections)

    if not is_fetch_events and RECON_FETCH_TYPE in fetch_incidents_or_detections:
        demisto.debug("Recon-Log CrowdStrikeFalconMsg: Start fetch Recon Notifications")
        demisto.debug(f"Recon-Log CrowdStrikeFalconMsg: Current Recon Notifications last_run object: {recon_last_run}")

        fetched_recon_notifications, recon_last_run = fetch_recon_incidents(recon_last_run)
        demisto.debug(f"Recon-Log Recon updated_run: {recon_last_run}")
        items.extend(fetched_recon_notifications)

    # Assign each sub last_run info per type at its proper index
    set_last_run_per_type(last_run, index=LastRunIndex.DETECTIONS, data=detections_last_run, is_fetch_events=is_fetch_events)
    set_last_run_per_type(
        last_run, index=LastRunIndex.IDP_DETECTIONS, data=idp_detections_last_run, is_fetch_events=is_fetch_events
    )
    set_last_run_per_type(
        last_run, index=LastRunIndex.MOBILE_DETECTIONS, data=mobile_detections_last_run, is_fetch_events=is_fetch_events
    )
    set_last_run_per_type(
        last_run, index=LastRunIndex.ON_DEMAND_DETECTIONS, data=on_demand_detections_last_run, is_fetch_events=is_fetch_events
    )
    set_last_run_per_type(
        last_run, index=LastRunIndex.OFP_DETECTION, data=ofp_detection_last_run, is_fetch_events=is_fetch_events
    )

    if not is_fetch_events:
        set_last_run_per_type(last_run, index=LastRunIndex.IOM, data=iom_last_run, is_fetch_events=is_fetch_events)
        set_last_run_per_type(last_run, index=LastRunIndex.IOA, data=ioa_last_run, is_fetch_events=is_fetch_events)
        set_last_run_per_type(
            last_run,
            index=LastRunIndex.THIRD_PARTY_DETECTIONS,
            data=third_party_detection_last_run,
            is_fetch_events=is_fetch_events,
        )
        set_last_run_per_type(
            last_run, index=LastRunIndex.NGSIEM_DETECTIONS, data=ngsiem_detection_last_run, is_fetch_events=is_fetch_events
        )
        set_last_run_per_type(
            last_run, index=LastRunIndex.RECON_NOTIFICATIONS, data=recon_last_run, is_fetch_events=is_fetch_events
        )
        set_last_run_per_type(last_run, index=LastRunIndex.NGSIEM_INCIDENTS, data=ngsiem_incident_last_run, is_fetch_events=False)
        set_last_run_per_type(
            last_run, index=LastRunIndex.NGSIEM_AUTOMATED_LEADS, data=ngsiem_automated_lead_last_run, is_fetch_events=False
        )
        set_last_run_per_type(last_run, index=LastRunIndex.NGSIEM_CASES, data=ngsiem_case_last_run, is_fetch_events=False)
        demisto.setLastRun(last_run)

    demisto.debug(f"CrowdStrikeFalconMsg: Updated last_run object after fetch: {last_run}")
    return last_run, items


def list_cnapp_alerts_command(args: dict[str, Any]) -> CommandResults:
    filter = args.get("filter", "")

    response = preform_get_cnapp_alerts_request(filter=filter)

    alerts = response.get("resources", [])
    return CommandResults(
        outputs_prefix="CrowdStrike.CnappAlert",
        outputs_key_field="detection_name",
        outputs=alerts,
        readable_output=tableToMarkdown(
            name="CrowdStrike CNAPP alerts",
            t=alerts,
            sort_headers=False,
        ),
        raw_response=alerts,
    )


def preform_get_cnapp_alerts_request(offset=0, filter=""):
    """Preforms request to get CNAPP alerts

    Args:
        offset (int, optional): The offset for pagination
        filter (str, optional): A filter to use if given.

    Returns:
       the response.
    """
    limit = 100
    endpoint = "/container-security/combined/container-alerts/v1"
    params = {"offset": offset, "limit": limit}
    if filter:
        params["filter"] = filter
    demisto.info(f"Preforming a reuest to get cnapp alerts. Calling {endpoint=} with {params=}")
    return http_request("GET", endpoint, params)


def get_cnapp_assets():
    last_run = demisto.getAssetsLastRun()
    demisto.debug(f"Starting a new cnapp fetch assets execution with {last_run=}")
    snapshot_id = last_run.get("snapshot_id", str(round(time.time() * 1000)))
    offset = int(last_run.get("offset", 0))
    total_fetched_until_now = int(last_run.get("total_fetched_until_now", 0))
    new_last_run = {}

    response = preform_get_cnapp_alerts_request(offset=offset)

    cnapp_alerts = response.get("resources", [])
    total_detections = demisto.get(response, "meta.pagination.total")
    total_fetched_until_now += len(cnapp_alerts)
    demisto.debug(f"Fetched {len(cnapp_alerts)} CNAPP assets, reulsting a toal of {total_fetched_until_now}.")

    if total_detections > total_fetched_until_now:  # type: ignore
        demisto.debug(
            f"Fetch {total_fetched_until_now} assets out of expected {total_detections} so far, setting NextTrigger to 0."
        )
        offset += len(cnapp_alerts)
        items_count = 1
        new_last_run = {
            "offset": offset,
            "total_fetched_until_now": total_fetched_until_now,
            "snapshot_id": snapshot_id,
            "nextTrigger": "0",
            "type": 1,
        }
    else:
        demisto.debug(f"Fetched all expected assets ({total_detections}), closing the snapshot.")
        offset = 0
        items_count = total_fetched_until_now
        new_last_run = {"offset": offset, "total_fetched_until_now": 0}

    return new_last_run, cnapp_alerts, items_count, snapshot_id


def save_spotlight_state(context_store: ContentClientContextStore, spotlight_state: ContentClientState) -> None:
    """
    Save Spotlight state to integration context without breaking other keys.

    Args:
        context_store: Context store for writing integration context
        spotlight_state: Spotlight state object to save
    """
    # Update only the spotlight_assets key, preserving all other context
    integration_context = context_store.read()
    integration_context["spotlight_assets"] = spotlight_state.to_dict()
    context_store.write(integration_context)
    spotlight_data = integration_context.get("spotlight_assets", {})
    log_falcon_assets(f"Saved Spotlight state: metadata={spotlight_data.get('metadata', {})}")


class AssetsDeviceHandler:
    """
    Handler for enriching and ingesting device assets asynchronously.

    Buffers unique AIDs from vulnerability batches, enriches them via the Devices API,
    and sends enriched data to XSIAM using the async fire-and-forget pattern.

    Maintains separate batch tracking from vulnerability chain to prevent out-of-order context saves.
    """

    def __init__(
        self,
        client: ContentClient,
        context_store: ContentClientContextStore,
        spotlight_state: ContentClientState,
        snapshot_id: str,
        processed_aids: set,
        batch_limit: int = MAX_FETCH_SPOTLIGHT_ASSETS,
    ):
        """
        Initialize the AssetsDeviceHandler.

        Args:
            client: ContentClient instance for API calls
            context_store: Context store for thread-safe state persistence
            spotlight_state: Spotlight state object for metadata updates
            snapshot_id: Snapshot ID for asset collection tracking
            processed_aids: Set of already processed AIDs (for deduplication)
            batch_limit: Number of AIDs to accumulate before triggering enrichment
        """
        self.client = client
        self.context_store = context_store
        self.spotlight_state = spotlight_state
        self.snapshot_id = snapshot_id
        self.processed_aids = processed_aids
        self.pending_buffer: set[str] = set()
        self.batch_limit = batch_limit

        # SEPARATE batch tracking for assets chain (independent from vulnerability chain)
        self.asset_batch_counter = 0
        self.asset_last_saved_batch_number = 0

        # Rows XSIAM confirmed storing. A snapshot declaring more rows than were stored can never
        # seal, so the count must come from confirmed storage, not from enrichment.
        self.stored_assets_count = 0

        # Row held back to carry the final count, as the vulnerability path does. It must be an
        # enriched row: an AID held back instead may resolve to nothing, leaving no row to seal with.
        self.withheld_records: list[Dict] = []

        self.running_tasks: set[asyncio.Task] = set()

        # Also in running_tasks; marked here so drain() does not double-count their failures.
        # Deliberately NOT discarded in the done-callback: that callback runs before gather()
        # hands control back to drain(), so the set would be empty exactly when the guard reads
        # it. drain() clears it once everything has settled.
        self.send_tasks: set[asyncio.Task] = set()

        # Counted in the done-callback: _enrich_and_ingest_batch swallows send failures, and a
        # callback firing before drain()'s snapshot would miss them.
        self.send_failures = 0
        self.first_send_error: BaseException | None = None

        # stored_assets_count is accumulated by send-task done-callbacks, which asyncio runs on a
        # later event-loop pass than the gather that saw the task finish. These two counters let
        # flush_remaining tell "every callback has run" from "the tasks are merely finished", so
        # the seal is never computed from a half-applied count.
        self._send_callbacks_registered = 0
        self._send_callbacks_completed = 0

    async def receive_new_aids(self, new_aids: set[str]) -> None:
        """
        Receive new AIDs and trigger enrichment when buffer reaches batch_limit.

        Args:
            new_aids: Set of AIDs extracted from vulnerability batch
        """
        # Deduplicate against already processed AIDs
        unique_new = new_aids - self.processed_aids
        self.pending_buffer.update(unique_new)

        log_falcon_assets(f"AssetsDeviceHandler: Received {len(unique_new)} new AIDs, buffer size: {len(self.pending_buffer)}")

        while len(self.pending_buffer) >= self.batch_limit:
            full_list = list(self.pending_buffer)
            batch = full_list[: self.batch_limit]
            self.pending_buffer = set(full_list[self.batch_limit :])

            log_falcon_assets(f"AssetsDeviceHandler: Buffer full, triggering enrichment for {len(batch)} AIDs")

            # Dispatched without blocking: this runs on the page loop, where a wait would age the
            # pagination cursor. The limit still applies, awaited inside the batch's own task.
            task = asyncio.create_task(self.enrich_and_ingest_batch(batch))
            self.running_tasks.add(task)
            task.add_done_callback(self.running_tasks.discard)

    async def enrich_and_ingest_batch(self, aid_batch: list[str]) -> None:
        """
        Enrich a batch of AIDs via Devices API and send to XSIAM.

        Declares an items count of 1 so the snapshot stays open; flush_remaining seals it.

        Holds a concurrency slot until this batch's upload has settled, so at most
        MAX_PENDING_ASSET_TASKS batches are in flight. Waiting happens here, in the batch's own
        task, rather than in receive_new_aids, which runs on the page loop.

        Args:
            aid_batch: List of AIDs to enrich
        """
        async with _loop_semaphore("asset_enrichment", MAX_PENDING_ASSET_TASKS):
            await self._enrich_and_ingest_batch(aid_batch)

    async def _enrich_and_ingest_batch(self, aid_batch: list[str]) -> None:
        """Body of enrich_and_ingest_batch. Split out so the slot wrapping it is held until the
        upload at the end has settled."""
        # Increment ASSET batch counter (separate from vulnerability chain)
        self.asset_batch_counter += 1
        current_batch_number = self.asset_batch_counter

        log_falcon_assets(f"AssetsDeviceHandler: [Batch {current_batch_number}] Enriching {len(aid_batch)} AIDs")

        try:
            # 1. Enrich the AID batch via ContentClient.
            # /devices/entities/devices/v2 returns HTTP 400 or 404 on partial success (valid devices
            # in "resources", rejected IDs in "errors"). Accept both (ok_codes) to ingest the resolved
            # devices instead of discarding the whole batch and raising on the full response body.
            response = await self.client._request(
                method="POST",
                url_suffix="/devices/entities/devices/v2",
                json_data={"ids": aid_batch},
                ok_codes=(200, 400, 404),
            )
            log_falcon_assets(
                f"AssetsDeviceHandler: [Batch {current_batch_number}] CrowdStrike response status={response.status_code}"
            )

            # Parse response
            response_data = response.json()
            devices = response_data.get("resources", [])

            # Log any invalid device IDs returned in the partial-success "errors" array.
            errors = response_data.get("errors") or []

            # 404 is accepted above because the Devices API uses it for partial success, but it is
            # also the status for a wrong path, a retired API version, or a proxy that cannot route
            # the request.
            if response.status_code == 404 and not devices and not errors:
                raise DemistoException(
                    f"CrowdStrike Devices API returned HTTP 404 with no resources and no errors for "
                    f"{len(aid_batch)} submitted ID(s). Treating this as an endpoint failure rather "
                    f"than a partial success that resolved nothing."
                )
            if errors:
                log_falcon_assets(
                    f"AssetsDeviceHandler: [Batch {current_batch_number}] CrowdStrike returned "
                    f"{len(errors)} invalid device ID(s); skipping them. First error: {errors[0].get('message')}",
                    "warning",
                )

            # Mark the entire batch processed (including invalid IDs) regardless of whether any
            # devices resolved, so permanently-invalid IDs are not retried indefinitely on every fetch.
            self.processed_aids.update(aid_batch)
            self.spotlight_state.metadata["processed_aids_count"] = len(self.processed_aids)

            if not devices:
                log_falcon_assets(f"AssetsDeviceHandler: [Batch {current_batch_number}] No devices returned from API")
                return

            log_falcon_assets(f"AssetsDeviceHandler: [Batch {current_batch_number}] Enriched {len(devices)} devices")

            devices = self._filter_asset_fields(devices)

            # Hold back one row for the seal (see self.withheld_records).
            if not self.withheld_records:
                self.withheld_records.append(devices.pop())
                log_falcon_assets(f"AssetsDeviceHandler: [Batch {current_batch_number}] Withheld 1 row for the seal")
                if not devices:
                    # This batch held a single row and it is now withheld; nothing left to send.
                    return

            batch_size = len(devices)

            send_task = create_task_send_batch_to_xsiam_and_save_context(
                data=devices,
                product=SPOTLIGHT_ASSETS_PRODUCT,
                snapshot_id=self.snapshot_id,
                items_count=1,
                batch_number=current_batch_number,
                last_saved_batch_number=self.asset_last_saved_batch_number,
                context_store=self.context_store,
                state=self.spotlight_state,
                save_state_callback=save_spotlight_state,
                data_type="assets",
                count_stored=True,
            )

            def update_last_saved(future):
                try:
                    saved_batch_num, records_stored = future.result()
                    # Only confirmed-stored rows count towards the total the final batch declares.
                    self.stored_assets_count += records_stored
                    if records_stored < batch_size:
                        log_falcon_assets(
                            f"AssetsDeviceHandler: [Batch {current_batch_number}] Only {records_stored}/{batch_size} "
                            f"asset(s) were stored; the snapshot will seal at the smaller count.",
                            "warning",
                        )
                    if saved_batch_num > self.asset_last_saved_batch_number:
                        self.asset_last_saved_batch_number = saved_batch_num
                        log_falcon_assets(f"AssetsDeviceHandler: Updated asset_last_saved_batch_number to {saved_batch_num}")
                except asyncio.CancelledError as e:
                    # A cancelled upload stored nothing, so it is a loss, not a clean exit.
                    self.send_failures += 1
                    self.first_send_error = self.first_send_error or e
                    log_falcon_assets(
                        f"AssetsDeviceHandler: [Batch {current_batch_number}] Send task was cancelled (script exiting)."
                    )
                except Exception as e:
                    # Nothing is added to stored_assets_count, so the declared total excludes this
                    # batch and the snapshot can still seal on the rows that did land.
                    self.send_failures += 1
                    self.first_send_error = self.first_send_error or e
                    log_falcon_assets(
                        f"AssetsDeviceHandler: [Batch {current_batch_number}] Send failed, "
                        f"{batch_size} asset(s) not counted towards the total: {e}\n"
                        f"{traceback.format_exc()}",
                        "error",
                    )
                finally:
                    self._send_callbacks_completed += 1
                    self.running_tasks.discard(future)

            self.running_tasks.add(send_task)
            self.send_tasks.add(send_task)
            self._send_callbacks_registered += 1
            send_task.add_done_callback(update_last_saved)
            log_falcon_assets(f"AssetsDeviceHandler: [Batch {current_batch_number}] Created send task")

            # Hold the slot until the upload settles; update_last_saved records any failure.
            # CancelledError is listed explicitly: shield() re-raises it here, and it is not an
            # Exception subclass, so it would otherwise escape and free the slot mid-upload.
            try:
                await asyncio.shield(send_task)
            except (Exception, asyncio.CancelledError):
                pass

        except Exception as e:
            log_falcon_assets(
                f"AssetsDeviceHandler: [Batch {current_batch_number}] Error enriching assets: {e}\n{traceback.format_exc()}",
                "error",
            )
            raise

    async def flush_remaining(self, submitted_aids_count: int) -> None:
        """
        Enrich the leftover AIDs, drain every in-flight send, then seal with the withheld row.

        The drain must precede the seal: the declared total is the number of rows XSIAM confirmed
        storing, which is only final once every send has settled.

        Args:
            submitted_aids_count: Unique AIDs submitted. Logged only; the declared total is the
                count of rows XSIAM confirmed storing.
        """
        lost_batches = 0
        first_error: BaseException | None = None

        if self.pending_buffer:
            leftovers = list(self.pending_buffer)
            self.pending_buffer.clear()
            log_falcon_assets(f"AssetsDeviceHandler: Enriching the final {len(leftovers)} buffered AID(s)", "info")
            try:
                await self.enrich_and_ingest_batch(leftovers)
            except Exception as e:
                # Absorbed for the same reason as drain(): assets are flushed after the
                # vulnerability snapshot has already sealed, so raising here would fail a fetch
                # whose vulnerability data is safely stored. Only AID counts that are not an exact
                # multiple of batch_limit reach this path, which is the common case.
                lost_batches += 1
                first_error = e
                log_falcon_assets(
                    f"AssetsDeviceHandler: Final buffered batch of {len(leftovers)} AID(s) failed to "
                    f"enrich; their rows are not counted: {e}\n{traceback.format_exc()}",
                    "error",
                )

        # Wait for every in-flight enrichment and send task, so their stored counts are known
        # before the seal declares a total.
        drained_lost, drained_first_error = await self.drain()
        lost_batches += drained_lost
        first_error = first_error or drained_first_error

        # A task's done-callback is scheduled with call_soon, so it runs on a LATER event-loop pass
        # than the gather that observed the task finishing. stored_assets_count is accumulated by
        # those callbacks, so reading it straight after drain() can miss a batch and seal the
        # snapshot short.
        #
        # The wait is a plain bounded yield rather than a check on running_tasks: drain() has
        # already removed every task from that set via difference_update, so any "is it still
        # tracked?" condition is satisfied before the callbacks have run and would wait for nothing.
        #
        # Each yield lets one round of queued callbacks run. Callbacks registered on tasks that
        # were already complete need one pass; the small bound covers chained scheduling without
        # letting a callback that never runs hang the fetch.
        if self._send_callbacks_completed < self._send_callbacks_registered:
            for _ in range(_FLUSH_CALLBACK_DRAIN_MAX_YIELDS):
                await asyncio.sleep(0)
                if self._send_callbacks_completed >= self._send_callbacks_registered:
                    break
            else:
                log_falcon_assets(
                    f"AssetsDeviceHandler: {self._send_callbacks_registered - self._send_callbacks_completed} "
                    f"send callback(s) had not run after {_FLUSH_CALLBACK_DRAIN_MAX_YIELDS} yields; "
                    f"the seal may undercount.",
                    "warning",
                )

        if lost_batches:
            # Reported loudly: the snapshot still seals, but smaller than what Falcon returned. A
            # silent failure here looks identical to a clean cycle in the logs, which is how a
            # sustained enrichment outage stayed invisible in production.
            log_falcon_assets(
                f"AssetsDeviceHandler: {lost_batches} enrichment/send batch(es) failed; their rows are "
                f"not counted. Sealing at {self.stored_assets_count} stored row(s); the rest are picked "
                f"up on the next fetch cycle. First error: {first_error}",
                "error",
            )
        else:
            log_falcon_assets("AssetsDeviceHandler: All enrichment/send tasks completed successfully", "info")

        if not self.withheld_records:
            # Nothing enriched this cycle, so there is no row to carry a count. Leave it unsealed.
            log_falcon_assets(
                f"AssetsDeviceHandler: No assets were enriched this cycle; nothing to seal for "
                f"snapshot_id={self.snapshot_id} (empty snapshot).",
                "info",
            )
            return

        items_count = self.stored_assets_count + len(self.withheld_records)
        log_falcon_assets(
            f"AssetsDeviceHandler: Sealing snapshot_id={self.snapshot_id} with "
            f"total-items-count={items_count} ({self.stored_assets_count} stored earlier + "
            f"{len(self.withheld_records)} withheld), submitted AIDs {submitted_aids_count}",
            "info",
        )

        # count_stored stays False so a partial seal raises rather than silently succeeding,
        # as in finalize_severity_fetch.
        await create_task_send_batch_to_xsiam_and_save_context(
            data=self.withheld_records,
            product=SPOTLIGHT_ASSETS_PRODUCT,
            snapshot_id=self.snapshot_id,
            items_count=items_count,
            batch_number=999999,  # High number to ensure it is processed last
            last_saved_batch_number=self.asset_last_saved_batch_number,
            context_store=self.context_store,
            state=self.spotlight_state,
            save_state_callback=save_spotlight_state,
            data_type="assets",
        )
        self.withheld_records = []  # Rebind, not .clear(): the send above still holds this list.
        log_falcon_assets(
            f"AssetsDeviceHandler: Seal sent for snapshot_id={self.snapshot_id} (total-items-count={items_count})",
            "info",
        )

    async def drain(self) -> tuple[int, BaseException | None]:
        """Await every in-flight task, including ones spawned while we were already waiting.

        Waits and reports only; sealing is flush_remaining's job. That split is what lets the
        teardown path call drain() where there is no snapshot to seal.

        Loops rather than gathering once: an enrichment still running at snapshot time registers
        its send task afterwards, so a single pass would leave uploads running when the caller
        closes the shared XSIAM session.

        Reports but never raises - assets are flushed after the vulnerability snapshot has sealed,
        so raising would fail a fetch whose vulnerability data is safely stored.

        Safe to call more than once: the send-failure tally is consumed, so a second call cannot
        re-report the same losses.

        Returns:
            (lost_batches, first_error). Enrichment failures come from the gathered results; send
            failures from the done-callback counter, which sees the ones the batch wrapper swallows.
        """
        lost_batches = 0
        first_error: BaseException | None = None
        while self.running_tasks:
            # Snapshot, await, then remove: tasks added during the await stay for the next pass.
            current_batch = list(self.running_tasks)
            log_falcon_assets(f"AssetsDeviceHandler: Waiting for {len(current_batch)} background tasks to complete...", "info")
            results = await asyncio.gather(*current_batch, return_exceptions=True)
            self.running_tasks.difference_update(current_batch)

            for task, result in zip(current_batch, results):
                # Send tasks are counted by their done-callback; counting them here too would
                # report a single failed upload twice.
                if isinstance(result, BaseException) and task not in self.send_tasks:
                    lost_batches += 1
                    first_error = first_error or result

        lost_batches += self.send_failures
        first_error = first_error or self.first_send_error

        # Consume the tally and release the task references. Both are safe only here, after the
        # loop has confirmed nothing is still in flight. Without this, a second drain() would
        # add the same send failures again and report losses that were already reported.
        self.send_failures = 0
        self.first_send_error = None
        self.send_tasks.clear()
        return lost_batches, first_error

    @staticmethod
    def _filter_asset_fields(assets: list[Dict]) -> list[Dict]:
        """
        Filters a list of asset dictionaries to retain only specific keys.
        """
        # Filtering assets key according to UVEM request
        allowed_keys = {
            "device_id",
            "cid",
            "external_ip",
            "mac_address",
            "hostname",
            "first_seen",
            "last_login_timestamp",
            "last_seen",
            "local_ip",
            "machine_domain",
            "os_version",
            "os_build",
            "serial_number",
            "status",
            "os_product_name",
            "connection_mac_address",
            "tags",
        }

        return [{k: asset.get(k, [] if k == "tags" else "") for k in allowed_keys} for asset in assets]


# Created per event loop, not at import: the long-running flow calls asyncio.run() once per cycle,
# and a semaphore built on a closed loop raises when awaited from the next one.
_SEMAPHORE_LOOP: asyncio.AbstractEventLoop | None = None
_LOOP_SEMAPHORES: dict[str, asyncio.Semaphore] = {}

# Resolved once: release_freed_memory runs every cycle and the handle does not change.
_LIBC: Any = None


def _loop_semaphore(name: str, value: int) -> asyncio.Semaphore:
    """Semaphore keyed to the running loop, so it is never reused across cycles."""
    global _SEMAPHORE_LOOP
    # Compared by object, not id(): CPython reuses the addresses of freed objects, so the next
    # cycle's loop can land on the previous one's id and the stale semaphores would be kept.
    loop = asyncio.get_running_loop()
    if loop is not _SEMAPHORE_LOOP:
        # Only on a loop change; clearing per missing name would drop in-use semaphores.
        _LOOP_SEMAPHORES.clear()
        _SEMAPHORE_LOOP = loop
    if name not in _LOOP_SEMAPHORES:
        _LOOP_SEMAPHORES[name] = asyncio.Semaphore(value)
    return _LOOP_SEMAPHORES[name]


def get_severity_semaphore() -> asyncio.Semaphore:
    """Bounds how many severities fetch at the same time."""
    return _loop_semaphore("severity", MAX_CONCURRENT_SEVERITIES)


_XSIAM_SESSION: aiohttp.ClientSession | None = None


async def get_xsiam_session() -> aiohttp.ClientSession:
    """Shared XSIAM session, so the connection pool and TLS context are set up once per cycle."""
    global _XSIAM_SESSION
    if _XSIAM_SESSION is None or _XSIAM_SESSION.closed:
        _XSIAM_SESSION = aiohttp.ClientSession()
    return _XSIAM_SESSION


async def close_xsiam_session() -> None:
    """Close the shared session at the end of a cycle; the next one opens a fresh session."""
    global _XSIAM_SESSION
    # Detach first, so a raising close() cannot leave the global bound to a dead-loop session.
    session, _XSIAM_SESSION = _XSIAM_SESSION, None
    if session is not None and not session.closed:
        await session.close()


async def xsiam_api_call_async(
    xsiam_url: str, zipped_data: bytes, headers: dict, num_of_attempts: int, data_type: str = "assets"
) -> None:
    """
    Send data to XSIAM asynchronously with retry logic.
    Generic function for sending any type of data to XSIAM.

    Args:
        xsiam_url: XSIAM API endpoint URL (e.g., "https://api-{domain}")
        zipped_data: Gzip-compressed data bytes to send
        headers: HTTP headers including authorization token, format, vendor, product, etc.
        num_of_attempts: Maximum number of retry attempts for failed requests
        data_type: Type of data being sent (e.g., "assets", "events"). Used for logging. Defaults to "assets"

    Returns:
        None. The response is released on context-manager exit, so it cannot be returned.

    Raises:
        DemistoException: If all retry attempts fail or non-retryable error occurs
    """
    status_code = None
    attempt_num = 1
    last_error: aiohttp.ClientResponseError | None = None

    while status_code != 200 and attempt_num < num_of_attempts + 1:
        log_falcon_assets(f"Sending {data_type} to XSIAM, attempt {attempt_num}/{num_of_attempts}")
        ok_codes = (200, 429) if attempt_num < num_of_attempts else None

        session = await get_xsiam_session()
        async with session.post(urljoin(xsiam_url, "/logs/v1/xsiam"), data=zipped_data, headers=headers) as response:
            try:
                if response.status >= 400:
                    # Read before raise_for_status: it releases the connection and the body is lost.
                    # Suppressed because a diagnostic must never replace the error it is diagnosing.
                    with contextlib.suppress(Exception):
                        log_falcon_assets(f"XSIAM {response.status} response body: {(await response.text())[:500]}", "error")
                response.raise_for_status()
                status_code = response.status

            except aiohttp.ClientResponseError as e:
                if ok_codes and e.status in ok_codes:
                    status_code = e.status
                    if e.status == 429:
                        await asyncio.sleep(1)
                    attempt_num += 1
                    continue
                else:
                    # Clear any status carried over from an earlier attempt, so a 429 followed
                    # by a 502 is not reported - or slept on - as though it were still a 429.
                    status_code = None
                    # Only logged here: a retry may still succeed, and reporting every attempt
                    # to the health module turns a recovered blip into a red instance.
                    last_error = e
                    log_falcon_assets(f"Error sending {data_type} to XSIAM: {e.message}\n{traceback.format_exc()}", "error")
                    if attempt_num < num_of_attempts:
                        await asyncio.sleep(XSIAM_SEND_RETRY_BACKOFF_SECONDS)

        log_falcon_assets(f"received status code: {status_code}")
        attempt_num += 1

    if status_code != 200:
        # Raising is necessary to keep "counted" tied to "confirmed stored". Failing gracefully
        # here would let the caller count an unstored batch, and the snapshot would never seal.
        error_detail = f"HTTP {last_error.status} {last_error.message}" if last_error else f"status_code={status_code}"
        error_msg = (
            f"Failed sending {data_type} to XSIAM after {num_of_attempts} attempt(s) ({error_detail}). "
            f"The batch was NOT stored and must not be counted."
        )
        demisto.updateModuleHealth(error_msg, is_error=True)
        raise DemistoException(error_msg)


def send_data_to_xsiam_async(
    data: Union[str, list],
    vendor: str,
    product: str,
    data_format: str = "json",
    url_key: str = "url",
    num_of_attempts: int = 3,
    chunk_size: int = XSIAM_EVENT_CHUNK_SIZE,
    data_type: str = "assets",
    snapshot_id: str = "",
    items_count: int = 1,
) -> list:
    """
    Send data to XSIAM asynchronously by creating async tasks for each data chunk.
    Generic function for sending any type of data (assets, events, etc.) to XSIAM.
    Adapted from Rapid7_Nexpose.py lines 7631-7672.

    Args:
        data: List of data objects to send (e.g., vulnerabilities, alerts, events)
        vendor: Vendor name for XSIAM headers (e.g., "CrowdStrike")
        product: Product name for XSIAM headers
        data_format: Format of the data being sent. Defaults to "json"
        url_key: Parameter key to retrieve the final reporting device URL from params. Defaults to "url"
        num_of_attempts: Maximum retry attempts for failed requests. Defaults to 3
        chunk_size: Maximum size in bytes for each data chunk. Defaults to 1 MiB (2**20)
        data_type: Type of data being sent for XSIAM collector-type header. Defaults to "assets"
        snapshot_id: Snapshot ID for asset collection tracking. Required for assets, empty for events
        items_count: Total items count - final count when complete, 1 when in-progress. Defaults to 1

    Returns:
        list: List of asyncio.Task objects for each data chunk being sent

    Note:
        - Data is automatically converted to newline-separated JSON strings
        - Data is compressed with gzip before sending
        - Data is split into chunks based on chunk_size parameter
        - Each chunk is sent as a separate async task
    """
    params = demisto.params()
    calling_context = demisto.callingContext.get("context", {})
    instance_name = calling_context.get("IntegrationInstance", "")
    collector_name = calling_context.get("IntegrationBrand", "")

    # We only return early if data is empty AND it's NOT an asset snapshot update.
    # If it is assets, we might be sending the "Final Seal" (empty data + count header).
    if not data and data_type != "assets":
        log_falcon_assets(f"No {data_type} to send to XSIAM")
        return []

    # Convert data to a newline-separated JSON string
    data_str = _normalize_data_to_str(data, data_type)
    if data_str is None:
        return []

    # Get XSIAM credentials
    xsiam_api_token = demisto.getLicenseCustomField("Http_Connector.token")
    xsiam_domain = demisto.getLicenseCustomField("Http_Connector.url")
    xsiam_url = f"https://api-{xsiam_domain}"

    # Build headers
    headers = remove_empty_elements(
        {
            "authorization": xsiam_api_token,
            "format": data_format,
            "product": product,
            "vendor": vendor,
            "content-encoding": "gzip",
            "collector-name": collector_name,
            "instance-name": instance_name,
            "final-reporting-device": params.get(url_key, ""),
            "collector-type": "assets" if data_type == "assets" else "events",
        }
    )

    # Adapt headers to asset data
    if data_type == "assets":
        if not snapshot_id:
            snapshot_id = str(round(time.time() * 1000))
        headers["snapshot-id"] = snapshot_id + instance_name + product
        headers["total-items-count"] = str(items_count)

    # If data_str is empty (the seal), we force a list with one empty string [""] to ensure the task is created
    if not data_str and data_type == "assets":
        data_chunks = [""]
        log_falcon_assets("Preparing empty 'Seal' batch to close snapshot.")
    else:
        data_chunks = list(split_data_to_chunks(data_str, chunk_size))

    # Free the intermediate JSON string — chunks now hold the only references
    del data_str

    # Compress chunks synchronously to free raw string data before creating async tasks.
    # This reduces memory fragmentation by allowing Python to reuse arenas for the next batch.
    compressed_chunks: list[tuple[bytes, int]] = []
    total_raw_bytes = 0
    total_compressed_bytes = 0
    for chunk in data_chunks:
        chunk_size_val = len(chunk) if isinstance(chunk, list) else 1
        chunk_str = "\n".join(chunk) if isinstance(chunk, list) else chunk
        raw_bytes = chunk_str.encode("utf-8")
        total_raw_bytes += len(raw_bytes)
        zipped_data = gzip.compress(raw_bytes)
        total_compressed_bytes += len(zipped_data)
        del raw_bytes  # Free the encoded string immediately
        compressed_chunks.append((zipped_data, chunk_size_val))

    # Free the uncompressed chunks — only compressed bytes remain
    del data_chunks

    if total_raw_bytes > 0:
        ratio = total_compressed_bytes / total_raw_bytes * 100
        log_falcon_assets(
            f"Compressed {len(compressed_chunks)} chunks: "
            f"{total_raw_bytes / 1024:.1f} KB → {total_compressed_bytes / 1024:.1f} KB ({ratio:.1f}%)"
        )

    async def send_compressed_async(zipped_data: bytes, chunk_size_val: int) -> int:
        await xsiam_api_call_async(
            xsiam_url=xsiam_url,
            zipped_data=zipped_data,
            headers=headers,
            num_of_attempts=num_of_attempts,
            data_type=data_type,
        )
        return chunk_size_val

    tasks = [asyncio.create_task(send_compressed_async(zipped, size)) for zipped, size in compressed_chunks]
    return tasks


async def send_batch_to_xsiam_and_save_context(
    data: list,
    vendor: str,
    product: str,
    snapshot_id: str,
    items_count: int,
    batch_number: int,
    last_saved_batch_number: int,
    context_store: ContentClientContextStore,
    state: ContentClientState,
    save_state_callback: Callable[[ContentClientContextStore, ContentClientState], None],
    data_type: str = "assets",
    count_stored: bool = False,
    chunk_size: int | None = None,
) -> tuple[int, int]:
    """
    Send batch to XSIAM asynchronously, then save context ONLY if send succeeds AND this is the latest batch.

    Generic function implementing the async fire-and-forget pattern for sending any type of data
    to XSIAM while managing state persistence. Prevents out-of-order context saves by only saving
    when batch_number > last_saved_batch_number.

    Args:
        data: List of data objects to send (e.g., vulnerabilities, alerts, events)
        vendor: Vendor name for XSIAM headers (e.g., "CrowdStrike")
        product: Product name for XSIAM headers (e.g., "Falcon_Spotlight", "Falcon_CNAPP")
        snapshot_id: Snapshot ID for asset collection tracking
        items_count: Total items count - use final count when complete, 1 when in-progress
        batch_number: Current batch number being processed
        last_saved_batch_number: Highest batch number that has successfully saved context
        context_store: ContentClientContextStore instance for thread-safe context operations
        state: ContentClientState object containing cursor and metadata
        save_state_callback: Callback function to save state with signature:
                            (ContentClientContextStore, dict, ContentClientState) -> None
                            Example: save_spotlight_state, save_cnapp_state, etc.
        data_type: Type of data being sent for XSIAM collector-type header. Defaults to "assets"
        count_stored: How a partially stored batch is handled. Set True only if you consume the
            returned count; the default False is the strict setting, where any failing chunk
            raises so a caller can never count records that were not stored.
            False: chunks awaited with ``asyncio.gather``, raising on the first failure.
            True: chunks awaited with ``return_exceptions=True``, counting only what stored.
        chunk_size: Target bytes per chunk, defaulting to XSIAM_EVENT_CHUNK_SIZE. Raise it to keep
            a batch in a single chunk, which makes the send all-or-nothing and therefore safe to
            retry.

    Returns:
        Tuple of (batch_number_for_context_save, records_stored). ``records_stored`` equals
        ``len(data)`` on full success, and is lower when ``count_stored`` is set and some chunks
        failed - 0 if every chunk failed.
    """
    log_falcon_assets(f"[Batch {batch_number}] Sending {len(data)} {data_type} to XSIAM")
    total_records = len(data)

    try:
        # 1. Send to XSIAM (compresses data synchronously, returns async tasks for HTTP only)
        tasks = send_data_to_xsiam_async(
            data=data,
            vendor=vendor,
            product=product,
            data_format="json",
            url_key="url",
            num_of_attempts=3,
            # Resolved here, not in the signature, so the module global stays patchable.
            chunk_size=chunk_size if chunk_size is not None else XSIAM_EVENT_CHUNK_SIZE,
            data_type=data_type,
            snapshot_id=snapshot_id,
            items_count=items_count,
        )
        # Release raw data — compression already done synchronously, async tasks hold only compressed bytes
        del data

        # 2. Wait for all chunks to complete
        if not count_stored:
            await asyncio.gather(*tasks)
            records_stored = total_records
        else:
            chunk_results = await asyncio.gather(*tasks, return_exceptions=True)
            chunk_errors = [r for r in chunk_results if isinstance(r, BaseException)]
            records_stored = sum(r for r in chunk_results if isinstance(r, int))
            if chunk_errors:
                log_falcon_assets(
                    f"[Batch {batch_number}] for {product=} Partially sent to XSIAM: "
                    f"{len(chunk_errors)}/{len(chunk_results)} chunk(s) failed. "
                    f"{records_stored}/{total_records} records stored and counted. First error: {chunk_errors[0]}",
                    "error",
                )
                # Do not advance the saved batch number: the batch is not fully stored.
                return last_saved_batch_number, records_stored

        log_falcon_assets(f"[Batch {batch_number}] for {product=} Successfully sent to XSIAM")

        # 3. Save context ONLY if this is the latest batch using the provided callback
        if batch_number > last_saved_batch_number:
            save_state_callback(context_store, state)
            log_falcon_assets(f"[Batch {batch_number}] Context saved")
            return batch_number, records_stored
        else:
            log_falcon_assets(
                f"[Batch {batch_number}] for {product=} Skipped save (batch {last_saved_batch_number} already saved)"
            )
            return last_saved_batch_number, records_stored

    except Exception as e:
        log_falcon_assets(f"[Batch {batch_number}] Failed: {str(e)}", "error")
        raise


def create_task_send_batch_to_xsiam_and_save_context(
    data,
    product,
    snapshot_id,
    items_count,
    batch_number,
    last_saved_batch_number,
    context_store,
    state,
    save_state_callback,
    data_type,
    count_stored=False,
    chunk_size=None,
):
    """
    Create an async task to send vulnerability batch to XSIAM and save context.
    Parameters now match the order and names of the internal async function.

    Args:
        data: List of data items to send
        product: The product name
        snapshot_id: Snapshot ID for tracking
        items_count: Total items count - use final count when complete, 1 when in-progress
        batch_number: Current batch number being processed
        last_saved_batch_number: Highest batch number that has successfully saved context
        context_store: ContentClientContextStore instance for thread-safe context operations
        state: ContentClientState object containing cursor and metadata
        save_state_callback: Callback function to save state with signature:
                            (ContentClientContextStore, dict, ContentClientState) -> None
                            Example: save_spotlight_state, save_cnapp_state, etc.
        data_type: Type of data being sent for XSIAM collector-type header. Defaults to "assets"
        count_stored: When True, the task resolves with the number of records XSIAM stored
        chunk_size: Target bytes per chunk, defaulting to XSIAM_EVENT_CHUNK_SIZE; raise it to force
            a single, atomically retryable chunk
    Returns:
        asyncio.Task: The created async task, resolving to (batch_number, records_stored)
    """
    task = asyncio.create_task(
        send_batch_to_xsiam_and_save_context(
            data=data,
            vendor=VENDOR,
            product=product,
            snapshot_id=snapshot_id,
            items_count=items_count,
            batch_number=batch_number,
            last_saved_batch_number=last_saved_batch_number,
            context_store=context_store,
            state=state,
            save_state_callback=save_state_callback,
            data_type=data_type,
            count_stored=count_stored,
            chunk_size=chunk_size,
        )
    )
    return task


def get_spotlight_auth_params() -> dict[str, str] | None:
    """
    Returns the extra OAuth2 token body parameters for the Spotlight client.

    Returns:
        {"member_cid": <child CID>} when the instance-level member_cid parameter is set, otherwise None.
    """
    member_cid = str(PARAMS.get("member_cid") or "").strip()
    return {"member_cid": member_cid} if member_cid else None


def create_spotlight_client(context_store: ContentClientContextStore) -> ContentClient:
    """
    Create and configure ContentClient for Spotlight API with OAuth2 authentication.

    Args:
        context_store: Context store for token and state persistence

    Returns:
        Configured ContentClient instance
    """
    return ContentClient(
        base_url=SERVER,
        verify=USE_SSL,
        proxy=PROXY,
        # OAuth2 authentication with token persistence
        auth_handler=OAuth2ClientCredentialsHandler(
            token_url=f"{SERVER}/oauth2/token",
            client_id=CLIENT_ID,
            client_secret=SECRET,
            # Spotlight runs from fetch/long-running flows, so only the instance-level child CID applies.
            auth_params=get_spotlight_auth_params(),
            context_store=context_store,
        ),
        # diagnostic_mode retains a history of every request/response (full parsed response bodies),
        # which on large tenants grows memory linearly with the number of vulnerabilities and leads
        # to an out-of-memory failure. Keep it disabled so memory stays bounded.
        diagnostic_mode=False,
        client_name="FalconSpotlightAssetCollector",
        timeout=SPOTLIGHT_REQUEST_TIMEOUT_SECONDS,
    )


def extract_device_id_from_aid(aid: str | None, cid: str | None) -> str | None:
    """
    Return the bare device ID from a Spotlight AID, stripping a composite CID prefix.

    On multi-CID tenants (Flight Control / MSSP), Spotlight returns the AID as
    <cid><separator><device_id>. The Devices API accepts only the bare device ID, so the
    composite form fails the whole batch with "400 invalid device id". The separator varies
    ("-" for sensor AIDs, "_" for non-sensor assets whose body also contains "_"), so the CID
    length is used rather than splitting on the separator.

    Args:
        aid: The AID from a Spotlight vulnerability record.
        cid: The CID from the same record.

    Returns:
        The bare device ID, or the AID unchanged when it carries no CID prefix.
    """
    if not aid or not cid:
        return aid

    # Require a separator plus at least one character, otherwise nothing would be left to send.
    if not aid.startswith(cid) or len(aid) <= len(cid) + 1:
        return aid

    return aid[len(cid) + 1 :]


def device_ids_from_vulns(vulnerabilities: list) -> set[str]:
    """
    Return the set of bare device IDs for a batch, stripping composite CID prefixes.

    Each record carries its own CID, so extraction has to happen while the record is still in
    scope - the CID is not available downstream.

    Args:
        vulnerabilities: List of vulnerability objects.

    Returns:
        The unique device IDs of the batch, excluding records with no usable AID.
    """
    return {device_id for vuln in vulnerabilities if (device_id := extract_device_id_from_aid(vuln.get("aid"), vuln.get("cid")))}


def extract_unique_aids(vulnerabilities: list, existing_unique_aids: set) -> None:
    """
    Extract unique device IDs (Host IDs) from vulnerabilities and merge with existing set.
    Equivalent to JavaScript: const u_aid = [...new Set(aids)]
    Update the set of unique AIDs in place.
    Composite AIDs are reduced here, while the record's CID is still in scope.

    Args:
        vulnerabilities: List of vulnerability objects
        existing_unique_aids: Existing set of unique AIDs
    """
    # Extract AIDs from this batch
    batch_aids = device_ids_from_vulns(vulnerabilities)

    # Merge with existing
    existing_unique_aids.update(batch_aids)

    log_falcon_assets(f"Batch AIDs: {len(batch_aids)}, Total unique AIDs: {len(existing_unique_aids)}")


def load_spotlight_state(
    context_store: ContentClientContextStore,
) -> tuple[ContentClientState, str, int, int, int, list[str], list[dict]]:
    """
    Load Spotlight state from integration context.

    Args:
        context_store: Context store for reading integration context

    Returns:
        Tuple of (state_object, snapshot_id, total_fetched, unique_aids_count, processed_aids_count,
        completed_severities, withheld_records). ``total_fetched`` is the running record total of the
        severities completed in previous cycles of the current snapshot.
    """
    # Read entire integration context (preserves all existing keys)
    integration_context = context_store.read()
    log_falcon_assets(f"Loaded integration context with keys: {list(integration_context.keys())}")

    # Get Spotlight-specific state
    spotlight_state_dict = integration_context.get("spotlight_assets", {})
    spotlight_state = ContentClientState.from_dict(spotlight_state_dict)

    # Extract state variables
    snapshot_id = spotlight_state.metadata.get("snapshot_id") or str(round(time.time() * 1000))
    total_fetched = spotlight_state.metadata.get("total_fetched_until_now", 0)
    # AIDs are no longer stored in context (only counts) to reduce memory/serialization overhead.
    # Backward compat: read old "unique_aids"/"processed_aids" lists if present, otherwise use counts.
    unique_aids_count = spotlight_state.metadata.get("unique_aids_count", len(spotlight_state.metadata.get("unique_aids", [])))
    processed_aids_count = spotlight_state.metadata.get(
        "processed_aids_count", len(spotlight_state.metadata.get("processed_aids", []))
    )
    completed_severities = spotlight_state.metadata.get("completed_severities", [])
    # Records withheld for the seal in previous cycles, persisted across resume cycles.
    withheld_records = spotlight_state.metadata.get("withheld_records", [])

    log_falcon_assets(
        f"Loaded Spotlight state: {snapshot_id=}, {total_fetched=}, "
        f"{unique_aids_count=}, {processed_aids_count=}, "
        f"completed_severities={completed_severities}, "
        f"withheld_records_count={len(withheld_records)}, "
        f"after_token={spotlight_state.cursor}"
    )

    return (
        spotlight_state,
        snapshot_id,
        total_fetched,
        unique_aids_count,
        processed_aids_count,
        completed_severities,
        withheld_records,
    )


def update_spotlight_state_and_metadata(
    spotlight_state: ContentClientState,
    cursor: str | None,
    snapshot_id: str,
    total_fetched: int,
    unique_aids: set,
    processed_aids: set,
    completed_severities: list[str] | None = None,
    withheld_records: list[dict] | None = None,
) -> None:
    """
    Update Spotlight state with cursor and metadata.
    Centralizes the repetitive state update logic.

    Args:
        spotlight_state: State object to update
        cursor: Pagination cursor/token
        snapshot_id: Snapshot ID for tracking
        total_fetched: Total vulnerabilities fetched
        unique_aids: Set of unique AIDs
        processed_aids: Set of processed AIDs
        completed_severities: List of severities that have completed successfully (optional)
        withheld_records: Records withheld for the final sealing batch, persisted across
            resume cycles. At most one record per severity (optional)
    """
    spotlight_state.cursor = cursor

    # Preserve existing completed_severities if not explicitly provided
    if completed_severities is None and isinstance(spotlight_state.metadata, dict):
        completed_severities = spotlight_state.metadata.get("completed_severities", [])
    elif completed_severities is None:
        completed_severities = []

    # Preserve existing withheld_records if not explicitly provided
    if withheld_records is None and isinstance(spotlight_state.metadata, dict):
        withheld_records = spotlight_state.metadata.get("withheld_records", [])
    elif withheld_records is None:
        withheld_records = []

    spotlight_state.metadata = {
        "snapshot_id": snapshot_id,
        "total_fetched_until_now": total_fetched,
        "unique_aids_count": len(unique_aids),
        "processed_aids_count": len(processed_aids),
        "completed_severities": completed_severities,
        "withheld_records": withheld_records,
    }


def is_long_running_spotlight() -> bool:
    """True when this instance fetches Spotlight from the long-running container."""
    return argToBoolean(demisto.params().get("longRunning") or False)


def get_spotlight_page_size() -> int:
    """Page size for the Spotlight fetch. Smaller on the long-running flow, which has no timeout."""
    return SPOTLIGHT_PAGE_SIZE_LONG_RUNNING if is_long_running_spotlight() else MAX_FETCH_SPOTLIGHT_ASSETS


def get_spotlight_lookback_days() -> int:
    """Lookback window in days, from the instance configuration.

    Can only narrow the window: SPOTLIGHT_LOOKBACK_DAYS is both the default and the ceiling, since
    widening is what this parameter exists to prevent. Anything not a positive number falls back to
    the default, logged - an ignored setting that looks applied costs a cycle to discover.
    """
    raw = demisto.params().get("spotlight_lookback_days")
    try:
        configured = arg_to_number(raw)
    except ValueError:
        # arg_to_number raises on a non-numeric string rather than returning None.
        configured = None
    if not configured or configured <= 0:
        if raw not in (None, ""):
            log_falcon_assets(
                f"Invalid 'Spotlight vulnerabilities lookback (days)' value {raw!r}; "
                f"falling back to {SPOTLIGHT_LOOKBACK_DAYS} days.",
                "warning",
            )
        return SPOTLIGHT_LOOKBACK_DAYS
    if configured > SPOTLIGHT_LOOKBACK_DAYS:
        log_falcon_assets(
            f"'Spotlight vulnerabilities lookback (days)' value {configured} exceeds the maximum "
            f"({SPOTLIGHT_LOOKBACK_DAYS}); using {SPOTLIGHT_LOOKBACK_DAYS} days instead.",
            "warning",
        )
        return SPOTLIGHT_LOOKBACK_DAYS
    return configured


def build_spotlight_shrink_ladder(page_size: int) -> list[int]:
    """Page sizes to retry one failing page with, largest first, skipping any above page_size."""
    ladder = [size for size in SPOTLIGHT_PAGE_SIZE_SHRINK_LADDER if size < page_size]
    return [page_size, *ladder]


async def fetch_spotlight_vulnerabilities_page(
    client: ContentClient, after_token: str | None, filter_query: str, limit: int = MAX_FETCH_SPOTLIGHT_ASSETS
) -> tuple[list, dict]:
    """
    Fetch a single page of Spotlight vulnerabilities with custom filter.

    Args:
        client: ContentClient instance
        after_token: Pagination token (None for first request)
        filter_query: FQL filter query (e.g., "status:['open','reopen']" or "status:['open','reopen']+cve.severity:['CRITICAL']")
        limit: Page size to request. Defaults to MAX_FETCH_SPOTLIGHT_ASSETS. Callers may shrink this
            to recover from oversized-page JSON truncation (see fetch_vulnerabilities_by_severity).

    Returns:
        Tuple of (vulnerabilities_list, response_data)
    """
    # Build request parameters
    params = {"limit": limit, "filter": filter_query, "facet": ["host_info", "cve"]}

    # Add pagination token if provided
    if after_token:
        params["after"] = after_token

    log_falcon_assets(f"Fetching Spotlight page with limit={limit}, after_token={'present' if after_token else 'none'}")

    # Make ASYNC API request
    response = await client._request(method="GET", url_suffix="/spotlight/combined/vulnerabilities/v1", params=params)

    # Parse JSON response
    response_data = response.json()
    vulnerabilities = response_data.get("resources", [])

    log_falcon_assets(f"Fetched {len(vulnerabilities)} vulnerabilities in this page")

    return vulnerabilities, response_data


async def fetch_spotlight_page_with_shrink(
    client: ContentClient,
    after_token: str | None,
    filter_query: str,
    severity: str,
    page_size: int = MAX_FETCH_SPOTLIGHT_ASSETS,
) -> tuple[list, dict, float]:
    """Fetch a single Spotlight page, retrying transient failures on the same page.

    Retries the SAME ``after_token`` down the ``SPOTLIGHT_PAGE_SIZE_SHRINK_LADDER``
    (5000 -> 2500 -> 1000 -> 500), pausing for an escalating
    ``SPOTLIGHT_PAGE_RETRY_BACKOFF_SECONDS`` delay before each retry. Handles oversized-page
    truncation (``json.JSONDecodeError``) and upstream faults whose status is in
    ``SPOTLIGHT_TRANSIENT_HTTP_STATUS_CODES``.
    Other errors, such as an expired cursor, propagate immediately since shrinking cannot help.

    The ladder always runs to completion: a severity cannot continue without this page, so giving
    up early only discards one that a smaller limit might still have fetched. The backoffs total
    22s, well inside the cursor TTL.

    Args:
        client: ContentClient instance for API calls.
        after_token: Pagination token for the page being fetched (None for the first page).
        filter_query: FQL filter query for the request.
        severity: Severity label, used only for logging.

    Returns:
        Tuple of (vulnerabilities_list, response_data, received_at) for the successfully fetched
        page. ``received_at`` is a ``time.monotonic()`` reading taken the instant the response
        came back, so the cursor age it feeds is measured from arrival rather than from whenever
        the caller got around to consuming the prefetched page.

    Raises:
        json.JSONDecodeError: If every page size in the ladder is still truncated.
        ContentClientError: If a transient upstream fault persists across the whole ladder, or
            immediately for any non-transient error that shrinking cannot resolve.
    """
    last_error: Exception | None = None
    shrink_ladder = build_spotlight_shrink_ladder(page_size)
    last_step_index = len(shrink_ladder) - 1

    for step_index, attempt_limit in enumerate(shrink_ladder):
        try:
            vulnerabilities, response_data = await fetch_spotlight_vulnerabilities_page(
                client=client, after_token=after_token, filter_query=filter_query, limit=attempt_limit
            )
            received_at = time.monotonic()
            if step_index:
                # Only reachable when an earlier step failed, so this is a genuine recovery.
                log_falcon_assets(
                    f"[{severity}] Page recovered at limit={attempt_limit} after {step_index} failed attempt(s).",
                    "info",
                )
            return vulnerabilities, response_data, received_at
        except (json.JSONDecodeError, ContentClientError) as e:
            if isinstance(e, json.JSONDecodeError):
                reason = "oversized-page JSON truncation"
            else:
                # ContentClientApiModule downgrades to a bare ContentClientError once its own retry
                # budget is spent, so matching ContentClientRetryError alone would miss an HTTP 500.
                status_code = getattr(e.response, "status_code", None)
                if status_code not in SPOTLIGHT_TRANSIENT_HTTP_STATUS_CODES and not isinstance(e, ContentClientRetryError):
                    # Expired cursor, auth failure, bad request: shrinking cannot help.
                    raise
                reason = f"transient upstream HTTP {status_code}" if status_code else "exhausted upstream retries"
            last_error = e
            if step_index == last_step_index:
                break

            backoff_seconds = SPOTLIGHT_PAGE_RETRY_BACKOFF_SECONDS[min(step_index, len(SPOTLIGHT_PAGE_RETRY_BACKOFF_SECONDS) - 1)]
            log_falcon_assets(
                f"[{severity}] Transient page failure ({reason}) at limit={attempt_limit} "
                f"(same after token). Backing off {backoff_seconds}s, then retrying the same page "
                f"at limit={shrink_ladder[step_index + 1]}. Error: {e}",
                "warning",
            )
            await asyncio.sleep(backoff_seconds)

    # Exhausted the shrink ladder — the page is still failing at the smallest size.
    log_falcon_assets(
        f"[{severity}] Failed to fetch Spotlight page after exhausting the shrink ladder down to "
        f"limit={shrink_ladder[-1]}. Last error: {last_error}",
        "error",
    )
    # The ladder is non-empty and every iteration either returns, re-raises, or records last_error
    # before breaking, so the fallback below is defensive only.
    if last_error:
        raise last_error
    raise ContentClientError("fetch_spotlight_page_with_shrink exhausted the ladder without recording an error")


async def fetch_vulnerabilities_by_severity(
    client: ContentClient,
    severity: str,
    context_store: ContentClientContextStore,
    spotlight_state: ContentClientState,
    snapshot_id: str,
    asset_handler: AssetsDeviceHandler,
    lost_records_by_severity: dict[str, int] | None = None,
) -> tuple[int, set, list[dict]]:
    """Fetch all vulnerabilities for a single severity level with pagination.

    Pages are fetched sequentially without delays, to avoid cursor expiration.

    Args:
        client: ContentClient instance for API calls
        severity: Severity level to filter (CRITICAL, HIGH, MEDIUM, LOW, NONE, UNKNOWN)
        context_store: Context store for state persistence
        spotlight_state: Current Spotlight state object
        snapshot_id: Snapshot ID for asset collection tracking
        asset_handler: AssetsDeviceHandler for AID enrichment
        lost_records_by_severity: Optional accumulator collecting how many records each severity
            failed to store, so the seal can report a snapshot-level total. One integer per
            severity, written only when the severity completes; a severity that raises blocks the
            seal anyway, so there is no seal line for it to appear on.

    Returns:
        Tuple of (total_vulnerabilities_fetched, unique_aids, withheld_records).

        Send tasks are not returned: both exit paths drain them first, so the caller has nothing
        left to await. Do not remove those drains - no layer above repeats them.
    """
    log_falcon_assets(f"[{severity}] Starting vulnerability fetch for severity: {severity}", "info")

    total_fetched = 0
    unique_aids: set = set()
    pending_tasks: set[asyncio.Task] = set()
    after_token: str | None = None
    # When the cursor currently in use was handed to us. Lets an expiry log state the token's real
    # age instead of inferring it from gaps between log lines, which is only a lower bound.
    token_received_at: float | None = None
    batch_counter = 0
    last_saved_batch_number = 0
    page_size = get_spotlight_page_size()
    # Only vulnerabilities updated within the lookback window, to bound the dataset size for very
    # large tenants. FQL relative time syntax.
    filter_query = (
        f"status:['open','reopen']+cve.severity:['{severity}']" f"+updated_timestamp:>'now-{get_spotlight_lookback_days()}d'"
    )
    # Next page, requested before the current page's downstream work runs so the cursor is not left
    # idle while this severity compresses and uploads.
    next_page_task: asyncio.Task | None = None
    # The first fetched record is withheld from the data batches to be sent in the seal.
    withheld_records: list[dict] = []
    # Only records XSIAM confirms stored are added to total_fetched, so declared == stored even
    # for a partial batch. A send failure is non-fatal: unstored records are skipped.
    lost_send_batches = 0
    lost_send_records = 0
    first_send_error: BaseException | None = None
    # Records attempted per in-flight task, used only to report how many were lost on rejection;
    # counting uses the task's records_stored. Bounded by MAX_PENDING_TASKS_PER_SEVERITY.
    batch_items_sent: dict[asyncio.Task, int] = {}

    def reap_completed_send_tasks(completed_tasks) -> None:
        """Add each task's actually-stored record count, and report any records that were lost."""
        nonlocal last_saved_batch_number, total_fetched
        nonlocal lost_send_batches, lost_send_records, first_send_error
        for completed_task in completed_tasks:
            items_attempted = batch_items_sent.pop(completed_task, 0)
            try:
                saved_batch_number, records_stored = completed_task.result()
                if isinstance(saved_batch_number, int) and saved_batch_number > last_saved_batch_number:
                    last_saved_batch_number = saved_batch_number
                # Clamp to what was attempted: send_data_to_xsiam_async reports a chunk size of 1
                # for the empty "seal" chunk, which would otherwise count a phantom record.
                records_stored = min(records_stored, items_attempted)
                # Count only records XSIAM confirmed storing.
                total_fetched += records_stored

                records_lost = items_attempted - records_stored
                if records_lost > 0:
                    lost_send_batches += 1
                    lost_send_records += records_lost
                    log_falcon_assets(
                        f"[{severity}] Batch partially stored: {records_stored}/{items_attempted} records counted, "
                        f"{records_lost} lost (continuing with the next pages).",
                        "error",
                    )
            except (asyncio.CancelledError, Exception) as e:  # noqa: BLE001
                # Whole batch rejected: nothing counted, so declared == stored still holds.
                # CancelledError is listed explicitly - it is not an Exception subclass, and would
                # otherwise kill the whole severity.
                lost_send_batches += 1
                lost_send_records += items_attempted
                first_send_error = first_send_error or e
                log_falcon_assets(
                    f"[{severity}] Background vulnerability send task failed; "
                    f"{items_attempted} records NOT counted and skipped (continuing with the next pages): {e}\n"
                    f"{traceback.format_exc()}",
                    "error",
                )

    try:
        while True:
            # BACKPRESSURE: before fetching next page, wait if too many send tasks are pending.
            # This prevents unbounded memory growth from fire-and-forget vulnerability batches.
            while len(pending_tasks) >= MAX_PENDING_TASKS_PER_SEVERITY:
                log_falcon_assets(
                    f"[{severity}] Backpressure: {len(pending_tasks)} pending tasks >= limit {MAX_PENDING_TASKS_PER_SEVERITY}, "
                    f"waiting for at least one to complete (RSS: {_get_process_memory_mb()})"
                )
                done, pending_tasks_updated = await asyncio.wait(pending_tasks, return_when=asyncio.FIRST_COMPLETED)
                pending_tasks = pending_tasks_updated
                reap_completed_send_tasks(done)
                log_falcon_assets(
                    f"[{severity}] Backpressure released: {len(done)} tasks completed, " f"{len(pending_tasks)} still pending"
                )

            log_falcon_assets(
                f"[{severity}] Fetching batch {batch_counter + 1} with limit={page_size}, "
                f"after_token={'present' if after_token else 'none'}"
            )

            if next_page_task is not None:
                # Already in flight since the previous iteration.
                vulnerabilities, response_data, token_received_at = await next_page_task
                next_page_task = None
            else:
                vulnerabilities, response_data, token_received_at = await fetch_spotlight_page_with_shrink(
                    client=client,
                    after_token=after_token,
                    filter_query=filter_query,
                    severity=severity,
                    page_size=page_size,
                )
            log_falcon_assets(f"[{severity}] Fetched {len(vulnerabilities)} vulnerabilities in batch {batch_counter + 1}")

            batch_counter += 1

            # Issue the next request before the downstream work below, any step of which can
            # outlast the cursor TTL. create_task only schedules it, so keep slow work below here.
            # token_received_at comes from the fetch, not here: with prefetching this line can run
            # well after the page landed and would under-report the cursor's age.
            new_after_token = response_data.get("meta", {}).get("pagination", {}).get("after")
            is_last_batch = not new_after_token

            if new_after_token:
                next_page_task = asyncio.create_task(
                    fetch_spotlight_page_with_shrink(
                        client=client,
                        after_token=new_after_token,
                        filter_query=filter_query,
                        severity=severity,
                        page_size=page_size,
                    )
                )

            # Downstream work on the page just received; the next request is already in flight.
            extract_unique_aids(vulnerabilities, unique_aids)
            await asset_handler.receive_new_aids(device_ids_from_vulns(vulnerabilities))

            # Withhold this severity's first record for the sealing batch. It is AID-enriched above
            # and counted once here, since the seal is guaranteed to carry it.
            records_to_send = vulnerabilities
            if not withheld_records and vulnerabilities:
                withheld_records.append(vulnerabilities[0])
                records_to_send = vulnerabilities[1:]
                total_fetched += 1
                log_falcon_assets(
                    f"[{severity}] Withholding first record for the sealing batch "
                    f"(id={vulnerabilities[0].get('id')}); sending {len(records_to_send)} records in this batch.",
                    "info",
                )

            # For severity-based fetching, we use items_count=1 for all batches
            # The final sealing happens in the orchestrator after all severities complete
            items_count = 1

            # Never send an empty batch: send_data_to_xsiam_async turns an empty assets payload into
            # a "seal" chunk of size 1, inflating the declared total by a nonexistent record.
            if not records_to_send:
                log_falcon_assets(
                    f"[{severity}] Batch {batch_counter} has no records to send "
                    f"(fetched {len(vulnerabilities)}); skipping the send task."
                )
            else:
                # count_stored=True reports how many records were actually stored, so a partially
                # stored batch is counted exactly (keeps declared == stored).
                task = create_task_send_batch_to_xsiam_and_save_context(
                    data=records_to_send,
                    product=SPOTLIGHT_VULN_PRODUCT,
                    snapshot_id=snapshot_id,
                    items_count=items_count,
                    batch_number=batch_counter,
                    last_saved_batch_number=last_saved_batch_number,
                    context_store=context_store,
                    state=spotlight_state,
                    save_state_callback=save_spotlight_state,
                    data_type="assets",
                    count_stored=True,
                )

                # Remember the attempted count so reaping can report how many were lost; the counted
                # amount always comes from the task's records_stored, never from this value.
                batch_items_sent[task] = len(records_to_send)
                pending_tasks.add(task)
                log_falcon_assets(
                    f"[{severity}] Created send task for batch {batch_counter} "
                    f"(pending: {len(pending_tasks)}/{MAX_PENDING_TASKS_PER_SEVERITY})"
                )

            # Log memory stats every 10 batches
            if batch_counter % 10 == 0:
                log_falcon_assets(
                    f"[{severity}] Memory checkpoint: batch={batch_counter}, total_fetched={total_fetched}, "
                    f"unique_aids={len(unique_aids)}, pending_tasks={len(pending_tasks)}, "
                    f"RSS: {_get_process_memory_mb()}",
                    "info",
                )

            # Check if more pages exist
            if is_last_batch:
                log_falcon_assets(
                    f"[{severity}] Completed fetching vulnerabilities. Total: {total_fetched}, Unique hosts: {len(unique_aids)}, "
                    f"pending_tasks: {len(pending_tasks)}, RSS: {_get_process_memory_mb()}",
                    "info",
                )
                break

            # More pages exist - continue to next batch
            log_falcon_assets(f"[{severity}] More pages available. Fetched so far: {total_fetched}")
            after_token = new_after_token

        # Drain remaining send tasks so counting settles before the total is returned, guaranteeing
        # total_fetched reflects only records XSIAM actually stored.
        if pending_tasks:
            log_falcon_assets(f"[{severity}] Draining {len(pending_tasks)} send tasks before finalizing count", "info")
            await asyncio.gather(*pending_tasks, return_exceptions=True)
            reap_completed_send_tasks(pending_tasks)
            pending_tasks.clear()

        log_falcon_assets(
            f"[{severity}] Completed: counted={total_fetched} batches={batch_counter} "
            f"lost_batches={lost_send_batches} lost_records={lost_send_records} unique_hosts={len(unique_aids)}",
            "info",
        )
        if lost_records_by_severity is not None:
            # One integer per severity, not the records themselves.
            lost_records_by_severity[severity] = lost_send_records

        if lost_send_batches:
            # Non-fatal: the severity completes with the records that were stored. The lost records
            # are absent from this snapshot and are picked up on the next full fetch cycle.
            log_falcon_assets(
                f"[{severity}] Completed with partial data: {lost_send_batches} batch(es) lost "
                f"{lost_send_records} record(s) that XSIAM did not store; they were not counted. "
                f"Counted {total_fetched} records. The missing records will be picked up on the next "
                f"full fetch cycle. First error: {first_send_error}",
                "error",
            )

    except ContentClientError as e:
        # Check if this is an authentication error (HTTP 401)
        # Authentication errors are not transient and should fail immediately
        if e.response and e.response.status_code == 401:
            error_msg = (
                f"Authentication failed (HTTP 401) while fetching {severity} severity vulnerabilities. "
                f"Invalid or expired credentials. Please verify the API credentials and try again. "
                f"Error: {e}"
            )
            log_falcon_assets(f"[{severity}] {error_msg}", "error")
            raise ContentClientError(error_msg) from e

        # Check for "Unauthorized" in error message as fallback
        error_str = str(e)
        if "Unauthorized" in error_str or "401" in error_str:
            error_msg = (
                f"Authentication failed while fetching {severity} severity vulnerabilities. "
                f"Invalid or expired credentials. Please verify the API credentials and try again. "
                f"Error: {e}"
            )
            log_falcon_assets(f"[{severity}] {error_msg}", "error")
            raise ContentClientError(error_msg) from e

        # Check if this is an expired cursor error
        if "Search context expired" in error_str or ('"code": 404' in error_str and "after" in error_str):
            # Measured from the moment the page carrying this cursor arrived, so it covers the
            # whole time we held it. A small value means the context was reclaimed server-side
            # rather than aging out.
            token_age = f"{time.monotonic() - token_received_at:.1f}s" if token_received_at else "n/a (first page)"
            log_falcon_assets(
                f"[{severity}] Pagination cursor rejected while fetching the page after batch {batch_counter}, "
                f"{token_age} after the page carrying it arrived. "
                f"Progress ({total_fetched} vulnerabilities) will be lost.",
                "error",
            )
        log_falcon_assets(f"[{severity}] Error during fetch: {e}", "error")
        raise
    except Exception as e:
        log_falcon_assets(f"[{severity}] Unexpected error during fetch: {e}", "error")
        raise

    finally:
        # A prefetched page is in flight whenever the loop exits early; without this it would
        # outlive the severity, holding its records and logging into a dead cycle.
        if next_page_task is not None and not next_page_task.done():
            next_page_task.cancel()
            try:
                await next_page_task
            except asyncio.CancelledError:
                pass  # Expected: we just cancelled it.
            except Exception as e:  # noqa: BLE001
                # Not fatal, the severity is already unwinding, but silence here would hide a bug.
                log_falcon_assets(
                    f"[{severity}] Prefetched page failed while being cancelled: {e}\n{traceback.format_exc()}", "warning"
                )

        # Error path only; the success path above already drained. Nothing else awaits these, so
        # without this they outlive the shared XSIAM session and a stored batch reports as failed.
        if pending_tasks:
            log_falcon_assets(f"[{severity}] Draining {len(pending_tasks)} in-flight send task(s) after an error", "warning")
            await asyncio.gather(*pending_tasks, return_exceptions=True)
            pending_tasks.clear()

    return total_fetched, unique_aids, withheld_records


async def await_and_aggregate_severity_results(
    severity_tasks: list[tuple[str, asyncio.Task]],
    current_completed_severities: list[str],
    context_store: ContentClientContextStore,
    spotlight_state: ContentClientState,
    snapshot_id: str,
    prior_withheld_records: list[dict] | None = None,
) -> tuple[int, set, list[str], list[dict]]:
    """Wait for all severity tasks and aggregate their results.

    Args:
        severity_tasks: List of (severity, task) tuples to await
        current_completed_severities: List of severities already completed
        context_store: Context store for state persistence
        spotlight_state: Current Spotlight state object
        snapshot_id: Snapshot ID for asset collection tracking
        prior_withheld_records: Records withheld by severities completed in previous cycles.
            New per-severity withheld records are appended so the seal covers all severities.

    Returns:
        Tuple of (total_vulnerabilities, all_unique_aids, updated_completed_severities,
        withheld_records). ``withheld_records`` holds the records withheld across all completed
        severities (this cycle + prior cycles). Each severity drains its own send tasks, so there
        is nothing left for this layer to await.
    """
    total_vulnerabilities = 0
    all_unique_aids: set = set()
    # Seed with records withheld in previous cycles so the seal isn't missing earlier severities.
    all_withheld_records: list[dict] = list(prior_withheld_records or [])

    for severity, task in severity_tasks:
        try:
            log_falcon_assets(f"Waiting for {severity} severity task to complete...", "info")
            severity_total, severity_aids, severity_withheld = await task
            total_vulnerabilities += severity_total
            all_unique_aids.update(severity_aids)
            all_withheld_records.extend(severity_withheld)
            log_falcon_assets(
                f"[{severity}] Completed: {severity_total} vulnerabilities, {len(severity_aids)} unique hosts", "info"
            )

            # Mark this severity as completed
            if severity not in current_completed_severities:
                current_completed_severities.append(severity)
                log_falcon_assets(f"[{severity}] Marked as completed. Total completed: {current_completed_severities}", "info")

                # Persist completed severities and the accumulated withheld records after each
                # severity completes, so a resumed run does not lose earlier severities' records.
                update_spotlight_state_and_metadata(
                    spotlight_state=spotlight_state,
                    cursor=None,  # No cursor needed for severity-based fetching
                    snapshot_id=snapshot_id,
                    total_fetched=0,  # Reset for next cycle
                    unique_aids=set(),  # Reset for next cycle
                    processed_aids=set(),  # Reset for next cycle
                    completed_severities=current_completed_severities,
                    withheld_records=all_withheld_records,
                )
                save_spotlight_state(context_store, spotlight_state)
                log_falcon_assets(
                    f"[{severity}] Saved completion state to context (withheld_records so far: {len(all_withheld_records)})",
                    "info",
                )

        except Exception as e:
            log_falcon_assets(f"[{severity}] Failed with error: {e}", "error")
            # Don't mark as completed if it failed - will retry next cycle
            continue

    log_falcon_assets(
        f"All severity queries completed. Total vulnerabilities: {total_vulnerabilities}, "
        f"Total unique hosts: {len(all_unique_aids)}",
        "info",
    )

    return total_vulnerabilities, all_unique_aids, current_completed_severities, all_withheld_records


async def finalize_severity_fetch(
    current_completed_severities: list[str],
    total_vulnerabilities: int,
    all_unique_aids: set,
    asset_handler: AssetsDeviceHandler,
    context_store: ContentClientContextStore,
    spotlight_state: ContentClientState,
    snapshot_id: str,
    withheld_records: list[dict] | None = None,
    lost_records_by_severity: dict[str, int] | None = None,
) -> None:
    """Finalize the severity fetch by waiting for background tasks and sealing snapshot if complete.

    Returns:
        None

    Args:
        current_completed_severities: List of severities completed in this cycle
        total_vulnerabilities: Total number of vulnerabilities fetched, cumulative across every
            cycle of this snapshot (not just the current cycle)
        all_unique_aids: Set of unique asset IDs seen in the current cycle
        asset_handler: Asset handler for enrichment
        context_store: Context store for state persistence
        spotlight_state: Current Spotlight state object
        snapshot_id: Snapshot ID for asset collection tracking
        withheld_records: Records withheld during fetching to send as the sealing batch.
            Each record is sent exactly once (only here), so the count stays exact.
        lost_records_by_severity: Per-severity counts of records XSIAM did not store. Only used to
            report a snapshot-level total on the seal line; it does not affect whether the snapshot
            seals. Severities that raised are absent, so the total is only meaningful when all
            severities completed.
    """
    withheld_records = withheld_records or []
    lost_records_by_severity = lost_records_by_severity or {}

    # Vulnerability send tasks are already drained per-severity, so there is nothing to await here.

    # Check if ALL severities have completed (including previously completed ones)
    all_severities_completed = set(current_completed_severities) == set(SPOTLIGHT_SEVERITIES)

    # Records XSIAM refused, across all severities. The declared count already excludes them,
    # so a non-zero total means the snapshot seals smaller than what Falcon returned.
    lost_records_total = sum(lost_records_by_severity.values())
    lossy_severities = {severity: lost for severity, lost in sorted(lost_records_by_severity.items()) if lost}

    if lost_records_total:
        # The declared count already excludes these, so the snapshot still seals - but it seals
        # smaller than what Falcon returned, which is otherwise invisible.
        log_falcon_assets(
            f"{lost_records_total} record(s) were not stored by XSIAM and are therefore not counted "
            f"in the declared total: {lossy_severities}. They are picked up on the next fetch cycle.",
            "warning",
        )

    if all_severities_completed:
        if not withheld_records:
            # Grand total is zero: there is no real record to seal with. Emitting an empty
            # request would not create a BQ row anyway (the original bug), so skip sealing.
            # This is a legitimately empty snapshot.
            log_falcon_assets("All severities completed but no records were fetched. Skipping seal (empty snapshot).", "info")
        else:
            # Send the final sealing batch with the withheld records and the actual total count.
            log_falcon_assets(
                f"All severities completed successfully. Sending final sealing batch for "
                f"snapshot_id={snapshot_id} with {len(withheld_records)} withheld record(s) and "
                f"total-items-count={total_vulnerabilities}",
                "info",
            )
            # All-or-nothing for the seal, unlike the bulk batches: count_stored=True returns
            # normally on a partial send, and since this call discards its result a failed seal
            # would reach the success path and reset the state needed to retry. Raising instead
            # lets fetch_spotlight_assets() skip the reset so the next cycle retries the seal.
            final_task = create_task_send_batch_to_xsiam_and_save_context(
                data=withheld_records,  # Real data rows so the count lands in BigQuery
                product=SPOTLIGHT_VULN_PRODUCT,
                snapshot_id=snapshot_id,
                items_count=total_vulnerabilities,  # Final total count
                batch_number=999999,  # High number to ensure it's processed last
                last_saved_batch_number=0,
                context_store=context_store,
                state=spotlight_state,
                save_state_callback=save_spotlight_state,
                data_type="assets",
                # The seal must land in one chunk, or a retry duplicates records and stored can
                # never equal declared. That is guaranteed by its size (<= 6 records), not by this
                # argument, which is clamped to the limit internally and only widens the threshold.
                chunk_size=XSIAM_EVENT_CHUNK_SIZE_LIMIT,
            )
            await final_task
            log_falcon_assets(
                f"Final sealing batch sent successfully for snapshot_id={snapshot_id} "
                f"(total-items-count={total_vulnerabilities})",
                "info",
            )

        total_assets_count = len(all_unique_aids)
        log_falcon_assets(
            f"Flushing remaining AIDs and waiting for asset enrichment tasks. Submitted AIDs: {total_assets_count}", "info"
        )
        try:
            await asset_handler.flush_remaining(submitted_aids_count=total_assets_count)
        except Exception as e:
            # flush_remaining deliberately raises on a failed asset seal so that it, and its own
            # callers, cannot mistake an unsealed snapshot for a sealed one. It is absorbed here,
            # and only here, because of what has already happened by this point: the vulnerability
            # snapshot sealed at the top of this function. Propagating would fail a cycle whose
            # vulnerability data is safely stored, and because the caller skips its state reset on
            # failure, the next cycle would re-enter finalize and seal the same vulnerability
            # snapshot_id a second time.
            #
            # The cost of absorbing is one unsealed asset snapshot: those rows stay invisible until
            # the next cycle, which starts from a fresh snapshot_id and re-enriches the same AIDs.
            # That is recoverable; a duplicate vulnerability seal is not.
            log_falcon_assets(
                f"Asset snapshot_id={snapshot_id} failed to seal; its rows stay invisible until the "
                f"next cycle re-enriches them. The vulnerability snapshot already sealed and is "
                f"unaffected. Error: {e}\n{traceback.format_exc()}",
                "error",
            )

        log_falcon_assets(
            f"Parallel severity fetch completed. Total vulnerabilities: {total_vulnerabilities}, "
            f"Total unique hosts: {len(all_unique_aids)}, Stored assets: {asset_handler.stored_assets_count}",
            "info",
        )

        # State will be cleared by fetch_spotlight_assets() after this function returns
        log_falcon_assets("All severities completed successfully.", "info")
    else:
        log_falcon_assets(
            f"Not all severities completed yet. Snapshot NOT sealed. Completed: {current_completed_severities}, "
            f"Remaining: {[s for s in SPOTLIGHT_SEVERITIES if s not in current_completed_severities]}",
            "warning",
        )
        log_falcon_assets(
            f"Partial fetch completed. Total vulnerabilities in this cycle: {total_vulnerabilities}, "
            f"Total unique hosts: {len(all_unique_aids)}. Will retry incomplete severities in next fetch.",
            "info",
        )


async def fetch_spotlight_by_severity_parallel(
    client: ContentClient,
    context_store: ContentClientContextStore,
    spotlight_state: ContentClientState,
    snapshot_id: str,
    completed_severities: list[str],
    prior_withheld_records: list[dict] | None = None,
) -> tuple[int, set]:
    """Orchestrate parallel vulnerability fetching across all severity levels.

    Runs 6 parallel queries (one per severity) to avoid cursor expiration issues.
    Each severity query maintains its own cursor and fetches continuously.
    Skips severities that have already completed in previous fetch cycles.

    Args:
        client: ContentClient instance for API calls
        context_store: Context store for state persistence
        spotlight_state: Current Spotlight state object
        snapshot_id: Snapshot ID for asset collection tracking
        completed_severities: List of severities already completed in previous cycles
        prior_withheld_records: Records withheld for the seal by severities completed in
            previous cycles, carried forward so the seal includes them.

    Returns:
        Tuple of (total_vulnerabilities, unique_aids)
    """
    log_falcon_assets("Starting parallel vulnerability fetch by severity", "info")
    log_falcon_assets(f"All severities: {SPOTLIGHT_SEVERITIES}", "info")
    log_falcon_assets(f"Previously completed severities: {completed_severities}", "info")

    # Skip already-completed severities. The smallest-first order keeps the two heaviest from
    # running together at cycle start.
    severities_to_fetch = [s for s in SPOTLIGHT_SEVERITIES if s not in completed_severities]

    # Track completed severities in this cycle (start with previously completed)
    current_completed_severities = completed_severities.copy()

    # Collected by each severity fetcher so the seal can report a snapshot-level lost total.
    # One integer per severity (never the records), so this is bounded at 6 entries.
    lost_records_by_severity: dict[str, int] = {}

    # Create asset handler for enrichment
    asset_handler = AssetsDeviceHandler(
        client=client,
        context_store=context_store,
        spotlight_state=spotlight_state,
        snapshot_id=snapshot_id,
        processed_aids=set(),  # Start fresh for this fetch
        batch_limit=MAX_FETCH_SPOTLIGHT_ASSETS,
    )

    async def fetch_one_severity(severity: str):
        # The semaphore is taken inside the task, not around create_task, so all severities are
        # queued up front and the next one starts the moment a slot frees up.
        async with get_severity_semaphore():
            return await fetch_vulnerabilities_by_severity(
                client=client,
                severity=severity,
                context_store=context_store,
                spotlight_state=spotlight_state,
                snapshot_id=snapshot_id,
                asset_handler=asset_handler,
                lost_records_by_severity=lost_records_by_severity,
            )

    severity_tasks = [(severity, asyncio.create_task(fetch_one_severity(severity))) for severity in severities_to_fetch]

    log_falcon_assets(
        f"Created {len(severity_tasks)} severity fetch tasks, {MAX_CONCURRENT_SEVERITIES} running at a time, "
        f"in order: {severities_to_fetch}",
        "info",
    )

    try:
        # Wait for all severity tasks and aggregate results
        (
            total_vulnerabilities,
            all_unique_aids,
            current_completed_severities,
            withheld_records,
        ) = await await_and_aggregate_severity_results(
            severity_tasks=severity_tasks,
            current_completed_severities=current_completed_severities,
            context_store=context_store,
            spotlight_state=spotlight_state,
            snapshot_id=snapshot_id,
            prior_withheld_records=prior_withheld_records,
        )

        await finalize_severity_fetch(
            current_completed_severities=current_completed_severities,
            total_vulnerabilities=total_vulnerabilities,
            all_unique_aids=all_unique_aids,
            asset_handler=asset_handler,
            context_store=context_store,
            spotlight_state=spotlight_state,
            snapshot_id=snapshot_id,
            withheld_records=withheld_records,
            lost_records_by_severity=lost_records_by_severity,
        )
    finally:
        # flush_remaining only runs when every severity completed, so on any other exit these are
        # still uploading - and the caller closes the shared XSIAM session as soon as this returns.
        if asset_handler.running_tasks:
            log_falcon_assets(
                f"Draining {len(asset_handler.running_tasks)} in-flight asset enrichment task(s) before teardown",
                "info",
            )
            await asset_handler.drain()

    return total_vulnerabilities, all_unique_aids


async def fetch_spotlight_assets():
    """Fetch Spotlight vulnerabilities using severity-based fetching.

    Severities are fetched MAX_CONCURRENT_SEVERITIES at a time (see SPOTLIGHT_SEVERITIES for the
    order), each with an independent cursor. Running fewer at once bounds peak memory and shortens
    the gap between a severity's pagination requests, which is what the cursor TTL is measured
    against. Expect roughly sum(severity durations) / MAX_CONCURRENT_SEVERITIES.

    1. Fetch each severity's vulnerabilities, two severities at a time, prefetching the next page
       while the current one is compressed and uploaded.
    2. Aggregate results across severities.
    3. Extract unique AIDs and enrich assets.
    4. Seal the snapshot once every severity has completed.
    """
    log_falcon_assets("Starting Spotlight assets fetch execution (severity-based parallel approach).", "info")
    fetch_start_time = time.monotonic()

    context_store = ContentClientContextStore(namespace="SpotlightAssets")
    (
        spotlight_state,
        snapshot_id,
        _total_fetched,
        _unique_aids_count,
        _processed_aids,
        completed_severities,
        prior_withheld_records,
    ) = load_spotlight_state(context_store)
    # Note: cursor is not used for severity-based fetching - each severity starts fresh
    log_falcon_assets(
        f"Starting run for snapshot_id={snapshot_id}, resuming with completed severities "
        f"{completed_severities} and {len(prior_withheld_records or [])} withheld record(s).",
        "info",
    )

    client = create_spotlight_client(context_store)

    try:
        # Fetch vulnerabilities in parallel by severity
        total_vulnerabilities, all_unique_aids = await fetch_spotlight_by_severity_parallel(
            client=client,
            context_store=context_store,
            spotlight_state=spotlight_state,
            snapshot_id=snapshot_id,
            completed_severities=completed_severities,
            prior_withheld_records=prior_withheld_records,
        )

        # Reset state after successful fetch (completed_severities already cleared in parallel function if all done).
        # Also clear the persisted withheld_records so they do not leak into the next snapshot.
        log_falcon_assets("Resetting Spotlight state after successful complete fetch")
        update_spotlight_state_and_metadata(
            spotlight_state=spotlight_state,
            cursor=None,
            snapshot_id="",
            total_fetched=0,
            unique_aids=set(),
            processed_aids=set(),
            completed_severities=[],  # Ensure it's cleared
            withheld_records=[],  # Clear persisted seal records for the next snapshot
        )
        save_spotlight_state(context_store, spotlight_state)

        fetch_elapsed = time.monotonic() - fetch_start_time
        fetch_minutes = fetch_elapsed / 60
        log_falcon_assets(
            f"Finished Spotlight assets fetch in {fetch_minutes:.1f} minutes ({fetch_elapsed:.0f}s). "
            f"Total vulnerabilities: {total_vulnerabilities}, "
            f"Total unique hosts: {len(all_unique_aids)}, "
            f"RSS: {_get_process_memory_mb()}",
            "info",
        )

        demisto.updateModuleHealth({"assetsPulled": total_vulnerabilities})

    except (ContentClientError, Exception) as e:
        log_falcon_assets(f"Error during Spotlight fetch: {e}", "error")

        if isinstance(e, ContentClientError):
            diagnosis = client.diagnose_error(e)
            log_falcon_assets(f"Issue: {diagnosis['issue']}, Solution: {diagnosis['solution']}", "error")

        raise

    finally:
        await client.aclose()
        await close_xsiam_session()


def fetch_cnapp_assets():
    log_falcon_assets("Starting fetch assets execution.", "info", asset="CNAPP Alerts")
    new_last_run, detections, items_count, snapshot_id = get_cnapp_assets()

    log_falcon_assets(
        f"Sending a batch of {len(detections)} assets to xsiam with {snapshot_id=}", log_type="debug", asset="CNAPP Alerts"
    )
    send_data_to_xsiam(
        data=detections,
        vendor=VENDOR,
        product=CNAPP_PRODUCT,
        data_type="assets",
        snapshot_id=snapshot_id,
        items_count=items_count,
        should_update_health_module=False,
    )
    log_falcon_assets("Finished sending a batch of assets.", log_type="debug", asset="CNAPP Alerts")

    log_falcon_assets(f"Preparing to save assets last run with {new_last_run=}.", log_type="debug", asset="CNAPP Alerts")
    demisto.setAssetsLastRun(new_last_run)
    log_falcon_assets("Assets last run was saved succesfuly.", log_type="debug", asset="CNAPP Alerts")

    demisto.updateModuleHealth({"assetsPulled": len(detections)})

    log_falcon_assets("Finished fetch assets exeuction.", log_type="info", asset="CNAPP Alerts")


def fetch_assets_command():
    log_falcon_assets("Starting fetch assets execution.", "info", asset="")
    params = demisto.params()
    fetch_assets_types = params.get("fetch_assets_type", "")

    if "CNAPP Alerts" in fetch_assets_types:
        fetch_cnapp_assets()

    if "Spotlight" in fetch_assets_types:
        asyncio.run(fetch_spotlight_assets())


def release_freed_memory() -> None:
    """Return memory freed during a cycle to the OS.

    Only meaningful in the long-running container: the scheduled flow exits after one cycle and the
    whole process is reclaimed anyway. Python's allocator keeps freed arenas, so without this a
    long-running process's RSS ratchets up towards the limit across cycles even though the objects
    themselves are gone. Best-effort: malloc_trim is glibc-only and simply skipped elsewhere.
    """
    global _LIBC
    collected = gc.collect()
    trimmed = False
    try:
        # Cached: this runs every cycle, and the library handle does not change.
        if _LIBC is None:
            _LIBC = ctypes.CDLL("libc.so.6")
        _LIBC.malloc_trim(0)
        trimmed = True
    except (OSError, AttributeError) as e:
        # OSError: no such library. AttributeError: loaded, but no malloc_trim (musl - which is
        # what the current image uses, so this is the normal path). Narrow on purpose: anything
        # else here is a real bug and should surface.
        log_falcon_assets(f"malloc_trim unavailable, skipping RSS trim: {e}", "debug")
    log_falcon_assets(f"Released freed memory ({collected} objects collected, {trimmed=}). RSS: {_get_process_memory_mb()}")


def long_running_spotlight_execution():
    """Continuously run the Spotlight vulnerabilities fetch in a long-running container.

    Opt-in alternative to the scheduled ``fetch-assets`` command, for tenants where a full fetch
    exceeds the assets fetch interval and is therefore repeatedly interrupted before sealing.
    Wraps ``fetch_spotlight_assets()`` as-is; only Spotlight is fetched here, while CNAPP Alerts
    stay on the regular assets fetch.

    Cycles are strictly sequential and start every LONG_RUNNING_ASSETS_INTERVAL_MINUTES
    (24 hours, not configurable). A cycle that overruns the period simply starts the next one
    immediately, so cycles never overlap.

    A cycle that *fails* does not wait out the remaining interval: it retries after
    LONG_RUNNING_FAILURE_RETRY_MINUTES, doubling per consecutive failure up to
    LONG_RUNNING_FAILURE_RETRY_MAX_MINUTES, so a fault that clears in minutes does not cost a full
    day of collection. The retry delay never exceeds what the normal schedule would have waited.
    """
    log_falcon_assets(
        f"Starting long-running Spotlight fetch loop (interval: {LONG_RUNNING_ASSETS_INTERVAL_MINUTES} minutes).",
        "info",
    )

    cycle_number = 0
    consecutive_failures = 0
    while True:
        cycle_start = time.monotonic()
        cycle_number += 1
        log_falcon_assets(f"Long-running Spotlight cycle {cycle_number} starting.", "info")
        cycle_failed = False
        try:
            asyncio.run(fetch_spotlight_assets())
            consecutive_failures = 0
            log_falcon_assets(
                f"Long-running Spotlight cycle {cycle_number} completed successfully in "
                f"{(time.monotonic() - cycle_start) / 60:.1f} minutes.",
                "info",
            )
        except Exception as e:  # noqa: BLE001 - a single bad cycle must not kill the container
            cycle_failed = True
            consecutive_failures += 1
            error_message = (
                f"Long-running Spotlight fetch cycle {cycle_number} failed "
                f"({consecutive_failures} consecutive); the container stays alive for the next "
                f"cycle. Error: {e}\n{traceback.format_exc()}"
            )
            demisto.error(error_message)
            log_falcon_assets(error_message, "error")

        # After the cycle's event loop is gone, so nothing holds the pages any more.
        release_freed_memory()

        elapsed = time.monotonic() - cycle_start
        # Interval is a period between cycle starts, not a gap between cycles: a 3-hour fetch on a
        # 24-hour interval still starts every 24 hours instead of every 27.
        sleep_seconds = max(0.0, LONG_RUNNING_ASSETS_INTERVAL_MINUTES * 60 - elapsed)

        if cycle_failed:
            # A cycle can fail in seconds, and waiting out the full interval would idle the
            # instance for ~24h over a fault that may clear in minutes. Exponential, and never
            # longer than the normal schedule.
            backoff_minutes = min(
                LONG_RUNNING_FAILURE_RETRY_MINUTES * (2 ** (consecutive_failures - 1)),
                LONG_RUNNING_FAILURE_RETRY_MAX_MINUTES,
            )
            sleep_seconds = min(sleep_seconds, backoff_minutes * 60)
            log_falcon_assets(
                f"Long-running Spotlight cycle failed after {elapsed / 60:.1f} minutes "
                f"({consecutive_failures} consecutive); retrying in {sleep_seconds / 60:.1f} minutes "
                f"instead of waiting out the {LONG_RUNNING_ASSETS_INTERVAL_MINUTES}-minute interval.",
                "warning",
            )
        elif sleep_seconds:
            log_falcon_assets(
                f"Long-running Spotlight cycle finished in {elapsed / 60:.1f} minutes; "
                f"sleeping {sleep_seconds / 60:.1f} minutes until the next cycle.",
                "info",
            )
        else:
            # Cycle met or exceeded the period; start the next immediately instead of piling up.
            log_falcon_assets(
                f"Long-running Spotlight cycle took {elapsed / 3600:.1f} hours, meeting or exceeding "
                f"the {LONG_RUNNING_ASSETS_INTERVAL_MINUTES}-minute interval; starting the next cycle immediately.",
                "info",
            )
        # Chunked rather than one ~24h time.sleep, which would leave the container unresponsive
        # to shutdown requests and health checks until it returned.
        remaining = sleep_seconds
        while remaining > 0:
            chunk = min(remaining, LONG_RUNNING_SLEEP_CHUNK_SECONDS)
            time.sleep(chunk)
            remaining -= chunk


def fetch_detections_by_product_type(
    current_fetch_info: dict,
    look_back: int,
    product_type: str,
    fetch_query: str,
    detections_type: str,
    detection_name_prefix: str,
    start_time_key: str,
    is_fetch_events: bool = False,
) -> tuple[List, dict]:
    """The fetch logic for idp, ods and mobile detections.

    Args:
        current_fetch_info (dict): The last run object.
        look_back (int): The number of minutes to lookback.
        product_type (str): The product_type, used for debug & query.
        fetch_query (str): The user's query param.
        detections_type (str): The detection type, used for debugging and context save.
        detection_name_prefix (str): The name prefix for the fetched incidents.
        start_time_key (str): The key to save as the incident occurred time.

    Returns:
        tuple[List, dict]: The list of the fetched incidents and the updated last object.
    """
    detections: List = []
    # The configured per-run limit (10000 for XSIAM, "Max incidents per fetch" for XSOAR).
    base_fetch_limit = MAX_FETCH_DETECTION_PER_API_CALL if is_fetch_events else INCIDENTS_PER_FETCH
    offset: int = current_fetch_info.get("offset") or 0
    start_fetch_time, end_fetch_time = get_fetch_run_time_range(
        last_run=current_fetch_info, first_fetch=FETCH_TIME, look_back=look_back, date_format=DETECTION_DATE_FORMAT
    )

    fetch_limit = current_fetch_info.get("limit") or base_fetch_limit

    # Build the base product/type filter clauses.
    # Most product types (e.g. idp, mobile, ngsiem, xdr, automated-lead, thirdparty) map to a single
    # `product:'<value>'` clause. ON_DEMAND ('ods') and OFP ('ofp') need `type:'<value>'` instead.
    # IOA needs a compound `product:'fcs'+type:'cloud-ioa'` selector.
    product_type_to_clauses: dict[str, tuple[str | None, str | None]] = {
        IncidentType.ON_DEMAND.value: (None, IncidentType.ON_DEMAND.value),
        IncidentType.OFP.value: (None, IncidentType.OFP.value),
        IncidentType.IOA_TYPE_TAG.value: ("fcs", IncidentType.IOA_TYPE_TAG.value),
    }
    product_clause_value, type_clause_value = product_type_to_clauses.get(product_type, (product_type, None))
    filter_clauses: list[str] = []
    if product_clause_value:
        filter_clauses.append(f"product:'{product_clause_value}'")
    if type_clause_value:
        filter_clauses.append(f"type:'{type_clause_value}'")
    filter_clauses.append(f"created_timestamp:>'{start_fetch_time}'")
    filter = "+".join(filter_clauses)

    if fetch_query:
        filter = f"({filter})+({fetch_query})"
    # The API rejects requests where offset + limit exceeds MAX_FETCH_SIZE. With look_back, fetch_limit can grow
    # past that bound, so cap the value sent to the API while keeping fetch_limit for dedup and last_run bookkeeping.
    api_limit = min(fetch_limit, MAX_FETCH_SIZE - offset)
    response = get_detections_ids(filter_arg=filter, limit=api_limit, offset=offset, product_type=product_type)
    detections_ids: list[dict] = demisto.get(response, "resources", [])
    demisto.debug(f"CrowdStrikeFalconMsg: Total fetched detections: {len(detections_ids)}")
    total_detections = demisto.get(response, "meta.pagination.total")
    offset = calculate_new_offset(offset, len(detections_ids), total_detections)
    if offset:
        if offset + fetch_limit > MAX_FETCH_SIZE:
            demisto.debug(
                f"CrowdStrikeFalconMsg: The new offset: {offset} + limit: {fetch_limit} reached "
                f"{MAX_FETCH_SIZE}, resetting the offset to 0"
            )
            offset = 0
        demisto.debug(f"CrowdStrikeFalconMsg: The new {detections_type} offset is {offset}")

    if detections_ids:
        raw_res = get_detection_entities(detections_ids)
        if "resources" in raw_res:
            full_detections = demisto.get(raw_res, "resources")
            for detection in full_detections:
                detection["incident_type"] = detections_type
                detection_to_context = detection_to_incident_context(
                    detection, detection_name_prefix, start_time_key, is_fetch_events=is_fetch_events
                )
                detections.append(detection_to_context)
        detections = (
            truncate_long_time_str(detections, "occurred")
            if product_type
            in {IncidentType.ON_DEMAND.value, IncidentType.OFP.value, IncidentType.NGSIEM_DETECTION, IncidentType.THIRD_PARTY}
            else detections
        )
        detections = filter_incidents_by_duplicates_and_limit(
            incidents_res=detections, last_run=current_fetch_info, fetch_limit=fetch_limit, id_field="name"
        )

    demisto.debug(f"CrowdstrikeFalconMsg: last_run before update: {current_fetch_info}")
    current_fetch_info = update_last_run_object(
        last_run=current_fetch_info,
        incidents=detections,
        fetch_limit=base_fetch_limit,
        start_fetch_time=start_fetch_time,
        end_fetch_time=end_fetch_time,
        look_back=look_back,
        created_time_field="occurred",
        id_field="name",
        date_format=DETECTION_DATE_FORMAT,
        new_offset=offset,
    )
    demisto.debug(f"CrowdstrikeFalconMsg: last_run after update: {current_fetch_info}")
    demisto.debug(f"CrowdstrikeFalconMsg: Ending fetch {detections_type}. Fetched {len(detections)}")
    return detections, current_fetch_info


def fetch_ngsiem_cases(last_run: dict, look_back: int, fetch_query: str):
    """
    Fetches NGSIEM cases from CrowdStrikeFalcon
    :param last_run: The last run object
    :param look_back: The look back time in minutes
    :param fetch_query: The fetch query
    :return: A tuple containing a list of cases and the updated last run object
    """
    cases = []
    offset = last_run.get("offset", 0)
    fetch_limit = last_run.get("limit", INCIDENTS_PER_FETCH)
    start_fetch_time, end_fetch_time = get_fetch_run_time_range(
        last_run=last_run, first_fetch=FETCH_TIME, look_back=look_back, date_format=DETECTION_DATE_FORMAT
    )

    # build query and fetch cases data
    filter = f"created_timestamp:>'{start_fetch_time}'"
    if fetch_query:
        filter += f"+{fetch_query}"
    demisto.debug(f"CrowdStrikeFalconMsg: fetching NGSIEM case ids with: {filter=}, {fetch_limit=}, {offset=}")
    total_cases, ids = get_cases_data(filter, fetch_limit, offset)
    demisto.debug(f"CrowdStrikeFalconMsg: fetched a total of {len(ids)} NGSIEM case ids")

    # calculate new offset
    offset = calculate_new_offset(offset, len(ids), total_cases)
    if offset and offset + fetch_limit > MAX_FETCH_SIZE:
        demisto.debug(
            f"CrowdStrikeFalconMsg: The new offset: {offset} + limit: {fetch_limit} reached "
            f"{MAX_FETCH_SIZE}, resetting the offset to 0"
        )
        offset = 0
    demisto.debug(f"CrowdStrikeFalconMsg: The new ngsiem cases offset is {offset}")

    # fetch cases details if ids exist
    if ids:
        cases_details = get_cases_details(ids)
        # add incident type and append to list
        demisto.debug(f"CrowdStrikeFalconMsg: fetched cases details: {json.dumps(cases_details)=}")
        for case in cases_details:
            add_mirroring_fields(case)
            case["incident_type"] = NGSIEM_CASE
            fix_time_field(case, "created_timestamp")
            case_context = {
                "name": f"{NGSIEM_CASE} ID: {case.get('id')}",
                "occurred": case.get("created_timestamp"),
                "severity": case.get("severity"),
                "rawJSON": json.dumps(case),
            }
            cases.append(case_context)
        demisto.debug(f"cases before filter: {cases=}")
        cases = filter_incidents_by_duplicates_and_limit(
            incidents_res=cases, last_run=last_run, fetch_limit=fetch_limit, id_field="name"
        )
    demisto.debug(f"CrowdstrikeFalconMsg: cases last_run before update: {last_run}")
    last_run = update_last_run_object(
        last_run=last_run,
        incidents=cases,
        fetch_limit=fetch_limit,
        start_fetch_time=start_fetch_time,
        end_fetch_time=end_fetch_time,
        look_back=look_back,
        created_time_field="occurred",
        id_field="name",
        date_format=DETECTION_DATE_FORMAT,
        new_offset=offset,
    )
    demisto.debug(f"CrowdstrikeFalconMsg: cases last_run after update: {last_run}")
    demisto.debug(f"CrowdstrikeFalconMsg: Ending NGSIEM Cases fetch. Fetched {len(cases)}")
    demisto.debug(f"CrowdstrikeFalconMsg: Ending NGSIEM Cases fetch. {cases=}")
    return cases, last_run


def parse_ioa_iom_incidents(
    fetched_data: list[dict[str, Any]],
    last_date: str,
    last_fetched_ids: list[str],
    date_key: str,
    id_key: str,
    date_format: str,
    is_paginating: bool,
    to_incident_context: Callable[[dict[str, Any], str], dict[str, Any]],
    incident_type: str,
) -> tuple[list[dict[str, Any]], list[str], str]:
    """This function is in charge of parsing IOA, and IOM data from their respective API,
    to create incidents from them.

    Args:
        fetched_data (list[dict[str, Any]]): The fetched data.
        last_date (str): The last date saved in the last run object.
        last_fetched_ids (list[str]): The last fetched IDs.
        date_key (str): The key of the value that holds the date in the API.
        id_key (str): The key of the value that holds the ID in the API.
        date_format (str): The date format.
        is_paginating (bool): Whether we are doing pagination or not. When false, the previously fetched IDs
        will NOT be considered for duplicates removal.
        new_next_token (str | None): The next token that will be used in the next run.
        next_token (str | None): The next token that was used in the current round.
        to_incident_context (Callable[[dict[str, Any], str], dict[str, Any]]): The function that is used to convert
        data from the API to an incident.
        incident_type (str): The incident type.

    Returns:
        tuple[list[dict[str, Any]], list[str], str]: The fetched incidents, the fetched ids, the largest date
        found withing the fetched incidents.
    """
    incidents: list[dict[str, Any]] = []
    fetched_ids: list[str] = []
    # Hold the date_time_since of all fetched incidents, to acquire the largest date
    fetched_dates: list[datetime] = [safe_strptime(last_date, date_format)]
    for data in fetched_data:
        data_id = data.get(id_key, "")
        if data_id not in last_fetched_ids:
            demisto.debug(f"Creating an incident for CrowdStrike CSPM ID: {data_id}")
            fetched_ids.append(data_id)
            incident_context = to_incident_context(data, incident_type)
            incidents.append(incident_context)
            event_created = reformat_timestamp(demisto.get(data, date_key, ""), date_format)  # type: ignore
            fetched_dates.append(safe_strptime(event_created, date_format))
        else:
            demisto.debug(f"Ignoring CSPM incident with {data_id=} - was already fetched in the previous run")
    new_last_date = max(fetched_dates).strftime(date_format)
    if is_paginating:
        demisto.debug(f"Current run did pagination, or next one will, keeping {len(last_fetched_ids)} IDs from last fetch")
        # If the next run will do pagination, or the current run did pagination, we should keep the ids from the last fetch
        # until progress is made, so we exclude them in the next fetch.
        fetched_ids.extend(last_fetched_ids)
    return incidents, fetched_ids, new_last_date


def get_recon_notification_ids_for_fetch(
    filter: str, recon_offset: Optional[int], limit: int = INCIDENTS_PER_FETCH, sort: str = "created_date|asc", query: str = ""
) -> tuple[list[str], int, int]:
    """
    Get the Recon notification IDs for fetch.

    :param filter: The filter to use.
    :param recon_offset: The offset to start from.
    :param limit: The limit of the results.
    :param sort: The sort order.
    :param query: The query to use.
    :return: A tuple containing the IDs, the offset, and the total number of results.
    """
    params = assign_params(filter=filter, limit=limit, offset=recon_offset, sort=sort, q=query)
    demisto.debug(f"Recon-Log Recon notifications query params: {params=}")
    # The API limit of this request(limit + offset) is 10K
    raw = http_request("GET", "/recon/queries/notifications/v1", params=params)

    ids = raw.get("resources", [])
    pagination = dict_safe_get(raw, ["meta", "pagination"]) or {}

    total = pagination.get("total", 0)
    offset = pagination.get("offset", 0)

    demisto.debug(f"Recon-Log Recon notifications pagination object: {pagination=}")

    return ids, offset, total


def get_recon_notifications_detailed(notification_ids: list[str]) -> list[dict[str, Any]]:
    """
    Get the Recon notification entities with pagination support.

    Args:
        notification_ids (list[str]): The Recon notification IDs.

    Returns:
        list[dict[str, Any]]: A list of the Recon notification entities.
    """
    if not notification_ids:
        return []
    demisto.debug(f"Recon-Log get_recon_notifications_detailed: {notification_ids=}")
    all_resources: list[dict[str, Any]] = []
    offset = 0
    total = offset + 1
    while offset < total:
        query_params = {"ids": notification_ids, "offset": offset}
        demisto.debug(f"Recon-Log Recon notifications detailed request params: {query_params=}")
        raw = http_request(method="GET", url_suffix="/recon/entities/notifications-detailed/v1", params=query_params)

        all_resources.extend(raw.get("resources", []))

        pagination = dict_safe_get(raw, ["meta", "pagination"], {})
        total = pagination.get("total", 0)
        limit = pagination.get("limit", 1)
        offset = pagination.get("offset", 0) + limit

        demisto.debug(f"Recon-Log pagination info: {offset=}, {total=}, {limit=} for detailed notifications")
    return all_resources


def recon_notifications_pagination(
    filter: str,
    recon_offset: Optional[int],
    api_limit: int = MAX_FETCH_SIZE,
    fetch_limit: int = INCIDENTS_PER_FETCH,
    is_fetch: bool = True,
) -> tuple[list[str], list[dict[str, Any]], int | None]:
    """
    Paginates through Recon notifications based on a filter and fetch limits.

    It first fetches notification IDs using pagination, and optionally retrieves
    the detailed notification data for incident creation.

    Args:
        filter: The query filter string to apply to the notifications API.
        api_limit: The maximum number of items to request per single API call.
        recon_offset: The offset (page token) for the current pagination request.
        fetch_limit: The maximum number of total incidents to collect in this run.
                     Defaults to INCIDENTS_PER_FETCH.
        is_fetch: If True, detailed notification data is fetched. If False, only IDs are collected.
                  Defaults to True (used during incident fetching).

    Returns:
        A tuple containing:
        1. collected_ids: A list of all fetched notification IDs (str).
        2. collected_notifications_detailed: A list of dictionaries containing detailed
           notification information (only if is_fetch is True).
        3. next_offset: The offset for the next pagination request (int) or None if
           all results were fetched in this iteration or if is_fetch is False.
    """

    fetch_query = demisto.params().get("recon_fetch_query", "")
    demisto.debug(f"Recon-Log Doing Recon pagination with: {filter=}, {recon_offset=}, {api_limit=}, {fetch_limit=}")

    ids, offset, remote_total = get_recon_notification_ids_for_fetch(
        filter=filter, recon_offset=recon_offset, limit=min(api_limit, fetch_limit), query=fetch_query
    )
    demisto.debug(f"Recon-Log Pagination results: {len(ids)=}, {offset=}")
    full_notifications_deta = []
    if is_fetch:
        full_notifications_deta = get_recon_notifications_detailed(notification_ids=ids)

    next_offset = offset + len(ids) if offset + len(ids) < remote_total else 0

    if not is_fetch:
        return ids, [], None
    return ids, full_notifications_deta, next_offset


def recon_notification_to_incident(recon_notification: dict[str, Any], incident_type: str) -> dict[str, Any]:
    """Create an incident from a Recon notification entity.

    Args:
        recon_notification (dict[str, Any]): A Recon notification entity.
        incident_type (str): The incident type.

    Returns:
        dict[str, Any]: An incident from a Recon notification entity.
    """
    incident_metadata = assign_params(
        mirror_direction=MIRROR_DIRECTION, mirror_instance=INTEGRATION_INSTANCE, incident_type=incident_type
    )
    severity_map = {
        "low": IncidentSeverity.LOW,
        "medium": IncidentSeverity.MEDIUM,
        "high": IncidentSeverity.HIGH,
        "critical": IncidentSeverity.CRITICAL,
        "unknown": IncidentSeverity.UNKNOWN,
    }
    raw_severity = dict_safe_get(recon_notification, ["notification", "rule_priority"], "unknown")

    incident_context = {
        "name": recon_notification.get("id"),
        "occurred": dict_safe_get(recon_notification, ["notification", "created_date"], ""),
        "severity": severity_map.get(str(raw_severity).lower()),
        "rawJSON": json.dumps(recon_notification | incident_metadata),
    }
    return incident_context


def create_recon_filter(is_paginating: bool, last_fetch_filter: str, last_created_date: str, first_fetch_timestamp: str) -> str:
    """Retrieve the Recon filter that will be used in the current fetch round.
    Args:
        is_paginating (bool): Whether we are doing pagination or not.
        last_fetch_filter (str): The last fetch filter that was used in the previous round.
        last_created_date (str): The last created timestamp.
        first_fetch_timestamp (str): The first fetch timestamp.

    Raises:
        DemistoException: If paginating and last filter is an empty string.

    Returns:
        str: The Recon filter that will be used in the current fetch.
    """
    filter = "created_date:"
    if is_paginating:
        if not last_fetch_filter:
            raise DemistoException("Last fetch filter must not be empty when doing pagination")
        # Doing pagination, we need to use the same fetch query as the previous round
        filter = last_fetch_filter
        demisto.debug(f"Recon-Log Doing pagination, using the same query as the previous round. Filter is {filter}")
    else:
        if last_created_date == first_fetch_timestamp:
            # First fetch,
            filter = f"{filter}>='{last_created_date}'"
            demisto.debug(f"Recon-Log First fetch, looking for created_date >= {last_created_date=}. Filter is {filter}")
        else:
            # Not first fetch,
            filter = f"{filter}>'{last_created_date}'"
            demisto.debug(f"Recon-Log Not first fetch, looking for created_date > {last_created_date=}. Filter is {filter}")
    return filter


def fetch_recon_incidents(recon_last_run: Dict[str, Any]) -> tuple[List[Dict], Dict[str, Any]]:
    """
    Fetches Recon notifications and converts them into XSOAR incidents.

    Args:
        recon_last_run: A dictionary containing the last run object for Recon,
                        including offset, last fetched timestamp, and IDs.

    Returns:
        A tuple containing:
        1. A list of incident dictionaries to be created in XSOAR.
        2. A dictionary representing the updated last run object for the next fetch.
    """
    demisto.debug(f"Recon-Log {recon_last_run=}")

    last_ids, recon_offset, last_created, first_fetch_ts = get_current_fetch_data(
        last_run_object=recon_last_run,
        date_format=DATE_FORMAT,
        last_date_key="last_created_date",
        next_token_key="recon_offset",
        last_fetched_ids_key="last_resource_ids",
    )
    demisto.debug(f"Recon-Log Recon fetch current last run: {last_ids=},{recon_offset=},{last_created=},{first_fetch_ts=}")

    # Validate if offset + limit exceeds the 10,000 record limit
    offset_int = arg_to_number(recon_offset) or 0
    if offset_int + min(MAX_FETCH_SIZE, INCIDENTS_PER_FETCH) > 10000:
        demisto.debug(f"Recon-Log: Offset {offset_int} exceeds limit. Resetting offset.")
        return [], {
            "recon_offset": 0,
            "last_created_date": last_created,
            "last_resource_ids": last_ids,
        }

    filter = create_recon_filter(
        is_paginating=bool(recon_offset),
        last_fetch_filter=recon_last_run.get("last_fetch_filter", ""),
        last_created_date=last_created,
        first_fetch_timestamp=first_fetch_ts,
    )
    demisto.debug(f"Recon-Log Recon fetch filter: {filter=}")

    ids, notifications_detailed, new_offset = recon_notifications_pagination(
        filter=filter, recon_offset=arg_to_number(recon_offset)
    )
    demisto.debug(f"Recon-Log Fetched the following Recon notification IDs: [{', '.join(ids)}]")

    recon_incidents, fetched_ids, new_created_ts = parse_ioa_iom_incidents(
        fetched_data=notifications_detailed,
        last_date=last_created,
        last_fetched_ids=last_ids,
        date_key="notification.created_date",
        id_key="id",
        date_format=RECON_DATE_FORMAT,
        is_paginating=bool(new_offset),
        to_incident_context=recon_notification_to_incident,
        incident_type=RECON_NOTIFICATION,
    )

    updated_run = {
        "recon_offset": new_offset,
        "last_created_date": new_created_ts,
        "last_fetch_filter": filter,
        "last_resource_ids": fetched_ids or last_ids,
    }
    return recon_incidents, updated_run


def get_current_fetch_data(
    last_run_object: dict[str, Any],
    date_format: str,
    last_date_key: str,
    next_token_key: str,
    last_fetched_ids_key: str,
) -> tuple[list[str], str | None, str, str]:
    """Returns the last fetched ids, next token that will be used in current round, last date
    found in the last run object, and the first fetch timestamp.

    Args:
        last_run_object (dict[str, Any]): The last run object.
        date_format (str): The date format.
        last_date_key (str): The key of the value that holds the date in the last run object.
        next_token_key (str): The key of the value that holds the next token in the last run object.
        last_fetched_ids_key (str): The key of the value that holds the last fetched ids in the
        last run object.

    Returns:
        tuple[list[str], str | None | int, str, str]: The last fetched IDs, the next token/offset that will be used
        in the current fetch round, the last date saved in the last run object, and the first
        fetch timestamp.
    """
    first_fetch_timestamp = reformat_timestamp(
        time=FETCH_TIME, date_format=date_format, dateparser_settings={"TIMEZONE": "UTC", "RETURN_AS_TIMEZONE_AWARE": True}
    )
    last_date = last_run_object.get(last_date_key, first_fetch_timestamp)
    # The next token is used when not all the results have been returned from the API, therefore,
    # we would need to do pagination using the next token query parameter
    next_token = last_run_object.get(next_token_key)
    # In order to deal with duplicates, we retrieve the last resource ids of the last run, so we can
    # compare them with the newly fetched ids, and ignore any duplicates
    last_fetched_ids: list[str] = last_run_object.get(last_fetched_ids_key, [])
    return last_fetched_ids, next_token, last_date, first_fetch_timestamp


def create_iom_filter(
    is_paginating: bool, last_fetch_filter: str, last_scan_time: str, first_fetch_timestamp: str, configured_fetch_query: str
) -> str:
    """Retrieve the IOM filter that will be used in the current fetch round.

    Args:
        is_paginating (bool): Whether we are doing pagination or not.
        last_fetch_filter (str): The last fetch filter that was used in the previous round.
        last_scan_time (str): The last scan time.
        first_fetch_timestamp (str): The first fetch timestamp.
        configured_fetch_query (str): The fetched query configured by the user.

    Raises:
        DemistoException: If paginating and last filter is an empty string.

    Returns:
        str: The IOM filter that will be used in the current fetch.
    """
    filter = "scan_time:"
    if is_paginating:
        if not last_fetch_filter:
            raise DemistoException("Last fetch filter must not be empty when doing pagination")
        # Doing pagination, we need to use the same fetch query as the previous round
        filter = last_fetch_filter
        demisto.debug(f"Doing pagination, using the same query as the previous round. Filter is {filter}")
    else:
        # If entered here, that means we aren't doing pagination
        if last_scan_time == first_fetch_timestamp:
            # First fetch, we want to include resources with a scan time
            # EQUAL or GREATER than the first fetch timestamp
            filter = f"{filter} >='{last_scan_time}'"
            demisto.debug(f"First fetch, looking for scan time >= {last_scan_time=}. Filter is {filter}")
        else:
            # Not first fetch, we only want to include resources with a scan time
            # GREATER than the last configured scan time, to prevent duplicates.
            filter = f"{filter} >'{last_scan_time}'"
            demisto.debug(f"Not first fetch, only looking for scan time > {last_scan_time=}. Filter is {filter}")
    if configured_fetch_query and not is_paginating:
        # If the user entered a fetch query, then append it to the filter
        demisto.debug("User entered fetch query, appending to filter")
        filter = f"{filter}+{configured_fetch_query}"
    return filter


def validate_iom_fetch_query(iom_fetch_query: str) -> None:
    if "scan_time" in iom_fetch_query:
        raise DemistoException("scan_time is not allowed as part of the IOM fetch query.")


def add_seconds_to_date(date: str, seconds_to_add: int, date_format: str) -> str:
    """Takes in a date in string format, and adds seconds to it according to seconds_to_add.

    Args:
        date (str): The date we want to add seconds to it.
        seconds_to_add (int): The amount of seconds to add to the date.
        date_format (str): The date format.

    Returns:
        str: The date with an increase in seconds.
    """
    added_datetime = safe_strptime(date, date_format) + timedelta(seconds=seconds_to_add)
    return added_datetime.strftime(date_format)


def reformat_timestamp(time: str, date_format: str, dateparser_settings: Any | None = None) -> str:
    """Format the given time according to the supplied date format.

    Args:
        time (str): The time to format.
        date_format (str): The date format.

    Raises:
        DemistoException: If the time is not a proper date string.

    Returns:
        str: The time in the supplied format.
    """
    if parsed_scan_time := dateparser.parse(time, settings=dateparser_settings):
        return parsed_scan_time.strftime(date_format)
    else:
        raise DemistoException(f"{time=} is not a proper date string")


def iom_resource_to_incident(iom_resource: dict[str, Any], incident_type: str) -> dict[str, Any]:
    """Create an incident from an IOM entity.

    Args:
        iom_resource (dict[str, Any]): An IOM entity.
        incident_type (str): The incident type.

    Returns:
        dict[str, Any]: An incident from an IOM entity.
    """
    incident_metadata = assign_params(
        mirror_direction=MIRROR_DIRECTION, mirror_instance=INTEGRATION_INSTANCE, incident_type=incident_type
    )

    incident_context = {
        "name": f'IOM Event ID: {iom_resource.get("id")}',
        "rawJSON": json.dumps(iom_resource | incident_metadata),
    }
    return incident_context


def iom_ids_pagination(
    filter: str, api_limit: int, iom_next_token: str | None, fetch_limit: int = INCIDENTS_PER_FETCH
) -> tuple[list[str], str | None]:
    """This is in charge of doing the pagination process in a single fetch run, since the fetch limit can be greater than
    the api limit, in such a case, we do multiple API calls until we reach the fetch limit, or no more results are found by the
    API.

    Args:
        filter (str): The IOM filter query parameter.
        api_limit (int): The API limit
        iom_next_token (str | None): The IOM next token to start the pagination from.
        fetch_limit (int, optional): The fetch limit. Defaults to INCIDENTS_PER_FETCH.

    Returns:
        tuple[list[dict[str, Any]], str | None]: A tuple where the first element is the fetched resources, and the second is the
        next token that will be used in the next fetch run.
    """
    total_incidents_count = 0
    iom_new_next_token = iom_next_token
    fetched_iom_events: list[str] = []
    continue_pagination = True
    while continue_pagination:
        demisto.debug(f"Doing IOM pagination with the arguments: {filter=}, {api_limit=}, {iom_new_next_token=},{fetch_limit=}")
        iom_resource_ids, iom_new_next_token = get_iom_ids_for_fetch(
            filter=filter, iom_next_token=iom_new_next_token, limit=min(api_limit, fetch_limit - total_incidents_count)
        )
        fetched_iom_events.extend(iom_resource_ids)
        total_incidents_count += len(iom_resource_ids)
        demisto.debug(f"Results of IOM pagination: {total_incidents_count=}, {iom_new_next_token=}")
        if total_incidents_count >= fetch_limit or iom_new_next_token is None:
            # If the number of fetched incidents reaches the fetching limit, or there are no more results to be fetched
            # (by checking the next token variable), then we should stop the pagination process
            continue_pagination = False
    return fetched_iom_events, iom_new_next_token


def get_iom_ids_for_fetch(
    filter: str, iom_next_token: str | None = None, limit: int = INCIDENTS_PER_FETCH
) -> tuple[list[str], str | None]:
    """Do a single API call to receive IOM resource ids.

    Args:
        filter (str | None): The filter to use when fetching IOM events.
        iom_next_token (int | None): The next token to be used as part of the pagination process.
        limit (int, optional): The maximum amount to fetch IOA events. Defaults to INCIDENTS_PER_FETCH.

    Returns:
        tuple[list[dict[str, Any]], str | None]: A tuple where the first element is the returned events, and the second is the
        next token that will be used in the next API call.
    """
    query_params = assign_params(filter=filter, limit=limit, next_token=iom_next_token)
    demisto.debug(f"IOM {query_params=}")
    raw_response = http_request(method="GET", url_suffix="/detects/queries/iom/v2", params=query_params)
    resource_ids = raw_response.get("resources", [])
    pagination_obj = demisto.get(raw_response, "meta.pagination", {})
    demisto.debug(f"{pagination_obj=}")
    next_token = pagination_obj.get("next_token")
    if next_token:
        # If next_token has a value, that means more pagination is needed, and the next run should use it
        return resource_ids, next_token
    else:
        # If it is None, that means no more pagination is required, therefore,
        # the next token for the next run should be None
        return resource_ids, None


def get_iom_resources(iom_resource_ids: list[str]) -> list[dict[str, Any]]:
    """Get the IOM entities/details that were fetched.

    Args:
        iom_resource_ids (list[str]): The IOM resource IDs.

    Returns:
        list[dict[str, Any]]: A list of the IOM entities.
    """
    if iom_resource_ids:
        query_params = "&".join(f"ids={resource_id}" for resource_id in iom_resource_ids)
        raw_response = http_request("GET", "/detects/entities/iom/v2", params=query_params)
        return raw_response.get("resources", [])
    else:
        return []


def upload_ioc_command(
    ioc_type=None, value=None, policy=None, expiration_days=None, share_level=None, description=None, source=None
):
    """
    :param ioc_type: The type of the indicator:
    :param policy :The policy to enact when the value is detected on a host.
    :param share_level: The level at which the indicator will be shared.
    :param expiration_days: This represents the days the indicator should be valid for.
    :param source: The source where this indicator originated.
    :param description: A meaningful description of the indicator.
    :param value: The string representation of the indicator.
    """
    raw_res = upload_ioc(ioc_type, value, policy, expiration_days, share_level, description, source)
    handle_response_errors(raw_res)
    iocs = search_iocs(ids=f"{ioc_type}:{value}").get("resources")
    if not iocs:
        raise DemistoException("Failed to create IOC. Please try again.")
    ec = [get_trasnformed_dict(iocs[0], IOC_KEY_MAP)]
    enrich_ioc_dict_with_ids(ec)
    return create_entry_object(
        contents=raw_res,
        ec={"CrowdStrike.IOC(val.ID === obj.ID)": ec},
        hr=tableToMarkdown("Custom IOC was created successfully", ec),
    )


def update_ioc_command(
    ioc_type=None, value=None, policy=None, expiration_days=None, share_level=None, description=None, source=None
):
    """
    :param ioc_type: The type of the indicator:
    :param policy :The policy to enact when the value is detected on a host.
    :param share_level: The level at which the indicator will be shared.
    :param expiration_days: This represents the days the indicator should be valid for.
    :param source: The source where this indicator originated.
    :param description: A meaningful description of the indicator.
    :param value: The string representation of the indicator.
    """
    raw_res = update_ioc(ioc_type, value, policy, expiration_days, share_level, description, source)
    handle_response_errors(raw_res)
    iocs = search_iocs(ids=f"{ioc_type}:{value}").get("resources")
    ec = [get_trasnformed_dict(iocs[0], IOC_KEY_MAP)]
    enrich_ioc_dict_with_ids(ec)
    return create_entry_object(
        contents=raw_res,
        ec={"CrowdStrike.IOC(val.ID === obj.ID)": ec},
        hr=tableToMarkdown("Custom IOC was created successfully", ec),
    )


def search_iocs_command(
    types=None,
    values=None,
    policies=None,
    sources=None,
    from_expiration_date=None,
    to_expiration_date=None,
    share_levels=None,
    limit=None,
    sort=None,
    offset=None,
):
    """
    :param types: A list of indicator types. Separate multiple types by comma.
    :param values: Comma-separated list of indicator values
    :param policies: Comma-separated list of indicator policies
    :param sources: Comma-separated list of IOC sources
    :param from_expiration_date: Start of date range to search (YYYY-MM-DD format).
    :param to_expiration_date: End of date range to search (YYYY-MM-DD format).
    :param share_levels: A list of share levels. Only red is supported.
    :param limit: The maximum number of records to return. The minimum is 1 and the maximum is 500. Default is 100.
    :param sort: The order of the results. Format
    :param offset: The offset to begin the list from
    """
    raw_res = search_iocs(
        types=types,
        values=values,
        policies=policies,
        sources=sources,
        sort=sort,
        offset=offset,
        expiration_from=from_expiration_date,
        expiration_to=to_expiration_date,
        share_levels=share_levels,
        limit=limit,
    )
    if not raw_res:
        return create_entry_object(hr="Could not find any Indicators of Compromise.")
    handle_response_errors(raw_res)
    iocs = raw_res.get("resources")
    ec = [get_trasnformed_dict(ioc, IOC_KEY_MAP) for ioc in iocs]
    enrich_ioc_dict_with_ids(ec)
    return create_entry_object(
        contents=raw_res, ec={"CrowdStrike.IOC(val.ID === obj.ID)": ec}, hr=tableToMarkdown("Indicators of Compromise", ec)
    )


def get_ioc_command(ioc_type: str, value: str):
    """
    :param ioc_type: The type of the indicator
    :param value: The IOC value to retrieve
    """
    raw_res = search_iocs(ids=f"{ioc_type}:{value}")
    handle_response_errors(raw_res, "Could not find any Indicators of Compromise.")
    iocs = raw_res.get("resources")
    ec = [get_trasnformed_dict(ioc, IOC_KEY_MAP) for ioc in iocs]
    enrich_ioc_dict_with_ids(ec)
    return create_entry_object(
        contents=raw_res, ec={"CrowdStrike.IOC(val.ID === obj.ID)": ec}, hr=tableToMarkdown("Indicator of Compromise", ec)
    )


def delete_ioc_command(ioc_type, value):
    """
    :param ioc_type: The type of the indicator
    :param value: The IOC value to delete
    """
    raw_res = delete_ioc(ioc_type, value)
    handle_response_errors(raw_res, "The server has not confirmed deletion, please manually confirm deletion.")
    ids = f"{ioc_type}:{value}"
    return create_entry_object(contents=raw_res, hr=f"Custom IOC {ids} was successfully deleted.")


def search_custom_iocs_command(
    types: list | str | None = None,
    values: list | str | None = None,
    sources: list | str | None = None,
    expiration: str | None = None,
    limit: str = "50",
    sort: str | None = None,
    offset: str | None = None,
    next_page_token: str | None = None,
) -> list[dict]:
    """
    :param types: A list of indicator types. Separate multiple types by comma.
    :param values: Comma-separated list of indicator values
    :param sources: Comma-separated list of IOC sources
    :param expiration: The date on which the indicator will become inactive. (YYYY-MM-DD format).
    :param limit: The maximum number of records to return. The minimum is 1 and the maximum is 500. Default is 100.
    :param sort: The order of the results. Format
    :param offset: The offset to begin the list from
    :param next_page_token: A pagination token used with the limit parameter to manage pagination of results.
                  On your first request, don't provide an 'after' token. On subsequent requests, provide
                  the 'after' token from the previous response to continue from that place in the results.
                  To access more than 10k indicators, use the 'after' parameter instead of 'offset'.
    """
    raw_res = search_custom_iocs(
        types=argToList(types),
        values=argToList(values),
        sources=argToList(sources),
        sort=sort,
        offset=offset,
        expiration=expiration,
        limit=limit,
        after=next_page_token,
    )
    iocs = raw_res.get("resources")
    meta = raw_res.get("meta")
    pagination_token = meta["pagination"].get("after") if meta else None
    if not iocs:
        return create_entry_object(hr="Could not find any Indicators of Compromise.")
    handle_response_errors(raw_res)
    entry_objects_list = []
    ec = [get_trasnformed_dict(ioc, IOC_KEY_MAP) for ioc in iocs]
    entry_objects_list.append(
        create_entry_object(
            contents=raw_res,
            ec={"CrowdStrike.IOC(val.ID === obj.ID)": ec},
            hr=tableToMarkdown("Indicators of Compromise", ec, headers=IOC_HEADERS),
        )
    )
    entry_objects_list.append(
        create_entry_object(
            contents=raw_res,
            ec={"CrowdStrike.NextPageToken": pagination_token},
            hr=tableToMarkdown("Pagination Info", pagination_token, headers=["Next Page Token"]),
        )
    )
    return entry_objects_list


def get_custom_ioc_command(
    ioc_type: str | None = None,
    value: str | None = None,
    ioc_id: str | None = None,
) -> dict:
    """
    :param ioc_type: IOC type
    :param value: IOC value
    :param ioc_id: IOC ID
    """

    if not ioc_id and not (ioc_type and value):
        raise ValueError("Either ioc_id or ioc_type and value must be provided.")

    raw_res = get_custom_ioc(ioc_id) if ioc_id else search_custom_iocs(types=argToList(ioc_type), values=argToList(value))

    iocs = raw_res.get("resources")
    handle_response_errors(raw_res)
    if not iocs:
        return create_entry_object(hr="Could not find any Indicators of Compromise.")
    ec = [get_trasnformed_dict(ioc, IOC_KEY_MAP) for ioc in iocs]
    return create_entry_object(
        contents=raw_res,
        ec={"CrowdStrike.IOC(val.ID === obj.ID)": ec},
        hr=tableToMarkdown("Indicator of Compromise", ec, headers=IOC_HEADERS),
    )


def upload_custom_ioc_command(
    ioc_type: str,
    value: str,
    action: str,
    platforms: str,
    severity: str | None = None,
    source: str | None = None,
    description: str | None = None,
    expiration: str | None = None,
    applied_globally: bool | None = None,
    host_groups: list[str] | None = None,
    tags: list[str] | None = None,
    file_name: str | None = None,
    mobile_action: str | None = None,
) -> list[dict]:
    """
    :param ioc_type: The type of the indicator.
    :param value: The string representation of the indicator.
    :param action: Action to take when a host observes the custom IOC.
    :param platforms: The platforms that the indicator applies to.
    :param severity: The severity level to apply to this indicator.
    :param source: The source where this indicator originated.
    :param description: A meaningful description of the indicator.
    :param expiration: The date on which the indicator will become inactive.
    :param applied_globally: Whether the indicator is applied globally.
    :param host_groups: List of host group IDs that the indicator applies to.
    :param tags: List of tags to apply to the indicator.
    :param mobile_action: Action to take on mobile when a host observes the custom IOC.

    """
    if action in {"prevent", "detect"} and not severity:
        raise ValueError(f"Severity is required for action {action}.")
    values: list[str] = argToList(value)
    applied_globally = argToBoolean(applied_globally) if applied_globally else None
    host_groups: list[str] = argToList(host_groups)
    tags = argToList(tags)
    platforms_list = argToList(platforms)
    if mobile_action and ("android" not in platforms_list and "ios" not in platforms_list):
        raise ValueError("mobile_action requires a mobile platform (android or ios) in the platforms argument.")

    iocs_json_batch = create_json_iocs_list(
        ioc_type,
        values,
        action,
        platforms_list,
        severity,
        source,
        description,
        expiration,
        applied_globally,
        host_groups,
        tags,
        file_name,
        mobile_action,
    )
    raw_res = upload_batch_custom_ioc(ioc_batch=iocs_json_batch)
    handle_response_errors(raw_res)
    iocs = raw_res.get("resources", [])

    entry_objects_list = []
    for ioc in iocs:
        ec = [get_trasnformed_dict(ioc, IOC_KEY_MAP)]
        ec[0]["Filename"] = ioc.get("metadata", {}).get("filename")
        entry_objects_list.append(
            create_entry_object(
                contents=raw_res,
                ec={"CrowdStrike.IOC(val.ID === obj.ID)": ec},
                hr=tableToMarkdown(f"Custom IOC {ioc['value']} was created successfully", ec),
            )
        )
    return entry_objects_list


def update_custom_ioc_command(
    ioc_id: str,
    action: str | None = None,
    platforms: str | None = None,
    severity: str | None = None,
    source: str | None = None,
    description: str | None = None,
    expiration: str | None = None,
    file_name: str | None = None,
    mobile_action: str | None = None,
) -> dict:
    """
    :param ioc_id: The ID of the indicator to update.
    :param action: Action to take when a host observes the custom IOC.
    :param platforms: The platforms that the indicator applies to.
    :param severity: The severity level to apply to this indicator.
    :param source: The source where this indicator originated.
    :param description: A meaningful description of the indicator.
    :param expiration: The date on which the indicator will become inactive.
    :param file_name: The file name associated with the indicator.
    :param mobile_action: Action to take on mobile when a host observes the custom IOC.
    """

    raw_res = update_custom_ioc(
        ioc_id,
        action,
        argToList(platforms),
        severity,
        source,
        description,
        expiration,
        file_name,
        mobile_action,
    )
    handle_response_errors(raw_res)
    iocs = raw_res.get("resources", [])
    ec = [get_trasnformed_dict(iocs[0], IOC_KEY_MAP)]
    ec[0]["Filename"] = iocs[0].get("metadata", {}).get("filename")
    return create_entry_object(
        contents=raw_res,
        ec={"CrowdStrike.IOC(val.ID === obj.ID)": ec},
        hr=tableToMarkdown("Custom IOC was updated successfully", ec),
    )


def delete_custom_ioc_command(ioc_id: str) -> dict:
    """
    :param ioc_id: The ID of indicator to delete.
    """
    raw_res = delete_custom_ioc(ioc_id)
    handle_response_errors(raw_res, "The server has not confirmed deletion, please manually confirm deletion.")
    return create_entry_object(contents=raw_res, hr=f"Custom IOC {ioc_id} was successfully deleted.")


def get_ioc_device_count_command(ioc_type: str, value: str | list[str] | None):
    """
    :param ioc_type: The type of the indicator, applied to every value
    :param value: The IOC value, or a list / comma-separated string of IOC values
    :return: A single result for a single value (backward compatible), or a list with one result per value.
    """
    values = argToList(value)
    if len(values) <= 1:
        return get_single_ioc_device_count(ioc_type, values[0] if values else value)  # type: ignore[arg-type]
    return [get_single_ioc_device_count(ioc_type, single_value) for single_value in values]


def build_zero_ioc_device_count_result(ioc_type: str, value: str, raw_response: dict | None = None) -> CommandResults:
    """
    Builds a result with DeviceCount 0 for an indicator that no device has observed.

    :param ioc_type: The type of the indicator
    :param value: The IOC value
    :param raw_response: The raw API response, if there is one
    :return: CommandResults with a CrowdStrike.IOC entry whose DeviceCount is 0
    """
    return CommandResults(
        outputs_prefix="CrowdStrike.IOC",
        outputs_key_field="ID",
        outputs={"ID": f"{ioc_type}:{value}", "Type": ioc_type, "Value": value, "DeviceCount": 0},
        readable_output=f"No results found for {ioc_type} - {value}",
        raw_response=raw_response,
    )


def get_single_ioc_device_count(ioc_type: str, value: str):
    """
    :param ioc_type: The type of the indicator
    :param value: The IOC value
    """
    raw_res = get_ioc_device_count(ioc_type, value)
    if isinstance(raw_res, str):  # 404 - no device has observed the indicator
        return build_zero_ioc_device_count_result(ioc_type, value)
    else:
        handle_response_errors(raw_res)
        device_count_res = raw_res.get("resources")
        ioc_id = f"{ioc_type}:{value}"
        if not device_count_res:
            return build_zero_ioc_device_count_result(ioc_type, value, raw_response=raw_res)

        device_count = device_count_res[0].get("device_count")
        truncated = False
        if argToBoolean(device_count_res[0].get("limit_exceeded", False)):
            demisto.debug(f"limit exceeded for {ioc_id}, trying to count by run_indicator_device_id_request")
            # rate limit exceeded, so we will get the count by running the run_indicator_device_id_request function
            # see https://falcon.crowdstrike.com/documentation/page/ed1b4a95/detection-and-prevention-policy-apis

            _, all_device_ids, truncated = fetch_all_indicator_device_ids(ioc_type, value)
            device_count = len(all_device_ids)
            device_count_res[0]["device_count"] = device_count

        context = [
            {"ID": ioc_id} | get_trasnformed_dict(device_count_item, IOC_DEVICE_COUNT_MAP) | {"DeviceCountTruncated": truncated}
            for device_count_item in device_count_res
        ]
        displayed_count = (
            f"≥ {device_count} (truncated: reached the maximum of {MAX_IOC_DEVICE_PAGES} pages)" if truncated else device_count
        )
        hr = f"Indicator of Compromise **{ioc_id}** device count: **{displayed_count}**"
        return create_entry_object(contents=raw_res, ec={"CrowdStrike.IOC(val.ID === obj.ID)": context}, hr=hr)


def get_process_details_command(ids: str):
    """
    :param ids: proccess ids
    """
    ids = argToList(ids)
    raw_res = get_process_details(ids)
    handle_response_errors(raw_res)
    proc = raw_res.get("resources")
    if not proc:
        return create_entry_object(raw_res, hr="Could not find any searched processes.")
    proc_hr_ids = str(ids)[1:-1].replace("'", "")
    title = f"Details for process{'es' if len(ids) > 1 else ''}: {proc_hr_ids}."
    return create_entry_object(
        contents=raw_res, hr=tableToMarkdown(title, proc), ec={"CrowdStrike.Process(val.process_id === obj.process_id)": proc}
    )


def get_proccesses_ran_on_command(ioc_type, value, device_id):
    """
    :param device_id: Device id the IOC ran on
    :param ioc_type: The type of the indicator
    :param value: The IOC value
    """
    raw_res = get_proccesses_ran_on(ioc_type, value, device_id)
    handle_response_errors(raw_res)
    proc_ids = raw_res.get("resources")
    ioc_id = f"{ioc_type}:{value}"
    if not proc_ids:
        return create_entry_object(raw_res, hr=f"Could not find any processes associated with the IOC **{ioc_id}**.")
    context = {"ID": ioc_id, "Type": ioc_type, "Value": value, "Process": {"DeviceID": device_id, "ID": proc_ids}}
    hr = tableToMarkdown(f"Processes with custom IOC {ioc_id} on device {device_id}.", proc_ids, headers="Process ID")
    return create_entry_object(contents=raw_res, hr=hr, ec={"CrowdStrike.IOC(val.ID === obj.ID)": context})


def search_device_command():
    """
    Searches for a device
    :return: EntryObject of search device command
    """
    raw_res = search_device()
    device_ids = []
    if not raw_res:
        return create_entry_object(hr="Could not find any devices.")
    devices = raw_res.get("resources")
    extended_data = argToBoolean(demisto.args().get("extended_data", False))
    for device in devices:
        device_id = device.get("device_id")
        device_ids.append(device_id)
    state_data = get_status(device_ids)
    command_results = []
    for single_device in devices:
        endpoint = generate_endpoint_by_contex_standard(single_device, state_data)
        if not extended_data:
            entry = get_trasnformed_dict(single_device, SEARCH_DEVICE_KEY_MAP)
            headers = ["ID", "Hostname", "OS", "MacAddress", "LocalIP", "ExternalIP", "FirstSeen", "LastSeen", "Status"]
        else:
            if device_groups := single_device.get("groups"):
                single_device.update({"group_names": list(enrich_groups(device_groups).values())})
            entry = get_trasnformed_dict(single_device, SEARCH_DEVICE_VERBOSE_KEY_MAP)
            headers = list(SEARCH_DEVICE_VERBOSE_KEY_MAP.values())
        command_results.append(
            CommandResults(
                outputs_prefix="CrowdStrike.Device",
                outputs_key_field="ID",
                outputs=entry,
                readable_output=tableToMarkdown("Devices", entry, headers=headers, headerTransform=pascalToSpace),
                raw_response=raw_res,
                indicator=endpoint,
            )
        )
    return command_results


def search_device_by_ip(raw_res, ip_address):
    devices = raw_res.get("resources")
    filtered_devices = []
    for single_device in devices:
        if single_device.get("local_ip") == ip_address:
            filtered_devices.append(single_device)

    if filtered_devices:
        raw_res["resources"] = filtered_devices
    else:
        raw_res = None
    return raw_res


def enrich_groups(all_group_ids) -> dict[str, Any]:
    """
    Receives a list of group_ids
    Returns a dict {group_id: group_name}
    """
    result = {}
    params = {"ids": all_group_ids}
    response_json = http_request("GET", "/devices/entities/host-groups/v1", params, status_code=404)
    for resource in response_json["resources"] or []:
        try:
            result[resource["id"]] = resource["name"]
        except KeyError:
            demisto.debug(f"Could not retrieve group name for {resource=}")
    return result


def get_status(device_ids):
    """
    Get the online status for one or more hosts by specifying each host’s unique ID (up to 100 max).
    The status can be online, offline, or unknown.
    Args:
        device_ids: list of device ids.

    Returns: dictionary contains the id:state

    """
    state_data = {}
    batch_size = 100
    for i in range(0, len(device_ids), batch_size):
        batch = device_ids[i : i + batch_size]
        raw_res = http_request("GET", "/devices/entities/online-state/v1", params={"ids": batch})
        for res in raw_res.get("resources"):
            state = res.get("state", "")
            device_id = res.get("id", "")
            if state == "unknown":
                demisto.debug(
                    f"Device with id: {device_id} returned an unknown state, which indicates that the host has not"
                    f" been seen recently and we are not confident about its current state"
                )
            state_data[device_id] = HOST_STATUS_DICT[state]
    return state_data


def get_isolation_status(endpoint_status):
    is_isolated = ""

    if endpoint_status == "containment_pending":
        is_isolated = "Pending isolation"
    elif endpoint_status == "contained":
        is_isolated = "Yes"
    elif endpoint_status == "lift_containment_pending":
        is_isolated = "Pending unisolation"
    elif endpoint_status.lower() != "normal":
        raise DemistoException(f"Error: Unknown endpoint status was given: {endpoint_status}")
    return is_isolated


def generate_endpoint_by_contex_standard(single_device, state_data):
    device_id = single_device.get("device_id")
    endpoint = Common.Endpoint(
        id=device_id,
        hostname=single_device.get("hostname"),
        ip_address=single_device.get("local_ip"),
        os=single_device.get("platform_name"),
        os_version=single_device.get("os_version"),
        status=state_data.get(device_id),
        is_isolated=get_isolation_status(single_device.get("status")),
        mac_address=single_device.get("mac_address"),
        vendor=INTEGRATION_NAME,
    )
    return endpoint


def get_endpoint_command():
    args = demisto.args()
    if "id" in args:
        args["ids"] = args.get("id", "")

    if not args.get("ip") and not args.get("id") and not args.get("hostname"):
        # in order not to return all the devices
        return create_entry_object(hr="Please add a filter argument - ip, hostname or id.")

    # use OR operator between filters (https://github.com/demisto/etc/issues/46353)
    raw_res = search_device(filter_operator="OR")

    if not raw_res:
        return create_entry_object(hr="Could not find any devices.")
    devices = raw_res.get("resources")
    device_ids = []
    for device in devices:
        device_id = device.get("device_id")
        device_ids.append(device_id)
    state_data = get_status(device_ids)

    # filter hostnames that will match the exact hostnames including case-sensitive
    if hostnames := argToList(args.get("hostname")):
        lowercase_hostnames = {hostname.lower() for hostname in hostnames}
        devices = [device for device in devices if (device.get("hostname") or "").lower() in lowercase_hostnames]

    standard_endpoints = []
    for single_device in devices:
        standard_endpoints.append(generate_endpoint_by_contex_standard(single_device, state_data))

    command_results = []
    for endpoint in standard_endpoints:
        endpoint_context = endpoint.to_context().get(Common.Endpoint.CONTEXT_PATH)
        hr = tableToMarkdown("CrowdStrike Falcon Endpoint", endpoint_context)

        command_results.append(CommandResults(readable_output=hr, raw_response=raw_res, indicator=endpoint))
    return command_results


def get_behavior_command():
    """
    Gets a behavior by ID
    :return: EntryObject of get behavior command
    """
    behavior_id = demisto.args().get("behavior_id")
    detections_ids = demisto.get(get_detections(behavior_id=behavior_id), "resources")
    raw_res = get_detections_entities(detections_ids)
    entries = []
    if "resources" in raw_res:
        for resource in demisto.get(raw_res, "resources"):
            for behavior in demisto.get(resource, "behaviors"):
                entries.append(behavior_to_entry_context(behavior))
    hr = tableToMarkdown(f"Behavior ID: {behavior_id}", entries, headerTransform=pascalToSpace)
    # no dt since behavior vary by more than their ID
    ec = {"CrowdStrike.Behavior": entries}
    return create_entry_object(contents=raw_res, ec=ec, hr=hr)


def search_detections_command():
    """
    Searches for a detection
    :return: EntryObject of search detections command
    """
    d_args = demisto.args()
    detections_ids = argToList(d_args.get("ids"))
    extended_data = argToBoolean(d_args.get("extended_data", False))
    if not detections_ids:
        # This value is similar to the default value of the filter argument in the YAML file
        filter_arg = d_args.get("filter", "product:'epp'+type:'ldt'")
        detections_ids = get_detections(filter_arg=filter_arg).get("resources")
    raw_res = get_detections_entities(detections_ids)
    entries = []
    headers = ["ID", "Status", "System", "ProcessStartTime", "CustomerID", "MaxSeverity"]
    if "resources" in raw_res:
        for detection in demisto.get(raw_res, "resources"):
            detection_entry = {}

            detection = modify_detection_outputs(detection)

            for path, new_key in DETECTIONS_BASE_KEY_MAP.items():
                detection_entry[new_key] = demisto.get(detection, path)
            behaviors = []

            for behavior in demisto.get(detection, "behaviors"):
                behaviors.append(behavior_to_entry_context(behavior))
            detection_entry["Behavior"] = behaviors

            if extended_data:
                detection_entry["Device"] = demisto.get(detection, "device")

            entries.append(detection_entry)

    hr = tableToMarkdown("Detections Found:", entries, headers=headers, removeNull=True, headerTransform=pascalToSpace)

    return CommandResults(
        readable_output=hr, outputs=entries, outputs_key_field="ID", outputs_prefix="CrowdStrike.Detection", raw_response=raw_res
    )


def resolve_detection_command():
    """
    Resolves single or multiple detections
    :return: EntryObject of resolve detection command
    """
    args = demisto.args()
    ids = argToList(args.get("ids"))
    username = args.get("username")
    assigned_to_uuid = args.get("assigned_to_uuid")
    comment = args.get("comment")
    if username and assigned_to_uuid:
        raise ValueError("Only one of the arguments assigned_to_uuid or username should be provided, not both.")

    status = args.get("status")
    if status in ["true_positive", "false_positive", "ignored"]:
        raise ValueError(
            f"The status chosen: {status} is deprecated due to the deprecation of the Legacy API. Choose a different one from the available options."  # noqa: E501
        )  # noqa: E501
    tag = args.get("tag")
    show_in_ui = args.get("show_in_ui")
    if not (username or assigned_to_uuid or comment or status or show_in_ui or tag):
        raise DemistoException("Please provide at least one argument to resolve the detection with.")
    raw_res = resolve_detection(ids, status, assigned_to_uuid, username, show_in_ui, comment, tag)
    args.pop("ids")
    hr = f"Detection {str(ids)[1:-1]} updated\n"
    hr += "With the following values:\n"
    for k, arg in args.items():
        hr += f"\t{k}:{arg}\n"
    return create_entry_object(contents=raw_res, hr=hr)


def contain_host_command():
    """
    Contains hosts with user arg ids
    :return: EntryObject of contain host command
    """
    ids = argToList(demisto.args().get("ids"))
    raw_res = contain_host(ids)
    hr = f"Host {str(ids)[1:-1]} contained"
    return create_entry_object(contents=raw_res, hr=hr)


def lift_host_containment_command():
    """
    Lifts containment off a host
    :return: EntryObject of lift host containment
    """
    ids = argToList(demisto.args().get("ids"))
    lift_filesystem = argToBoolean(demisto.args().get("lift_filesystem_containment_all", "false"))
    action_name = "lift_filesystem_containment_all" if lift_filesystem else "lift_containment"
    raw_res = lift_host_containment(ids, action_name=action_name)
    if lift_filesystem:
        hr = f"Filesystem containment has been lifted off host {str(ids)[1:-1]}"
    else:
        hr = f"Containment has been lifted off host {str(ids)[1:-1]}"
    return create_entry_object(contents=raw_res, hr=hr)


def run_command():
    args = demisto.args()
    host_ids = argToList(args.get("host_ids"))
    command_type = args.get("command_type")
    full_command = args.get("full_command")
    scope = args.get("scope", "read")
    target = args.get("target", "batch")
    timeout = int(args.get("timeout", 180))

    offline = argToBoolean(args.get("queue_offline", False))

    output = []

    if target == "batch":
        batch_id = args.get("batch_id", None) if args.get("batch_id", None) else init_rtr_batch_session(host_ids, offline)
        demisto.debug(f"{args.get('batch_id', None)=} , {batch_id=}")
        timer = Timer(300, batch_refresh_session, kwargs={"batch_id": batch_id})
        timer.start()
        try:
            if scope == "read":
                response = run_batch_read_cmd(batch_id, command_type, full_command, timeout=timeout)
            elif scope == "write":
                response = run_batch_write_cmd(batch_id, command_type, full_command, timeout=timeout)
            else:  # scope = admin
                response = run_batch_admin_cmd(batch_id, command_type, full_command, timeout=timeout)
        finally:
            timer.cancel()

        resources: dict = response.get("combined", {}).get("resources", {})

        for _, resource in resources.items():
            errors = resource.get("errors", [])
            if errors:
                error_message = errors[0].get("message", "")
                if not error_message:
                    error_message = f"Could not run command\n{errors}"
                return_error(error_message)
            output.append(
                {
                    "HostID": resource.get("aid"),
                    "SessionID": resource.get("session_id"),
                    "Stdout": resource.get("stdout"),
                    "Stderr": resource.get("stderr"),
                    "BaseCommand": resource.get("base_command"),
                    "Command": full_command,
                    "BatchID": batch_id,
                }
            )

        human_readable = tableToMarkdown(f"Command {full_command} results", output, removeNull=True)
        entry_context_batch = {"CrowdStrike": {"Command": output}}
        return create_entry_object(contents=response, ec=entry_context_batch, hr=human_readable)
    else:  # target = 'single'
        responses = []
        for host_id in host_ids:
            if scope == "read":
                response1 = run_single_read_cmd(host_id, command_type, full_command, offline, timeout=timeout)
            elif scope == "write":
                response1 = run_single_write_cmd(host_id, command_type, full_command, offline, timeout=timeout)
            else:  # scope = admin
                response1 = run_single_admin_cmd(host_id, command_type, full_command, offline, timeout=timeout)
            responses.append(response1)

            for resource in response1.get("resources", []):
                errors = resource.get("errors", [])
                if errors:
                    error_message = errors[0].get("message", "")
                    if not error_message:
                        error_message = f"Could not run command\n{errors}"
                    return_error(error_message)
                output.append(
                    {
                        "HostID": host_id,
                        "TaskID": resource.get("cloud_request_id"),
                        "SessionID": resource.get("session_id"),
                        "BaseCommand": command_type,
                        "Command": full_command,
                        "Complete": False,
                        "NextSequenceID": 0,
                    }
                )

        human_readable = tableToMarkdown(f"Command {full_command} results", output, removeNull=True)
        entry_context_single = {"CrowdStrike.Command(val.TaskID === obj.TaskID)": output}
        return create_entry_object(contents=responses, ec=entry_context_single, hr=human_readable)


def upload_script_command():
    args = demisto.args()
    name = args.get("name")
    permission_type = args.get("permission_type", "private")
    content = args.get("content")
    entry_id = args.get("entry_id")

    if content and entry_id:
        raise ValueError("Only one of the arguments entry_id or content should be provided, not both.")
    elif not content and not entry_id:
        raise ValueError("One of the arguments entry_id or content must be provided, none given.")

    response = upload_script(name, permission_type, content, entry_id)

    return create_entry_object(contents=response, hr="The script was uploaded successfully")


def get_script_command():
    script_id = argToList(demisto.args().get("script_id"))

    response = get_script(script_id)

    resources: list = response.get("resources", [])
    if resources and isinstance(resources, list):
        resource = resources[0]
        script = {
            "ID": resource.get("id"),
            "CreatedBy": resource.get("created_by"),
            "CreatedTime": resource.get("created_timestamp"),
            "Description": resource.get("description"),
            "ModifiedBy": resource.get("modified_by"),
            "ModifiedTime": resource.get("modified_timestamp"),
            "Name": resource.get("name"),
            "Permission": resource.get("permission_type"),
            "SHA256": resource.get("sha256"),
            "RunAttemptCount": resource.get("run_attempt_count"),
            "RunSuccessCount": resource.get("run_success_count"),
            "WriteAccess": resource.get("write_access"),
        }

        human_readable = tableToMarkdown(f"CrowdStrike Falcon script {script_id}", script)

        entry_context = {"CrowdStrike.Script(val.ID === obj.ID)": script}

        script_content = resource.get("content")
        if script_content:
            demisto.results(fileResult(f"{resource.get('name', 'script')}.ps1", script_content))

        return create_entry_object(contents=response, ec=entry_context, hr=human_readable)
    else:
        return "No script found."


def delete_script_command():
    script_id = demisto.args().get("script_id")

    response = delete_script(script_id)

    return create_entry_object(contents=response, hr=f"Script {script_id} was deleted successfully")


def list_scripts_command():
    response = list_scripts()

    resources: list = response.get("resources", [])

    scripts = []

    for resource in resources:
        scripts.append(
            {
                "ID": resource.get("id"),
                "CreatedBy": resource.get("created_by"),
                "CreatedTime": resource.get("created_timestamp"),
                "Description": resource.get("description"),
                "ModifiedBy": resource.get("modified_by"),
                "ModifiedTime": resource.get("modified_timestamp"),
                "Name": resource.get("name"),
                "Permission": resource.get("permission_type"),
                "SHA256": resource.get("sha256"),
                "RunAttemptCount": resource.get("run_attempt_count"),
                "RunSuccessCount": resource.get("run_success_count"),
                "Platform": resource.get("platform"),
                "WriteAccess": resource.get("write_access"),
            }
        )

    human_readable = tableToMarkdown("CrowdStrike Falcon scripts", scripts)

    entry_context = {"CrowdStrike.Script(val.ID === obj.ID)": scripts}

    return create_entry_object(contents=response, ec=entry_context, hr=human_readable)


def upload_file_command():
    entry_id = demisto.args().get("entry_id")
    description = demisto.args().get("description", "File uploaded from Demisto")

    response, file_name = upload_file(entry_id, description)

    return create_entry_object(contents=response, hr="File was uploaded successfully")


def delete_file_command():
    """
    This command deletes a file by either file_id or file_name. If file_name is provided
    without file_id, it will first list all files to find the corresponding file_id.
    Args:
        file_id (str, optional): The ID of the file to delete
        file_name (str, optional): The name of the file to delete
    Returns:
        dict: Entry object with deletion confirmation message
    Raises:
        ValueError: If neither file_name nor file_id is provided, or if file with given name is not found
    """
    file_id = demisto.args().get("file_id")
    file_name = demisto.args().get("file_name")

    if not file_name and not file_id:
        raise ValueError("Either file_name or file_id must be provided.")

    if not file_id:
        file_id = get_file_id_by_name(file_name)

        if not file_id:
            raise ValueError(f"File with name '{file_name}' not found.")

    response = delete_file(file_id)

    return create_entry_object(contents=response, hr=f"File {file_id} was deleted successfully")


def get_file_command():
    file_id = argToList(demisto.args().get("file_id"))

    response = get_file(file_id)

    resources: list = response.get("resources", [])
    if resources and isinstance(resources, list):
        # will always be a list of one resource
        resource = resources[0]
        file_ = {
            "ID": resource.get("id"),
            "CreatedBy": resource.get("created_by"),
            "CreatedTime": resource.get("created_timestamp"),
            "Description": resource.get("description"),
            "Type": resource.get("file_type"),
            "ModifiedBy": resource.get("modified_by"),
            "ModifiedTime": resource.get("modified_timestamp"),
            "Name": resource.get("name"),
            "Permission": resource.get("permission_type"),
            "SHA256": resource.get("sha256"),
        }
        file_standard_context = {
            "Type": resource.get("file_type"),
            "Name": resource.get("name"),
            "SHA256": resource.get("sha256"),
            "Size": resource.get("size"),
        }

        human_readable = tableToMarkdown(f"CrowdStrike Falcon file {file_id}", file_)

        entry_context = {"CrowdStrike.File(val.ID === obj.ID)": file_, outputPaths["file"]: file_standard_context}

        file_content = resource.get("content")
        if file_content:
            demisto.results(fileResult(resource.get("name"), file_content))

        return create_entry_object(contents=response, ec=entry_context, hr=human_readable)
    else:
        return "No file found."


def list_files_command():
    response = list_files()

    resources: list = response.get("resources", [])

    files_output = []
    file_standard_context = []

    for resource in resources:
        files_output.append(
            {
                "ID": resource.get("id"),
                "CreatedBy": resource.get("created_by"),
                "CreatedTime": resource.get("created_timestamp"),
                "Description": resource.get("description"),
                "Type": resource.get("file_type"),
                "ModifiedBy": resource.get("modified_by"),
                "ModifiedTime": resource.get("modified_timestamp"),
                "Name": resource.get("name"),
                "Permission": resource.get("permission_type"),
                "SHA256": resource.get("sha256"),
            }
        )
        file_standard_context.append(
            {
                "Type": resource.get("file_type"),
                "Name": resource.get("name"),
                "SHA256": resource.get("sha256"),
                "Size": resource.get("size"),
            }
        )

    human_readable = tableToMarkdown("CrowdStrike Falcon files", files_output)

    entry_context = {"CrowdStrike.File(val.ID === obj.ID)": files_output, outputPaths["file"]: file_standard_context}

    return create_entry_object(contents=response, ec=entry_context, hr=human_readable)


def run_script_command():
    args = demisto.args()
    script_name = args.get("script_name")
    raw = args.get("raw")
    command_line = args.get("command_line")
    host_ids = argToList(args.get("host_ids"))
    offline = argToBoolean(args.get("queue_offline", False))
    full_command = ""
    try:
        timeout = int(args.get("timeout", 30))
    except ValueError as e:
        demisto.error(str(e))
        raise ValueError("Timeout argument should be an integer, for example: 30")

    full_command = ""  # initialized variable here to avoid pylint errors
    if script_name and raw:
        raise ValueError("Only one of the arguments script_name or raw should be provided, not both.")
    elif command_line and not script_name:
        raise ValueError("The command_line argument can only be used together with the script_name argument.")
    elif not script_name and not raw:
        raise ValueError("One of the arguments script_name or raw must be provided, none given.")
    elif script_name:
        full_command = f"runscript -CloudFile={script_name}"
    elif raw:
        full_command = f"runscript -Raw=```{raw}```"
    if command_line:
        full_command += f" -CommandLine={command_line}"
    full_command += f" -Timeout={timeout}"

    command_type = "runscript"

    batch_id = init_rtr_batch_session(host_ids, offline)
    timer = Timer(300, batch_refresh_session, kwargs={"batch_id": batch_id})
    timer.start()
    try:
        response = run_batch_admin_cmd(batch_id, command_type, full_command, timeout)
    finally:
        timer.cancel()

    resources: dict = response.get("combined", {}).get("resources", {})

    output = []

    for _, resource in resources.items():
        errors = resource.get("errors", [])
        if errors:
            error_message = errors[0].get("message", "")
            if not error_message:
                error_message = f"Could not run command\n{errors}"
            return_error(error_message)
        full_command = full_command.replace("`", "")
        stderr = resource.get("stderr")
        output.append(
            {
                "HostID": resource.get("aid"),
                "SessionID": resource.get("session_id"),
                "Stdout": resource.get("stdout"),
                "Stderr": stderr,
                "BaseCommand": resource.get("base_command"),
                "Command": full_command,
            }
        )
        if stderr:
            raise DemistoException(f"cs-falcon-run-script command failed with the following error: {stderr}")

    human_readable = tableToMarkdown(f"Command {full_command} results", output)
    entry_context = {"CrowdStrike": {"Command": output}}

    return create_entry_object(contents=response, ec=entry_context, hr=human_readable)


def run_get_command(is_polling=False, offline=False):
    request_ids_for_polling = []
    args = demisto.args()
    host_ids = argToList(args.get("host_ids"))
    file_path = args.get("file_path")
    optional_hosts = argToList(args.get("optional_hosts"))
    timeout = args.get("timeout")
    timeout_duration = args.get("timeout_duration")

    timeout = timeout and int(timeout)
    response = run_batch_get_cmd(host_ids, file_path, optional_hosts, timeout, timeout_duration, offline)

    resources: dict = response.get("combined", {}).get("resources", {})

    output = []

    for _, resource in resources.items():
        errors = resource.get("errors", [])
        if errors:
            error_message = errors[0].get("message", "")
            if not error_message:
                error_message = f"Could not get command\n{errors}"
            return_error(error_message)
        output.append(
            {
                "HostID": resource.get("aid"),
                "Stdout": resource.get("stdout"),
                "Stderr": resource.get("stderr"),
                "BaseCommand": resource.get("base_command"),
                "TaskID": resource.get("task_id"),
                "GetRequestID": response.get("batch_get_cmd_req_id"),
                "Complete": resource.get("complete") or False,
                "FilePath": file_path,
            }
        )
        request_ids_for_polling.append(
            {
                "RequestID": response.get("batch_get_cmd_req_id"),
                "HostID": resource.get("aid"),
            }
        )

    if is_polling:
        return request_ids_for_polling

    human_readable = tableToMarkdown(f"Get command has requested for a file {file_path}", output)
    entry_context = {"CrowdStrike.Command(val.TaskID === obj.TaskID)": output}

    return create_entry_object(contents=response, ec=entry_context, hr=human_readable)


def status_get_command(args, is_polling=False):
    request_ids_for_polling = {}
    request_ids = argToList(args.get("request_ids"))
    timeout = args.get("timeout")
    timeout_duration = args.get("timeout_duration")

    timeout = timeout and int(timeout)

    responses = []
    files_output = []
    file_standard_context = []

    sha256 = ""  # Used for the polling. When this isn't empty it indicates that the status is "ready".
    for request_id in request_ids:
        response = status_get_cmd(request_id, timeout, timeout_duration)
        responses.append(response)

        resources: dict = response.get("resources", {})

        for host_id, resource in resources.items():
            errors = resource.get("errors", [])
            if errors:
                error_message = errors[0].get("message", "")
                if not error_message:
                    error_message = f"Could not get command\n{errors}"
                return_error(error_message)
            files_output.append(
                {
                    "ID": resource.get("id"),
                    "TaskID": resource.get("cloud_request_id"),
                    "CreatedAt": resource.get("created_at"),
                    "DeletedAt": resource.get("deleted_at"),
                    "UpdatedAt": resource.get("updated_at"),
                    "Name": resource.get("name"),
                    "Size": resource.get("size"),
                    "SHA256": resource.get("sha256"),
                }
            )
            file_standard_context.append(
                {
                    "Name": resource.get("name"),
                    "SHA256": resource.get("sha256"),
                    "Size": resource.get("size"),
                }
            )
            sha256 = resource.get("sha256", "")
            request_ids_for_polling[host_id] = {"SHA256": sha256}

    if is_polling:
        args["SHA256"] = sha256
        return request_ids_for_polling, args

    human_readable = tableToMarkdown("CrowdStrike Falcon files", files_output)
    entry_context = {
        "CrowdStrike.File(val.ID === obj.ID || val.TaskID === obj.TaskID)": files_output,
        outputPaths["file"]: file_standard_context,
    }
    if len(responses) == 1:
        return create_entry_object(contents=responses[0], ec=entry_context, hr=human_readable)
    else:
        return create_entry_object(contents=response, ec=entry_context, hr=human_readable)


def status_command():
    args = demisto.args()
    request_id = args.get("request_id")
    sequence_id = args.get("sequence_id")
    scope = args.get("scope", "read")

    sequence_id = None if sequence_id is None else int(sequence_id)

    if scope == "read":
        response = status_read_cmd(request_id, sequence_id)
    elif scope == "write":
        response = status_write_cmd(request_id, sequence_id)
    else:  # scope = admin
        response = status_admin_cmd(request_id, sequence_id)

    resources: list = response.get("resources", [])

    output = []

    for resource in resources:
        errors = resource.get("errors", [])
        if errors:
            error_message = errors[0].get("message", "")
            if not error_message:
                error_message = f"Could not run command\n{errors}"
            return_error(error_message)

        sequence_id = int(resource.get("sequence_id", 0))
        output.append(
            {
                "Complete": resource.get("complete") or False,
                "Stdout": resource.get("stdout"),
                "Stderr": resource.get("stderr"),
                "BaseCommand": resource.get("base_command"),
                "TaskID": resource.get("task_id"),
                "SequenceID": sequence_id,
                "NextSequenceID": sequence_id + 1,
            }
        )

    human_readable = tableToMarkdown("Command status results", output, removeNull=True)
    entry_context = {"CrowdStrike.Command(val.TaskID === obj.TaskID)": output}

    return create_entry_object(contents=response, ec=entry_context, hr=human_readable)


def get_extracted_file_command(args):
    host_id = args.get("host_id")
    sha256 = args.get("sha256")
    filename = args.get("filename")

    response = get_extracted_file(host_id, sha256, filename)

    # save an extracted file
    content_type = response.headers.get("Content-Type", "").lower()
    if content_type == "application/x-7z-compressed":
        content_disposition = response.headers.get("Content-Disposition", "").lower()
        if content_disposition:
            filename = email.message_from_string(f"Content-Disposition: {content_disposition}\n\n").get_filename()

        if not filename:
            sha256 = sha256 or hashlib.sha256(response.content).hexdigest()
            filename = sha256.lower() + ".7z"

        return fileResult(filename, response.content)

    return_error("An extracted file is missing in the response")
    return None


def list_host_files_command():
    args = demisto.args()
    host_id = args.get("host_id")
    session_id = args.get("session_id")

    response = list_host_files(host_id, session_id)
    resources: list = response.get("resources", [])

    files_output = []
    file_standard_context = []
    command_output = []

    for resource in resources:
        errors = resource.get("errors", [])
        if errors:
            error_message = errors[0].get("message", "")
            if not error_message:
                error_message = f"Could not run command\n{errors}"
            return_error(error_message)
        command_output.append(
            {"HostID": host_id, "TaskID": resource.get("cloud_request_id"), "SessionID": resource.get("session_id")}
        )
        files_output.append(
            {
                "ID": resource.get("id"),
                "CreatedAt": resource.get("created_at"),
                "DeletedAt": resource.get("deleted_at"),
                "UpdatedAt": resource.get("updated_at"),
                "Name": resource.get("name"),
                "SHA256": resource.get("sha256"),
                "Size": resource.get("size"),
                "Stdout": resource.get("stdout"),
                "Stderr": resource.get("stderr"),
            }
        )
        file_standard_context.append(
            {
                "Name": resource.get("name"),
                "SHA256": resource.get("sha256"),
                "Size": resource.get("size"),
            }
        )

    human_readable = tableToMarkdown("CrowdStrike Falcon files", files_output) if files_output else "No result found"

    entry_context = {
        "CrowdStrike.Command(val.TaskID === obj.TaskID)": command_output,
        "CrowdStrike.File(val.ID === obj.ID)": files_output,
        outputPaths["file"]: file_standard_context,
    }

    return create_entry_object(contents=response, ec=entry_context, hr=human_readable)


def refresh_session_command():
    args = demisto.args()
    host_id = args.get("host_id")

    response = refresh_session(host_id)
    resources: list = response.get("resources", [])

    session_id = None
    for resource in resources:
        errors = resource.get("errors", [])
        if errors:
            error_message = errors[0].get("message", "")
            if not error_message:
                error_message = f"Could not run command\n{errors}"
            return_error(error_message)
        session_id = resource.get("session_id")

    return create_entry_object(contents=response, hr=f"CrowdStrike Session Refreshed: {session_id}")


def build_error_message(raw_res):
    if raw_res.get("errors"):
        error_data = raw_res.get("errors")[0]
    else:
        error_data = {"code": "None", "message": "something got wrong, please try again"}
    error_code = error_data.get("code")
    error_message = error_data.get("message")
    return f"Error: error code: {error_code}, error_message: {error_message}."


def validate_response(raw_res):
    return "resources" in raw_res


def run_indicator_device_id_request(params):
    return _request_with_legacy_ioc_fallback(
        "/iocs/queries/indicators/devices/v1",
        "/indicators/queries/devices/v1",
        params=params,
        status_code=404,
    )


def fetch_all_indicator_device_ids(ioc_type: str | None, ioc_value: str | None) -> tuple[dict, list[str], bool]:
    """
    Follows `meta.pagination.offset` on the IOC devices query endpoint and collects the device IDs from all pages.
    Every page request keeps the legacy-route fallback on HTTP 403.
    Paging stops when no offset is returned, when an empty page is returned, or after MAX_IOC_DEVICE_PAGES requests.

    :return: The raw response of the first page (used for error handling), the device IDs from all pages, and whether
        the results were truncated because MAX_IOC_DEVICE_PAGES was reached while more pages were still pending.
    """
    params = assign_params(type=ioc_type, value=ioc_value)
    first_page_response: dict = {}
    device_ids: list[str] = []
    for page_number in range(MAX_IOC_DEVICE_PAGES):
        response = run_indicator_device_id_request(params)
        if page_number == 0:
            first_page_response = response
        page_device_ids = response.get("resources") or []
        device_ids.extend(page_device_ids)
        offset = demisto.get(response, "meta.pagination.offset")
        if not page_device_ids or not offset:
            return first_page_response, device_ids, False
        params["offset"] = offset
    demisto.debug(f"Reached the maximum of {MAX_IOC_DEVICE_PAGES} pages for {ioc_type}:{ioc_value}, stopping pagination.")
    return first_page_response, device_ids, True


def get_indicator_device_id():
    """
    Runs cs-falcon-device-ran-on / cs-device-ran-on.
    Returns a single result for a single value (backward compatible), or a list with one result per value.
    """
    args = demisto.args()
    ioc_type = args.get("type")
    ioc_values = argToList(args.get("value"))
    if len(ioc_values) <= 1:
        return get_single_indicator_device_id(ioc_type, ioc_values[0] if ioc_values else args.get("value"))
    return [get_single_indicator_device_id(ioc_type, ioc_value) for ioc_value in ioc_values]


def get_single_indicator_device_id(ioc_type: str | None, ioc_value: str | None) -> CommandResults | str:
    raw_res, all_device_ids, truncated = fetch_all_indicator_device_ids(ioc_type, ioc_value)
    errors = raw_res.get("errors") or []
    for error in errors:
        if error.get("code") == 404:
            return f"No results found for {ioc_type} - {ioc_value}"
    devices_response = []
    if validate_response(raw_res):
        devices_response = all_device_ids
        raw_res = raw_res | {"resources": all_device_ids}
    else:
        error_message = build_error_message(raw_res)
        return_error(error_message)
    ioc_id = f"{ioc_type}:{ioc_value}"
    readable_output = tableToMarkdown(f"Devices that encountered the IOC {ioc_id}", devices_response, headers="Device ID")
    if truncated:
        readable_output = (
            f"**Warning:** Results truncated after {MAX_IOC_DEVICE_PAGES} pages ({len(devices_response)} device IDs "
            f"returned); the actual number of devices may be higher.\n\n{readable_output}"
        )
    outputs = {
        "DeviceID": devices_response,
        "DeviceIOC": {
            "Type": ioc_type,
            "Value": ioc_value,
            "ID": ioc_id,
            "DeviceID": devices_response,
            "Truncated": truncated,
        },
    }
    return CommandResults(
        readable_output=readable_output,
        outputs_prefix="CrowdStrike",
        outputs_key_field="DeviceIOC.ID",
        outputs=outputs,
        raw_response=raw_res,
    )


def detections_to_human_readable(detections):
    detections_readable_outputs = []
    for detection in detections:
        readable_output = assign_params(
            status=detection.get("status"),
            max_severity=detection.get("severity_name"),
            detection_id=detection.get("detection_id"),
            created_time=detection.get("created_timestamp"),
        )
        detections_readable_outputs.append(readable_output)
    headers = ["detection_id", "created_time", "status", "max_severity"]
    human_readable = tableToMarkdown("CrowdStrike Detections", detections_readable_outputs, headers, removeNull=True)
    return human_readable


def list_detection_summaries_command():
    args = demisto.args()
    fetch_query = args.get("fetch_query")

    args_ids = args.get("ids")
    if args_ids:
        detections_ids = argToList(args_ids)
    elif fetch_query:
        fetch_query = f"{fetch_query}"
        detections_ids = demisto.get(get_fetch_detections(filter_arg=fetch_query), "resources")
    else:
        detections_ids = demisto.get(get_fetch_detections(), "resources")
    detections_response_data = get_detections_entities(detections_ids)
    detections = list(detections_response_data.get("resources")) if detections_response_data else []
    # modify the new version (raptor) outputs to match the old format for backward compatibility
    detections = [modify_detection_summaries_outputs(detection) for detection in detections]
    detections_human_readable = detections_to_human_readable(detections)

    return CommandResults(
        readable_output=detections_human_readable,
        outputs_prefix="CrowdStrike.Detections",
        outputs_key_field="detection_id",
        outputs=detections,
    )


def cases_to_human_readable(cases):
    """
    Converts a list of cases to a human-readable format.
    Args:
        cases: A list of cases.
    Returns:
        str: The human-readable string.
    """
    cases_readable_outputs = []
    for case in cases:
        readable_output = assign_params(
            case_id=case.get("id"),
            name=case.get("name"),
            created_time=case.get("created_timestamp"),
            status=case.get("status"),
            version=case.get("version"),
            description=case.get("description"),
            severity=case.get("severity"),
            assigned_to=case.get("assigned_to"),
            tags=case.get("tags"),
        )
        demisto.debug(f"appending {readable_output=} to cases_readable_outputs")
        cases_readable_outputs.append(readable_output)
    headers = ["case_id", "name", "created_timestamp", "status", "version", "description", "severity", "assigned_to", "tags"]
    return tableToMarkdown(
        "CrowdStrike Cases", cases_readable_outputs, headers, removeNull=True, headerTransform=string_to_table_header
    )


def list_case_summaries_command():
    """
    Lists case summaries.
    """
    args = demisto.args()
    ids = argToList(args.get("ids"))
    if not ids:
        _, ids = get_cases_data()

    demisto.debug(f"About to call get_cases_entities with {ids=}")
    cases = get_cases_entities(ids)
    demisto.debug(f"got {cases=}")
    cases_human_readable = cases_to_human_readable(cases)
    return CommandResults(
        readable_output=cases_human_readable,
        outputs_prefix="CrowdStrike.Case",
        outputs_key_field="id",
        outputs=cases,
    )


def get_evidence_for_case_command(args: dict[str, Any]) -> CommandResults:
    """
    Get evidence for a specific case.
    Args:
        args: The arguments of the command.
    Returns:
        CommandResults: The command results object.
    """
    case_id = args.get("id")
    if not case_id:
        raise ValueError("The 'id' argument is required.")

    cases = get_cases_entities([case_id])
    if not cases:
        return CommandResults(readable_output=f"No case found with id {case_id}")

    case = cases[0]
    evidence = case.get("evidence", {})

    # Prepare Human Readable output
    alerts = [record.get("selector", {}).get("id") for record in evidence.get("alerts", {}).get("records", [])]
    events = [record.get("selector", {}).get("id") for record in evidence.get("events", {}).get("records", [])]
    leads = [record.get("selector", {}).get("id") for record in evidence.get("leads", {}).get("records", [])]

    readable_output = [{"Case Id": case.get("id"), "Case Alerts": alerts, "Case Events": events, "Case Leads": leads}]
    markdown_output = tableToMarkdown(
        "Case Evidence", readable_output, headers=["Case Id", "Case Alerts", "Case Events", "Case Leads"], removeNull=True
    )
    return CommandResults(
        outputs_prefix="CrowdStrike.CaseEvidence", outputs=evidence, readable_output=markdown_output, raw_response=case
    )


def add_case_tags_command(args: dict[str, Any]) -> CommandResults:
    """
    Add tags to a case.
    Args:
        args: The arguments of the command.
    Returns:
        CommandResults: The command results object.
    """
    case_id = args.get("id")
    tags = argToList(args.get("tags"))

    if not case_id:
        raise ValueError("The 'id' argument is required.")
    if not tags:
        raise ValueError("The 'tags' argument is required.")

    add_case_tags(case_id, tags)
    return CommandResults(readable_output="Tags were added successfully.")


def delete_case_tags_command(args: dict[str, Any]) -> CommandResults:
    """
    Delete a tag from a case.
    Args:
        args: The arguments of the command.
    Returns:
        CommandResults: The command results object.
    """
    case_id = args.get("id")
    tag = args.get("tag")

    if not case_id:
        raise ValueError("The 'id' argument is required.")
    if not tag:
        raise ValueError("The 'tag' argument is required.")

    delete_case_tags(case_id, tag)
    return CommandResults(readable_output="Tags were deleted successfully.")


def patch_remote_entity(
    case_id: str,
    status: str | None = None,
    name: str | None = None,
    assigned_to_uuid: str | None = None,
    description: str | None = None,
    remove_user_assignment: bool | None = None,
    severity: int | None = None,
    template_id: str | None = None,
    is_recon_type: bool | None = None,
) -> dict:
    """
    Updates an incident (Case or Recon Notification) in the remote system via PATCH request.

    Args:
        case_id (str): The unique identifier of the incident/case.
        status (str | None): The status to set for the incident/case.
        assigned_to_uuid (str | None): A UUID of a user to assign the incident/case to.
        description (str | None): A new description for the incident/case.
        remove_user_assignment (bool): Whether to remove incident/case assignment from current user.
        severity (int | None): The new incident/case severity rating (10-100).
        template_id (str | None): The unique ID of the template to apply to the incident/case.
        is_recon_type (bool | None): Whether the incident is a recon type.

    Returns:
        dict: The response from the API.
    """
    # Build fields dict with API field names, filtering out None values
    fields = {
        "status": status,
        "name": name,
        "assigned_to_user_uuid": assigned_to_uuid,
        "description": description,
        "severity": severity,
        "template": {"id": template_id} if template_id else None,
        "remove_user_assignment": remove_user_assignment if remove_user_assignment else None,
    }
    remove_nulls_from_dictionary(fields)

    if is_recon_type:
        url_suffix = "/recon/entities/notifications/v1"
        payload: dict | list = [{"id": case_id, **fields}]
    else:
        payload = {"id": case_id, "fields": fields}
        url_suffix = "/cases/entities/cases/v2"
    demisto.debug(f"Sending PATCH request to {url_suffix} for ID: {case_id}. Payload: {payload}")
    return http_request("PATCH", url_suffix, json=payload)


def resolve_case_command(args: dict[str, Any]) -> CommandResults:
    """
    Command function for cs-falcon-resolve-case.
    """
    case_id = args.get("id")

    if not case_id:
        raise ValueError("The 'id' argument is required.")

    severity = arg_to_number(args.get("severity"))
    if severity is not None and not (10 <= severity <= 100):
        raise ValueError("Severity must be an integer between 10 and 100.")

    # We take care of that value seperatly so that it won't appear in the HR unless passed by the user
    remove_user_assignment_str_value = args.get("remove_user_assignment")

    # Collect changed fields for both API call and display
    changed_fields: dict[str, Any] = {
        "status": args.get("status"),
        "name": args.get("name"),
        "assigned_to_uuid": args.get("assigned_to_uuid"),
        "description": args.get("description"),
        "severity": severity,
        "template_id": args.get("template_id"),
    }

    patch_remote_entity(
        case_id=case_id, remove_user_assignment=argToBoolean(remove_user_assignment_str_value or False), **changed_fields
    )

    readable_output = f"Case {case_id} was changed successfully"
    display_data = {"id": case_id, "remove_user_assignment": remove_user_assignment_str_value, **changed_fields}

    if argToBoolean(remove_user_assignment_str_value or False):
        display_data["assigned_to_uuid"] = "Unassigned"

    table = tableToMarkdown(
        "Edited Case",
        display_data,
        headers=list(changed_fields.keys()),
        headerTransform=string_to_table_header,
        removeNull=True,
    )

    return CommandResults(readable_output=f"{readable_output}\n{table}")


def create_host_group_command(
    name: str, group_type: str | None = None, description: str | None = None, assignment_rule: str | None = None
) -> CommandResults:
    response = change_host_group(
        is_post=True, name=name, group_type=group_type, description=description, assignment_rule=assignment_rule
    )
    host_groups = response.get("resources")
    return CommandResults(
        outputs_prefix="CrowdStrike.HostGroup",
        outputs_key_field="id",
        outputs=host_groups,
        readable_output=tableToMarkdown("Host Groups", host_groups, headers=HOST_GROUP_HEADERS),
        raw_response=response,
    )


def update_host_group_command(
    host_group_id: str, name: str | None = None, description: str | None = None, assignment_rule: str | None = None
) -> CommandResults:
    response = change_host_group(
        is_post=False, host_group_id=host_group_id, name=name, description=description, assignment_rule=assignment_rule
    )
    host_groups = response.get("resources")
    return CommandResults(
        outputs_prefix="CrowdStrike.HostGroup",
        outputs_key_field="id",
        outputs=host_groups,
        readable_output=tableToMarkdown("Host Groups", host_groups, headers=HOST_GROUP_HEADERS),
        raw_response=response,
    )


def list_host_group_members_command(
    host_group_id: str | None = None,
    filter: str | None = None,
    offset: str | None = None,
    limit: str | None = None,
    sort: str | None = None,
) -> CommandResults:
    response = host_group_members(filter, host_group_id, limit, offset, sort)
    devices = response.get("resources")
    if not devices:
        return CommandResults(readable_output="No hosts are found", raw_response=response)
    headers = list(SEARCH_DEVICE_KEY_MAP.values())
    outputs = [get_trasnformed_dict(single_device, SEARCH_DEVICE_KEY_MAP) for single_device in devices]
    return CommandResults(
        outputs_prefix="CrowdStrike.Device",
        outputs_key_field="ID",
        outputs=outputs,
        readable_output=tableToMarkdown("Devices", outputs, headers=headers, headerTransform=pascalToSpace),
        raw_response=response,
    )


def add_host_group_members_command(host_group_id: str, host_ids: list[str]) -> CommandResults:
    response = change_host_group_members(action_name="add-hosts", host_group_id=host_group_id, host_ids=host_ids)
    host_groups = response.get("resources")
    return CommandResults(
        outputs_prefix="CrowdStrike.HostGroup",
        outputs_key_field="id",
        outputs=host_groups,
        readable_output=tableToMarkdown("Host Groups", host_groups, headers=HOST_GROUP_HEADERS),
        raw_response=response,
    )


def remove_host_group_members_command(host_group_id: str, host_ids: list[str]) -> CommandResults:
    response = change_host_group_members(action_name="remove-hosts", host_group_id=host_group_id, host_ids=host_ids)
    host_groups = response.get("resources")
    return CommandResults(
        outputs_prefix="CrowdStrike.HostGroup",
        outputs_key_field="id",
        outputs=host_groups,
        readable_output=tableToMarkdown("Host Groups", host_groups, headers=HOST_GROUP_HEADERS),
        raw_response=response,
    )


def list_host_groups_command(filter: str | None = None, offset: str | None = None, limit: str | None = None) -> CommandResults:
    response = list_host_groups(filter, limit, offset)
    host_groups = response.get("resources")
    return CommandResults(
        outputs_prefix="CrowdStrike.HostGroup",
        outputs_key_field="id",
        outputs=host_groups,
        readable_output=tableToMarkdown("Host Groups", host_groups, headers=HOST_GROUP_HEADERS),
        raw_response=response,
    )


def delete_host_groups_command(host_group_ids: list[str]) -> CommandResults:
    response = delete_host_groups(host_group_ids)
    deleted_ids = response.get("resources")
    readable = (
        "\n".join([f"Host groups {host_group_id} deleted successfully" for host_group_id in deleted_ids])
        if deleted_ids
        else f"Host groups {host_group_ids} are not deleted"
    )
    return CommandResults(readable_output=readable, raw_response=response)


def upload_batch_custom_ioc_command(
    multiple_indicators_json: str | None = None,
    timeout: str = "180",
) -> list[dict]:
    """
    :param multiple_indicators_json: A JSON object with list of CS Falcon indicators to upload.

    """
    batch_json = safe_load_json(multiple_indicators_json)
    raw_res = upload_batch_custom_ioc(batch_json, timeout=float(timeout))
    handle_response_errors(raw_res)
    iocs = raw_res.get("resources", [])
    entry_objects_list = []
    for ioc in iocs:
        ec = [get_trasnformed_dict(ioc, IOC_KEY_MAP)]
        entry_objects_list.append(
            create_entry_object(
                contents=raw_res,
                ec={"CrowdStrike.IOC(val.ID === obj.ID)": ec},
                hr=tableToMarkdown(f"Custom IOC {ioc['value']} was created successfully", ec),
            )
        )
    return entry_objects_list


# ============== NGSIEM Search Events Functions ==============
def initiate_ngsiem_search_request(repository: str, body: dict) -> dict:
    """
    Initiate an NGSIEM search query job.

    Args:
        repository: The repository to search (e.g., 'search-all').
        body: The request body containing query parameters.

    Returns:
        dict: Response containing the job ID.
    """
    demisto.debug(f"Initiating NGSIEM search with {repository=}, {body=}")

    return http_request(
        method="POST",
        url_suffix=f"/humio/api/v1/repositories/{repository}/queryjobs",
        json=body,
    )


def get_ngsiem_search_results_request(repository: str, job_id: str) -> dict:
    """
    Get the results of an NGSIEM search query job.

    Args:
        repository: The repository that was searched.
        job_id: The job ID from the initiate search request.

    Returns:
        dict: Response containing the search results and status.
    """
    demisto.debug(f"Getting NGSIEM search results for {repository=}, {job_id=}")

    return http_request(
        method="GET",
        url_suffix=f"/humio/api/v1/repositories/{repository}/queryjobs/{job_id}",
    )


def clean_ngsiem_rawstring_field(events: list[dict]) -> list[dict]:
    """
    Clean the @rawstring field by replacing escaped '\\&' sequences with '&'.

    The NGSIEM API may return @rawstring values containing '\\&' (literal backslash + ampersand).
    This replacement ensures the string is clean before the whole event is later serialized with json.dumps.
    """
    for event in events:
        raw = event.get("@rawstring")
        if isinstance(raw, str) and "\\&" in raw:
            event["@rawstring"] = raw.replace("\\&", "&")
    return events


def build_ngsiem_query_with_limit(query: str, limit: int) -> str:
    """
    Add tail() function to query if not already present to limit results.

    The default number of events returned for each API call is 200,
    unless the 'tail' function is used.

    Args:
        query: The original query string.
        limit: Maximum number of events to return.

    Returns:
        str: Query with tail() function appended if needed.
    """
    if "tail(" not in query.lower():
        return f"{query} | tail({limit})"
    return query


def arg_to_timestamp(val: Any) -> Optional[int]:
    """Converts a value to an epoch-milliseconds timestamp using ``arg_to_datetime``.

    Returns ``None`` for empty/None values, otherwise an ``int`` (epoch ms).
    """
    if not val:
        return None
    dt = arg_to_datetime(val)
    return int(dt.timestamp() * 1000) if dt else None


def build_ngsiem_search_body(args: dict) -> dict:
    """
    Build the request body for NGSIEM search.

    Args:
        args: Command arguments.

    Returns:
        dict: The request body.
    """
    query = args.get("query", "")
    around_config = assign_params(
        eventId=args.get("around_event_id"),
        numberOfEventsBefore=arg_to_number(args.get("around_number_events_before")),
        numberOfEventsAfter=arg_to_number(args.get("around_number_events_after")),
        timestamp=arg_to_timestamp(args.get("around_timestamp")),
    )

    if not around_config.get("numberOfEventsBefore") and not around_config.get("numberOfEventsAfter"):
        # If an "around" is used (around_number_events_before/after), adding `limit` would override/ignore the config,
        # so we only set `limit` when "around" is not used.
        limit = arg_to_number(args.get("limit")) or 50
        query = build_ngsiem_query_with_limit(query, limit)

    body = assign_params(
        queryString=query,
        start=arg_to_timestamp(args.get("start")),
        end=arg_to_timestamp(args.get("end")),
        ingestStart=arg_to_timestamp(args.get("ingest_start")),
        ingestEnd=arg_to_timestamp(args.get("ingest_end")),
        useIngestTime=argToBoolean(args.get("use_ingest_time")) if args.get("use_ingest_time") else None,
        around=around_config,
    )
    return body


def build_ngsiem_hr_rows(events: list[dict], hr_keys: list[str]) -> list[dict]:
    """
    Build human-readable table rows from NGSIEM events.

    For each desired key, resolves the value by trying the bare key first,
    then falling back to the '@' and '#' prefixed variants.
    Converts epoch-ms timestamp values to ISO 8601 date strings.

    Args:
        events: The raw event dicts (not modified).
        hr_keys: The unprefixed keys to extract for display.

    Returns:
        list[dict]: A list of dicts ready for tableToMarkdown (HR only).
    """
    hr_rows: list[dict] = []
    for event in events:
        row: dict[str, Any] = {}
        for key in hr_keys:
            val = event.get(key) or event.get(f"@{key}") or event.get(f"#{key}")
            if key == "timestamp" and val is not None:
                try:
                    if isinstance(val, (int | float)):
                        val = timestamp_to_datestring(val)
                    elif isinstance(val, str) and val.isdigit():
                        val = timestamp_to_datestring(int(val))
                except Exception:
                    demisto.debug(f"Failed to convert timestamp {val} to date string")
            row[key] = val
        hr_rows.append(row)
    return hr_rows


def process_ngsiem_search_completion(response: dict, args: dict) -> PollResult:
    """
    Process the completion of an NGSIEM search job.

    Args:
        response: The response from the search job.
        args: Command arguments.

    Returns:
        PollResult: The result of the polling.
    """
    args["wait_for_result"] = False
    events = response.get("events", [])
    warnings = response.get("warnings", [])
    if warnings:
        demisto.debug(f"NGSIEM search completed with warnings: {warnings}")

    if events:
        events = clean_ngsiem_rawstring_field(events)
        demisto.debug(f"Returned {len(events)} results from NGSIEM search")

        hr_keys = ["id", "event_simpleName", "user.name", "host.hostname", "timestamp"]

        def header_transform(header: str) -> str:
            return header.replace("_", " ").replace(".", " ").title()

        hr = tableToMarkdown(
            name=f"NGSIEM Events (Total: {len(events)})",
            t=build_ngsiem_hr_rows(events, hr_keys),
            headerTransform=header_transform,
            headers=hr_keys,
            removeNull=True,
        )
    else:
        demisto.debug("No events found matching the query.")
        hr = "No events found matching the query."
    command_results = CommandResults(
        outputs_prefix="CrowdStrike.NGSiemEvent",
        outputs=events,
        readable_output=hr,
        raw_response=response,
    )
    return PollResult(response=command_results, continue_to_poll=False)


@polling_function(
    "cs-falcon-search-ngsiem-events",
    poll_message="Searching NGSIEM events:",
    polling_arg_name="wait_for_result",
    interval=arg_to_number(demisto.args().get("interval_in_seconds", DEFAULT_INTERVAL)),
    timeout=arg_to_number(demisto.args().get("timeout_in_seconds", DEFAULT_TIMEOUT_NGSIEM_SEARCH)),
)
def cs_falcon_search_ngsiem_events_command(args: dict) -> PollResult:
    """
    Search NGSIEM historical events using polling.

    This command initiates a search query job and polls for results until complete.
    Query jobs must continue to be polled until complete. If a query job is still
    in progress, the response will show done as false.

    Args:
        args: Command arguments including query, repository, time range, etc.

    Returns:
        PollResult: Contains the search results or indicates to continue polling.
    """
    job_id = args.get("job_id")
    repository = args.get("repository", "search-all")

    if not job_id:
        # First call - initiate the search job
        body = build_ngsiem_search_body(args)
        response = initiate_ngsiem_search_request(repository=repository, body=body)

        job_id = response.get("id")
        if not job_id:
            raise DemistoException(f"Failed to initiate NGSIEM search. Response: {response}")

        demisto.debug(f"NGSIEM search job initiated with {job_id=}")
        args["job_id"] = job_id

    # Poll for results
    response = get_ngsiem_search_results_request(repository, job_id)

    is_done = response.get("done", False)
    is_cancelled = response.get("cancelled", False)
    demisto.debug(f"NGSIEM search job status: {is_done=}, {is_cancelled=}")
    if is_cancelled:
        raise DemistoException(f"NGSIEM search job {job_id} was cancelled.")

    if is_done:
        return process_ngsiem_search_completion(response, args)

    demisto.info(f"NGSIEM search job {job_id} still in progress, continuing to poll...")

    return PollResult(
        response=CommandResults(readable_output=f"NGSIEM search job {job_id} still in progress, continuing to poll..."),
        continue_to_poll=True,
        args_for_next_run=args,
    )


def module_test():
    params = demisto.params()
    if params.get("isFetchAssets") and params.get("longRunning"):
        # Both collectors would fetch Spotlight into the same snapshot, racing each other over the
        # record count. Refused here rather than left to the parameter help, which is easy to miss.
        return (
            "Error: 'Fetch assets' and 'Long running instance for Spotlight vulnerabilities' cannot both be enabled "
            "on the same instance. Enable only one, and configure a separate instance if you also need CNAPP Alerts."
        )
    try:
        get_token(new_token=True)
    except (ValueError, DemistoException, requests.exceptions.RequestException) as e:
        demisto.debug(f"test-module failed to obtain a token: {e}\n{traceback.format_exc()}")
        return (
            "Connection Error: Failed to reach the CrowdStrike Falcon server. Verify that the Server URL parameter is"
            " correct, that the API credentials are valid, and that the server is reachable from your host"
            " (check network connectivity, DNS, and proxy settings)."
        )
    if params.get("isFetch"):
        try:
            fetch_items(command="fetch-incidents")
        except ValueError:
            return "Error: Something is wrong with the filters you entered for the fetch incident, please try again."
    return "ok"


def rtr_kill_process_command(args: dict) -> CommandResults:
    host_id = args.get("host_id")
    process_ids = remove_duplicates_from_list_arg(args, "process_ids")
    command_type = "kill"
    raw_response = []
    host_ids = [host_id]
    offline = argToBoolean(args.get("queue_offline", False))
    batch_id = init_rtr_batch_session(host_ids, offline)
    timeout = arg_to_number(args.get("timeout"))
    outputs = []

    for process_id in process_ids:
        full_command = f"{command_type} {process_id}"
        response = execute_run_batch_write_cmd_with_timer(batch_id, command_type, full_command, timeout=timeout)
        outputs.extend(parse_rtr_command_response(response, host_ids, process_id=process_id))
        raw_response.append(response)

    human_readable = tableToMarkdown(
        f"{INTEGRATION_NAME} {command_type} command on host {host_id}:", outputs, headers=["ProcessID", "Error"]
    )
    human_readable += get_human_readable_for_failed_command(outputs, process_ids, "ProcessID")
    return CommandResults(
        raw_response=raw_response,
        readable_output=human_readable,
        outputs=outputs,
        outputs_prefix="CrowdStrike.Command.kill",
        outputs_key_field="ProcessID",
    )


def get_human_readable_for_failed_command(outputs, required_elements, element_id):
    failed_elements = {}
    for output in outputs:
        if output.get("Error") != "Success":
            failed_elements[output.get(element_id)] = output.get("Error")
    return add_error_message(failed_hosts=failed_elements, all_requested_hosts=required_elements)


def parse_rtr_command_response(response, host_ids, process_id=None) -> list:
    outputs = []
    resources: dict = response.get("combined", {}).get("resources", {})

    for host_id, host_data in resources.items():
        current_error = ""
        errors = host_data.get("errors")  # API errors
        stderr = host_data.get("stderr")  # host command error (as path does not exist and more)
        command_failed_with_error = errors or stderr  # API errors are "stronger" that host stderr
        if command_failed_with_error:
            if errors:
                current_error = errors[0].get("message", "")
            elif stderr:
                current_error = stderr
        outputs_data = {
            "HostID": host_id,
            "Error": current_error if current_error else "Success",
        }
        if process_id:
            outputs_data.update({"ProcessID": process_id})

        outputs.append(outputs_data)

    found_host_ids = {host.get("HostID") for host in outputs}
    not_found_host_ids = set(host_ids) - found_host_ids

    for not_found_host in not_found_host_ids:
        outputs.append(
            {
                "HostID": not_found_host,
                "Error": "The host ID was not found.",
            }
        )
    return outputs


def match_remove_command_for_os(operating_system, file_path):
    if operating_system == "Windows":
        return f"rm '{file_path}' --force"
    elif operating_system == "Linux" or operating_system == "Mac":
        return f"rm '{file_path}' -r -d"
    else:
        return ""


def rtr_remove_file_command(args: dict) -> CommandResults:
    file_path = args.get("file_path")
    host_ids = remove_duplicates_from_list_arg(args, "host_ids")
    offline = argToBoolean(args.get("queue_offline", False))
    operating_system = args.get("os")
    timeout = arg_to_number(args.get("timeout"))
    full_command = match_remove_command_for_os(operating_system, file_path)
    command_type = "rm"

    batch_id = init_rtr_batch_session(host_ids, offline)
    response = execute_run_batch_write_cmd_with_timer(batch_id, command_type, full_command, host_ids, timeout)
    outputs = parse_rtr_command_response(response, host_ids)
    human_readable = tableToMarkdown(
        f"{INTEGRATION_NAME} {command_type} over the file: {file_path}", outputs, headers=["HostID", "Error"]
    )
    human_readable += get_human_readable_for_failed_command(outputs, host_ids, "HostID")
    return CommandResults(
        raw_response=response,
        readable_output=human_readable,
        outputs=outputs,
        outputs_prefix="CrowdStrike.Command.rm",
        outputs_key_field="HostID",
    )


def execute_run_batch_write_cmd_with_timer(batch_id, command_type, full_command, host_ids=None, timeout=None):
    """
    Executes a timer for keeping the session refreshed
    """
    timer = Timer(300, batch_refresh_session, kwargs={"batch_id": batch_id})
    timer.start()
    try:
        response = run_batch_write_cmd(
            batch_id, command_type=command_type, full_command=full_command, optional_hosts=host_ids, timeout=timeout
        )
    finally:
        timer.cancel()
    return response


def execute_run_batch_admin_cmd_with_timer(batch_id, command_type, full_command, host_ids=None, timeout=None):
    timer = Timer(300, batch_refresh_session, kwargs={"batch_id": batch_id})
    timer.start()
    try:
        response = run_batch_admin_cmd(
            batch_id, command_type=command_type, full_command=full_command, optional_hosts=host_ids, timeout=timeout
        )
    finally:
        timer.cancel()
    return response


def rtr_general_command_on_hosts(
    host_ids: list,
    command: str,
    full_command: str,
    get_session_function: Callable,
    write_to_context=True,
    offline=False,
    timeout=None,
) -> list[CommandResults | dict]:  # type:ignore
    """
    General function to run RTR commands depending on the given command.
    """
    batch_id = init_rtr_batch_session(host_ids, offline)
    response = get_session_function(batch_id, command_type=command, full_command=full_command, host_ids=host_ids, timeout=timeout)  # type:ignore
    output, file, not_found_hosts = parse_rtr_stdout_response(host_ids, response, command)

    human_readable = tableToMarkdown(f"{INTEGRATION_NAME} {command} command on host {host_ids[0]}:", output, headers="Stdout")
    human_readable += add_error_message(not_found_hosts, host_ids)

    if write_to_context:
        outputs = {"Filename": file[0].get("File")}
        return [
            CommandResults(
                raw_response=response,
                readable_output=human_readable,
                outputs=outputs,
                outputs_prefix=f"CrowdStrike.Command.{command}",
                outputs_key_field="Filename",
            ),
            file,
        ]

    return [CommandResults(raw_response=response, readable_output=human_readable), file]


def parse_rtr_stdout_response(host_ids, response, command, file_name_suffix=""):
    resources: dict = response.get("combined", {}).get("resources", {})
    outputs = []
    files = []

    for host_id, resource in resources.items():
        current_error = ""
        errors = resource.get("errors")
        stderr = resource.get("stderr")
        command_failed_with_error = errors or stderr
        if command_failed_with_error:
            if errors:
                current_error = errors[0].get("message", "")
            elif stderr:
                current_error = stderr
            return_error(current_error)
        stdout = resource.get("stdout", "")
        file_name = f"{command}-{host_id}{file_name_suffix}"
        outputs.append({"Stdout": stdout, "FileName": file_name})
        files.append(fileResult(file_name, stdout))

    not_found_hosts = set(host_ids) - resources.keys()
    return outputs, files, not_found_hosts


def rtr_read_registry_keys_command(args: dict):
    host_ids = remove_duplicates_from_list_arg(args, "host_ids")
    offline = argToBoolean(args.get("queue_offline", False))
    registry_keys = remove_duplicates_from_list_arg(args, "registry_keys")
    timeout = arg_to_number(args.get("timeout"))
    command_type = "reg"
    raw_response = []
    batch_id = init_rtr_batch_session(host_ids, offline)
    outputs = []
    files = []
    not_found_hosts = set()

    for registry_key in registry_keys:
        full_command = f"{command_type} query {registry_key}"
        response = execute_run_batch_write_cmd_with_timer(
            batch_id, command_type, full_command, host_ids=host_ids, timeout=timeout
        )
        output, file, not_found_host = parse_rtr_stdout_response(host_ids, response, command_type, file_name_suffix=registry_key)
        not_found_hosts.update(not_found_host)
        outputs.extend(output)
        files.append(file)
        raw_response.append(response)

    human_readable = tableToMarkdown(f"{INTEGRATION_NAME} {command_type} command on hosts {host_ids}:", outputs)
    human_readable += add_error_message(not_found_hosts, host_ids)
    return [CommandResults(raw_response=raw_response, readable_output=human_readable), files]


def add_error_message(failed_hosts, all_requested_hosts):
    human_readable = ""
    if failed_hosts:
        if len(all_requested_hosts) == len(failed_hosts):
            raise DemistoException(f"{INTEGRATION_NAME} The command was failed with the errors: {failed_hosts}")
        human_readable = "Note: you don't see the following IDs in the results as the request was failed for them. \n"
        for host_id in failed_hosts:
            human_readable += f"ID {host_id} failed as it was not found. \n"
    return human_readable


def rtr_polling_retrieve_file_command(args: dict):
    """
    This function is generically handling the polling flow.
    In this case, the polling flow is:
    1. run the "cs-falcon-run-get-command" command to get the request id.
    2. run the "cs-falcon-status-get-command" command to get the status of the first "get" command by the request id.
    2.1 start polling - wait for the 2nd step to be finished (when we get at least sha256 one time).
    3. run the "cs-falcon-get-extracted-file" command to get the extracted file.
    Args:
        args: the arguments required to the command being called, under cmd
    Returns:
        The return value is:
        1. All the extracted files.
        2. A list of dictionaries. Each dict includes a host id and a file name.
    """
    cmd = "cs-falcon-rtr-retrieve-file"
    ScheduledCommand.raise_error_if_not_supported()
    interval_in_secs = int(args.get("interval_in_seconds", 60))

    if "hosts_and_requests_ids" not in args:
        # this is the very first time we call the polling function. We don't wont to call this function more that
        # one time, so we store that arg between the different runs
        offline = argToBoolean(args.get("queue_offline", False))
        # run the first command to retrieve file
        args["hosts_and_requests_ids"] = run_get_command(is_polling=True, offline=offline)

    # we are here after we ran the cs-falcon-run-get-command command at the current run or in previous
    if not args.get("SHA256"):
        # this means that we don't have status yet (i.e we didn't get sha256)
        hosts_and_requests_ids = args.pop("hosts_and_requests_ids")
        args["request_ids"] = [res.get("RequestID") for res in hosts_and_requests_ids]
        get_status_response, args = status_get_command(args, is_polling=True)

        if args.get("SHA256"):
            # the status is ready, we can get the extracted files
            args.pop("SHA256")
            return rtr_get_extracted_file(get_status_response, args.get("filename"), args.get("member_cid"))  # type:ignore

        else:
            # we should call the polling on status, cause the status is not ready
            args["hosts_and_requests_ids"] = hosts_and_requests_ids
            args.pop("request_ids")
            args.pop("SHA256")
            polling_timeout = arg_to_number(args.get("polling_timeout", 600))
            scheduled_command = ScheduledCommand(
                command=cmd, next_run_in_seconds=interval_in_secs, args=args, timeout_in_seconds=polling_timeout
            )
            command_results = CommandResults(
                scheduled_command=scheduled_command, readable_output="Waiting for the polling execution"
            )
            return command_results
    return None


def rtr_get_extracted_file(args_to_get_files: dict, file_name: str, member_cid: str | None = None):
    files = []
    outputs_data = []

    for host_id, values in args_to_get_files.items():
        arg = {"host_id": host_id, "sha256": values.get("SHA256"), "filename": file_name}
        if member_cid:
            arg["member_cid"] = member_cid
        file = get_extracted_file_command(arg)
        files.append(file)
        outputs_data.append({"HostID": arg.get("host_id"), "FileName": file.get("File")})
    return [
        CommandResults(readable_output="CrowdStrike Falcon files", outputs=outputs_data, outputs_prefix="CrowdStrike.File"),
        files,
    ]


def build_url_filter(values: list[str] | str | None):
    return "cve.id:['" + "','".join(argToList(values)) + "']"


def cs_falcon_spotlight_search_vulnerability_request(
    aid: list[str] | None,
    cve_id: list[str] | None,
    cve_severity: list[str] | None,
    tags: list[str] | None,
    status: list[str] | None,
    platform_name: str | None,
    host_group: list[str] | None,
    host_type: list[str] | None,
    last_seen_within: str | None,
    is_suppressed: str | None,
    filter_: str,
    remediation: bool | None,
    evaluation_logic: bool | None,
    host_info: bool | None,
    limit: str | None,
    next_token: str | None = None,
) -> dict:
    input_arg_dict = {
        "aid": aid,
        "cve.id": cve_id,
        "host_info.tags": tags,
        "status": status,
        "host_info.groups": host_group,
        "last_seen_within": last_seen_within,
        "suppression_info.is_suppressed": is_suppressed,
    }
    input_arg_dict["cve.severity"] = [severity.upper() for severity in cve_severity] if cve_severity else None
    input_arg_dict["host_info.platform_name"] = platform_name.capitalize() if platform_name else None
    input_arg_dict["host_info.product_type_desc"] = [host_type_.capitalize() for host_type_ in host_type] if host_type else None
    remove_nulls_from_dictionary(input_arg_dict)
    # In Falcon Query Language, '+' (after decode '%2B) stands for AND and ',' for OR
    # (https://falcon.crowdstrike.com/documentation/45/falcon-query-language-fql)
    url_filter = filter_.replace("+", "%2B")
    if not any((input_arg_dict, url_filter)):
        raise DemistoException("Please add a at least one filter argument")
    for key, arg in input_arg_dict.items():
        if url_filter:
            url_filter += "%2B"
        if isinstance(arg, list):
            url_filter += f"{key}:['" + "','".join(arg) + "']"
        else:
            url_filter += f"{key}:'{arg}'"  # All args should be a list. this is a fallback
    url_facet = "&facet=cve"
    for argument, url_value in (
        ("remediation", remediation),
        ("evaluation_logic", evaluation_logic),
        ("host_info", host_info),
    ):
        if argToBoolean(url_value):
            url_facet += f"&facet={argument}"
    # The url is hardcoded since facet is a parameter that can have serval values, therefore we can't use a dict
    suffix_url = f"/spotlight/combined/vulnerabilities/v1?filter={url_filter}{url_facet}&limit={limit}"
    if next_token:
        suffix_url += f"&after={urllib.parse.quote(next_token, safe='')}"
    return http_request("GET", suffix_url)


def cs_falcon_spotlight_list_host_by_vulnerability_request(cve_ids: list[str] | None, limit: str) -> dict:
    url_filter = build_url_filter(cve_ids)
    params = {"filter": url_filter, "facet": "host_info", "limit": limit}
    return http_request("GET", "/spotlight/combined/vulnerabilities/v1", params=params)


def cve_request(cve_id: list[str] | None) -> dict:
    url_filter = build_url_filter(cve_id)
    return http_request("GET", "/spotlight/combined/vulnerabilities/v1", params={"filter": url_filter, "facet": "cve"})


def cs_falcon_spotlight_search_vulnerability_command(args: dict) -> list[CommandResults]:
    """Search Spotlight vulnerabilities with cursor-based pagination via ``next_token``.

    The pagination cursor returned by CrowdStrike (``meta.pagination.after``) is always
    emitted to the ``CrowdStrike.VulnerabilityNextToken`` context output when present,
    and never rendered in the human-readable war-room output.

    Args:
        args: Command arguments (filter, limit, next_token, etc.).

    Returns:
        list[CommandResults]: Bulk-data entry, followed by a cursor entry when the
        API returned a non-empty ``after`` cursor.
    """
    next_token = args.get("next_token")

    limit = arg_to_number(args.get("limit", 50))
    if limit is not None and limit > MAX_SPOTLIGHT_VULNERABILITY_PAGE_SIZE:
        limit = MAX_SPOTLIGHT_VULNERABILITY_PAGE_SIZE

    try:
        vulnerability_response = cs_falcon_spotlight_search_vulnerability_request(
            argToList(args.get("aid")),
            argToList(args.get("cve_id")),
            argToList(args.get("cve_severity")),
            argToList(args.get("tags")),
            argToList(args.get("status")),
            args.get("platform_name"),
            argToList(args.get("host_group")),
            argToList(args.get("host_type")),
            args.get("last_seen_within"),
            args.get("is_suppressed"),
            args.get("filter", ""),
            args.get("display_remediation_info"),
            args.get("display_evaluation_logic_info"),
            args.get("display_host_info"),
            str(limit),
            next_token,
        )
    except DemistoException as exc:
        # Narrow intercept: only the expired-cursor case (HTTP 404).
        # The generic 400 "Invalid pagination token" is already self-explanatory
        # and is intentionally NOT caught here.
        if "Search context expired" in str(exc):
            return_error(
                "CrowdStrike Spotlight pagination cursor has expired "
                "(these cursors are short-lived, typically a few minutes). "
                "Please rerun the command without the next_token argument to start a fresh pagination session."
            )
        raise
    headers = ["ID", "Severity", "Status", "Base Score", "Published Date", "Impact Score", "Exploitability Score", "Vector"]
    outputs = []
    for vulnerability in vulnerability_response.get("resources", {}):
        outputs.append(
            {
                "ID": vulnerability.get("cve", {}).get("id"),
                "Severity": vulnerability.get("cve", {}).get("severity"),
                "Status": vulnerability.get("status"),
                "Base Score": vulnerability.get("cve", {}).get("base_score"),
                "Published Date": vulnerability.get("cve", {}).get("published_date"),
                "Impact Score": vulnerability.get("cve", {}).get("impact_score"),
                "Exploitability Score": vulnerability.get("cve", {}).get("exploitability_score"),
                "Vector": vulnerability.get("cve", {}).get("vector"),
            }
        )
    human_readable = tableToMarkdown("List Vulnerabilities", outputs, removeNull=True, headers=headers)

    raw_after = vulnerability_response.get("meta", {}).get("pagination", {}).get("after")

    results: list[CommandResults] = [
        CommandResults(
            outputs_prefix="CrowdStrike.Vulnerability",
            outputs_key_field="id",
            outputs=vulnerability_response.get("resources"),
            readable_output=human_readable,
            raw_response=vulnerability_response,
        )
    ]

    if raw_after:
        results.append(
            CommandResults(
                outputs_prefix="CrowdStrike.VulnerabilityNextToken",
                outputs=raw_after,
                readable_output="Token for next page was generated and can be found under CrowdStrike.VulnerabilityNextToken",
                replace_existing=True,
            )
        )

    return results


def cs_falcon_spotlight_list_host_by_vulnerability_command(args: dict) -> CommandResults:
    """
    Get a list of vulnerability by spotlight
    : args: filter which include params or filter param.
    : return: a list of vulnerabilities according to the user.
    """
    cve_ids = args.get("cve_ids")
    limit = args.get("limit", "50")
    vulnerability_response = cs_falcon_spotlight_list_host_by_vulnerability_request(cve_ids, limit)
    headers = [
        "CVE ID",
        "hostname",
        "os Version",
        "Product Type Desc",
        "Local IP",
        "ou",
        "Machine Domain",
        "Site Name",
        "CVE Exploitability Score",
        "CVE Vector",
    ]
    outputs = []
    for vulnerability in vulnerability_response.get("resources", {}):
        outputs.append(
            {
                "CVE ID": vulnerability.get("cve", {}).get("id"),
                "hostname": vulnerability.get("host_info", {}).get("hostname"),
                "os Version": vulnerability.get("host_info", {}).get("os_version"),
                "Product Type Desc": vulnerability.get("host_info", {}).get("product_type_desc"),
                "Local IP": vulnerability.get("host_info", {}).get("local_ip"),
                "ou": vulnerability.get("host_info", {}).get("ou"),
                "Machine Domain": vulnerability.get("host_info", {}).get("machine_domain"),
                "Site Name": vulnerability.get("host_info", {}).get("site_name"),
            }
        )
    human_readable = tableToMarkdown("List Vulnerabilities For Host", outputs, removeNull=True, headers=headers)
    return CommandResults(
        raw_response=vulnerability_response,
        readable_output=human_readable,
        outputs=vulnerability_response.get("resources"),
        outputs_prefix="CrowdStrike.VulnerabilityHost",
        outputs_key_field="id",
    )


def get_cve_command(args: dict) -> list[dict[str, Any]]:
    """
    Get a list of vulnerabilities by spotlight
    : args: filter which include params or filter param.
    : return: a list of cve indicators according to the user.
    """
    cve = args.get("cve") or args.get("cve_id")
    if not cve:
        raise DemistoException('Please add a filter argument "cve".')
    command_results_list = []
    http_response = cve_request(cve)
    raw_cve = [res_element.get("cve") for res_element in http_response.get("resources", [])]
    if not raw_cve:
        command_results_list = [(CommandResults(readable_output="No matching results found.")).to_context()]
    else:
        for cve in raw_cve:
            relationships_list = create_relationships(cve)
            cve_dbot_score = create_dbot_Score(cve=cve, reliability=args.get("Reliability", "A+ - 3rd party enrichment"))
            cve_indicator = Common.CVE(
                id=cve.get("id"),
                cvss="",
                published=cve.get("published_date"),
                modified="",
                description=cve.get("description"),
                cvss_score=cve.get("base_score"),
                cvss_vector=cve.get("vector"),
                dbot_score=cve_dbot_score,
                publications=create_publications(cve),
                relationships=relationships_list,
            )
            cve_human_readable = {
                "ID": cve.get("id"),
                "Description": cve.get("description"),
                "Published Date": cve.get("published_date"),
                "Base Score": cve.get("base_score"),
            }
            human_readable = tableToMarkdown(
                "CrowdStrike Falcon CVE", cve_human_readable, headers=["ID", "Description", "Published Date", "Base Score"]
            )
            command_results = CommandResults(
                raw_response=cve, readable_output=human_readable, relationships=relationships_list, indicator=cve_indicator
            ).to_context()
            if command_results not in command_results_list:
                command_results_list.append(command_results)
    return command_results_list


def create_ml_exclusion_command(args: dict) -> CommandResults:
    """Creates a machine learning exclusion.

    Args:
        args: Arguments to create the exclusion from.

    Returns:
        The created exclusion meta data.

    """
    create_args = assign_params(
        value=args.get("value"),
        excluded_from=argToList(args.get("excluded_from")),
        comment=args.get("comment"),
        groups=argToList(args.get("groups", "all")),
    )

    exclusion = create_exclusion("ml", create_args).get("resources")
    human_readable = tableToMarkdown(
        "CrowdStrike Falcon machine learning exclusion",
        exclusion,
        sort_headers=False,
        headerTransform=underscoreToCamelCase,
        is_auto_json_transform=True,
        removeNull=True,
    )

    return CommandResults(
        outputs_prefix="CrowdStrike.MLExclusion",
        outputs_key_field="id",
        outputs=exclusion,
        readable_output=human_readable,
    )


def update_ml_exclusion_command(args: dict) -> CommandResults:
    """Updates a machine learning exclusion by providing an ID.

    Args:
        args: Arguments for updating the exclusion.

    Returns:
        The updated exclusion meta data.

    """
    update_args = assign_params(value=args.get("value"), comment=args.get("comment"), groups=argToList(args.get("groups")))
    if not update_args:
        raise Exception("At least one argument (besides the id argument) should be provided to update the exclusion.")
    update_args.update({"id": args.get("id")})

    exclusion = update_exclusion("ml", update_args).get("resources")
    human_readable = tableToMarkdown(
        "CrowdStrike Falcon machine learning exclusion",
        exclusion,
        sort_headers=False,
        headerTransform=underscoreToCamelCase,
        is_auto_json_transform=True,
        removeNull=True,
    )

    return CommandResults(
        outputs_prefix="CrowdStrike.MLExclusion",
        outputs_key_field="id",
        outputs=exclusion,
        readable_output=human_readable,
    )


def delete_ml_exclusion_command(args: dict) -> CommandResults:
    """Delete a machine learning exclusion by providing an ID.

    Args:
        args: Arguments for deleting the exclusion (in particular only the id is needed).

    Returns:
        A message that the exclusion has been deleted.

    """
    ids = argToList(args.get("ids"))

    delete_exclusion("ml", ids)

    return CommandResults(readable_output=f'The machine learning exclusions with IDs {" ".join(ids)} was successfully deleted.')


def search_ml_exclusion_command(args: dict) -> CommandResults:
    """Searches machine learning exclusions by providing an ID / value / cusotm-filter.

    Args:
        args: Arguments for searching the exclusions.

    Returns:
        The exclusions meta data.

    """
    if not (ids := argToList(args.get("ids"))):
        search_args = assign_params(
            sort=args.get("sort"),
            limit=args.get("limit"),
            offset=args.get("offset"),
        )
        if value := args.get("value"):
            ids = get_exclusions("ml", f"value:'{value}'", search_args).get("resources")
        else:
            ids = get_exclusions("ml", args.get("filter"), search_args).get("resources")

    if not ids:
        return CommandResults(readable_output="The arguments/filters you provided did not match any exclusion.")

    exclusions = get_exclusion_entities("ml", ids).get("resources")
    human_readable = tableToMarkdown(
        "CrowdStrike Falcon machine learning exclusions",
        exclusions,
        sort_headers=False,
        headerTransform=underscoreToCamelCase,
        is_auto_json_transform=True,
        removeNull=True,
    )

    return CommandResults(
        outputs_prefix="CrowdStrike.MLExclusion",
        outputs_key_field="id",
        outputs=exclusions,
        readable_output=human_readable,
    )


def create_ioa_exclusion_command(args: dict) -> CommandResults:
    """Creates an IOA exclusion.

    Args:
        args: Arguments to create the exclusion from.

    Returns:
        The created exclusion meta data.

    """
    create_args = assign_params(
        name=args.get("exclusion_name"),
        pattern_id=args.get("pattern_id"),
        pattern_name=args.get("pattern_name"),
        cl_regex=args.get("cl_regex"),
        ifn_regex=args.get("ifn_regex"),
        comment=args.get("comment"),
        description=args.get("description"),
        groups=argToList(args.get("groups", "all")),
        detection_json=args.get("detection_json"),
    )

    exclusion = create_exclusion("ioa", create_args).get("resources")
    human_readable = tableToMarkdown(
        "CrowdStrike Falcon IOA exclusion",
        exclusion,
        is_auto_json_transform=True,
        headerTransform=underscoreToCamelCase,
        sort_headers=False,
        removeNull=True,
    )

    return CommandResults(
        outputs_prefix="CrowdStrike.IOAExclusion",
        outputs_key_field="id",
        outputs=exclusion,
        readable_output=human_readable,
    )


def update_ioa_exclusion_command(args: dict) -> CommandResults:
    """Updates an IOA exclusion by providing an ID.

    Args:
        args: Arguments for updating the exclusion.

    Returns:
        The updated exclusion meta data.

    """
    update_args = assign_params(
        name=args.get("exclusion_name"),
        pattern_id=args.get("pattern_id"),
        pattern_name=args.get("pattern_name"),
        cl_regex=args.get("cl_regex"),
        ifn_regex=args.get("ifn_regex"),
        comment=args.get("comment"),
        description=args.get("description"),
        groups=argToList(args.get("groups")),
        detection_json=args.get("detection_json"),
    )
    if not update_args:
        raise Exception("At least one argument (besides the id argument) should be provided to update the exclusion.")
    update_args.update({"id": args.get("id")})

    exclusion = update_exclusion("ioa", update_args).get("resources")
    human_readable = tableToMarkdown(
        "CrowdStrike Falcon IOA exclusion",
        exclusion,
        is_auto_json_transform=True,
        headerTransform=underscoreToCamelCase,
        removeNull=True,
        sort_headers=False,
    )

    return CommandResults(
        outputs_prefix="CrowdStrike.IOAExclusion",
        outputs_key_field="id",
        outputs=exclusion,
        readable_output=human_readable,
    )


def delete_ioa_exclusion_command(args: dict) -> CommandResults:
    """Delete an IOA exclusion by providing an ID.

    Args:
        args: Arguments for deleting the exclusion (in particular only the id is needed).

    Returns:
        A message that the exclusion has been deleted.

    """
    ids = argToList(args.get("ids"))

    delete_exclusion("ioa", ids)

    return CommandResults(readable_output=f'The IOA exclusions with IDs {" ".join(ids)} was successfully deleted.')


def search_ioa_exclusion_command(args: dict) -> CommandResults:
    """Searches IOA exclusions by providing an ID / name / cusotm-filter.

    Args:
        args: Arguments for searching the exclusions.

    Returns:
        The exclusions meta data.

    """
    exclusion_name = args.get("name")
    if not (ids := argToList(args.get("ids"))):
        search_args = assign_params(limit=args.get("limit"), offset=args.get("offset"))
        if exclusion_name:
            ids = get_exclusions("ioa", f"name:~'{exclusion_name}'", search_args).get("resources")
        else:
            ids = get_exclusions("ioa", args.get("filter"), search_args).get("resources")

    if not ids:
        return CommandResults(readable_output="The arguments/filters you provided did not match any exclusion.")

    exclusions = get_exclusion_entities("ioa", ids).get("resources", [])
    if exclusion_name and exclusions:
        exclusions = list(filter(lambda x: x.get("name") == exclusion_name, exclusions))
    human_readable = tableToMarkdown(
        "CrowdStrike Falcon IOA exclusions",
        exclusions,
        is_auto_json_transform=True,
        headerTransform=underscoreToCamelCase,
        removeNull=True,
        sort_headers=False,
    )

    return CommandResults(
        outputs_prefix="CrowdStrike.IOAExclusion",
        outputs_key_field="id",
        outputs=exclusions,
        readable_output=human_readable,
    )


def list_quarantined_file_command(args: dict) -> CommandResults:
    """Get quarantine file metadata by specified IDs / custom-filter.

    Args:
        args: Arguments for searching the quarantine files.

    Returns:
        The quarantine files meta data.

    """
    if not (ids := argToList(args.get("ids"))):
        pagination_args = assign_params(limit=args.get("limit", "50"), offset=args.get("offset"))
        search_args = assign_params(
            state=args.get("state"),
            sha256=argToList(args.get("sha256")),
            filename=argToList(args.get("filename")),
            hostname=argToList(args.get("hostname")),
            username=argToList(args.get("username")),
        )

        ids = list_quarantined_files_id(args.get("filter"), search_args, pagination_args).get("resources")

    if not ids:
        return CommandResults(readable_output=NO_QUARANTINED_FILES_MSG)

    files = list_quarantined_files(ids).get("resources")
    if isinstance(files, list):
        for file in files:
            if isinstance(file, dict) and "composite_ids" in file:
                file["detect_ids"] = file.pop("composite_ids")

    human_readable = tableToMarkdown(
        "CrowdStrike Falcon Quarantined File",
        t=files,
        headers=QUARANTINE_FILES_OUTPUT_HEADERS,
        is_auto_json_transform=True,
        headerTransform=underscoreToCamelCase,
        sort_headers=False,
        removeNull=True,
    )

    return CommandResults(
        outputs_prefix="CrowdStrike.QuarantinedFile",
        outputs_key_field="id",
        outputs=files,
        readable_output=human_readable,
    )


def apply_quarantine_file_action_command(args: dict) -> CommandResults:
    """Apply action to quarantine file.

    Args:
        args: Arguments for searching and applying action to the quarantine files.

    Returns:
        The applied quarantined files meta data.

    """
    if not (ids := argToList(args.get("ids"))):
        pagination_args = assign_params(limit=args.get("limit", "50"), offset=args.get("offset"))
        search_args = assign_params(
            state=args.get("state"),
            sha256=argToList(args.get("sha256")),
            filename=argToList(args.get("filename")),
            hostname=argToList(args.get("hostname")),
            username=argToList(args.get("username")),
        )
        if not search_args:
            raise Exception(
                "At least one search argument (filename, hostname, sha256, state, username, ids, or filter)"
                " is required to update the quarantine file."
            )

        ids = list_quarantined_files_id(args.get("filter"), search_args, pagination_args).get("resources")

    if not ids:
        # No matching quarantined files were found for the given search arguments/filter.
        # Returning a friendly message instead of letting the PATCH go out without ids,
        # which CrowdStrike rejects with HTTP 400 Validation error.
        return CommandResults(readable_output=NO_QUARANTINED_FILES_MSG)

    update_args = assign_params(
        ids=ids,
        action=args.get("action"),
        comment=args.get("comment"),
    )
    if not update_args:
        raise Exception("At least one update argument (action, comment) should be provided to update the quarantine file.")

    apply_quarantined_files_action(update_args).get("resources")

    return CommandResults(
        readable_output=f"The Quarantined File with IDs {ids} was successfully updated.",
    )


def build_cs_falcon_filter(custom_filter: str | None = None, **filter_args) -> str:
    """Creates an FQL syntax filter from a dictionary and a custom built filter

    :custom_filter: custom filter from user (will take priority if conflicts with dictionary), defaults to None
    :filter_args: args to translate to FQL format.

    :return: FQL syntax filter.
    """

    custom_filter_list = custom_filter.split("+") if custom_filter else []
    arguments = [f"{key}:{argToList(value)}" for key, value in filter_args.items() if value]
    # custom_filter takes priority because it is first
    return "%2B".join(custom_filter_list + arguments)


def ODS_query_scans_request(**query_params) -> dict:
    remove_nulls_from_dictionary(query_params)
    # http_request messes up the params, so they were put directly in the url:
    url_params = "&".join(f"{k}={v}" for k, v in query_params.items())
    return http_request("GET", f"/ods/queries/scans/v1?{url_params}")


def ODS_get_scans_by_id_request(ids: list[str]) -> dict:
    url_params = "&".join(f"ids={query_id}" for query_id in ids)
    return http_request("GET", f"/ods/entities/scans/v1?{url_params}")


def map_scan_resource_to_UI(resource: dict) -> dict:
    output = {
        "ID": resource.get("id"),
        "Status": resource.get("status"),
        "Severity": resource.get("severity"),
        # Every host in resource.metadata has a "filecount" which is a dictionary
        # that counts the files traversed, skipped, found to be malicious and the like.
        "File Count": "\n-\n".join(
            "\n".join(f"{k}: {v}" for k, v in filecount.items())
            for host in resource.get("metadata", [])
            if (filecount := host.get("filecount", {}))
        ),
        "Description": resource.get("description"),
        "Hosts/Host groups": resource.get("hosts") or resource.get("host_groups"),
        "Start time": resource.get("scan_started_on"),
        "End time": resource.get("scan_completed_on"),
        "Run by": resource.get("created_by"),
    }
    return output


def ODS_get_scan_resources_to_human_readable(resources: list[dict]) -> str:
    human_readable = tableToMarkdown(
        "CrowdStrike Falcon ODS Scans",
        [map_scan_resource_to_UI(resource) for resource in resources],
        headers=[
            "ID",
            "Status",
            "Severity",
            "File Count",
            "Description",
            "Hosts/Host groups",
            "End time",
            "Start time",
            "Run by",
        ],
    )

    return human_readable


def get_ODS_scan_ids(args: dict) -> list[str] | None:
    demisto.debug("Fetching IDs from query api")

    query_filter = build_cs_falcon_filter(
        custom_filter=args.get("filter"),
        initiated_from=args.get("initiated_from"),
        status=args.get("status"),
        severity=args.get("severity"),
        scan_started_on=args.get("scan_started_on"),
        scan_completed_on=args.get("scan_completed_on"),
    )

    raw_response = ODS_query_scans_request(
        filter=query_filter,
        offset=args.get("offset"),
        limit=args.get("limit"),
    )

    return raw_response.get("resources")


@polling_function(
    "cs-falcon-ods-query-scan",
    poll_message="Retrieving scan results:",
    polling_arg_name="wait_for_result",
    interval=arg_to_number(dict_safe_get(demisto.args(), ["interval_in_seconds"], 0, (int, str))),
    timeout=arg_to_number(dict_safe_get(demisto.args(), ["timeout_in_seconds"], 0, (int, str))),
)
def cs_falcon_ODS_query_scans_command(args: dict) -> PollResult:
    # call the query api if no ids given
    ids = argToList(args.get("ids")) or get_ODS_scan_ids(args)

    if not ids:
        command_results = CommandResults(readable_output="No scans match the arguments/filter.")
        scan_in_progress = False

    else:
        response = ODS_get_scans_by_id_request(ids)
        resources = response.get("resources", [])

        scan_in_progress = len(resources) == 1 and dict_safe_get(resources, [0, "status"]) in ("pending", "running")

        human_readable = ODS_get_scan_resources_to_human_readable(resources)
        command_results = CommandResults(
            raw_response=response,
            outputs_prefix="CrowdStrike.ODSScan",
            outputs_key_field="id",
            outputs=resources,
            readable_output=human_readable,
        )

    return PollResult(response=command_results, continue_to_poll=scan_in_progress, args_for_next_run=args)


def ODS_query_scheduled_scans_request(**query_params) -> dict:
    remove_nulls_from_dictionary(query_params)
    # http_request messes up the params, so they were put directly in the url:
    url_params = "&".join(f"{k}={v}" for k, v in query_params.items())
    return http_request("GET", f"/ods/queries/scheduled-scans/v1?{url_params}")


def ODS_get_scheduled_scans_by_id_request(ids: list[str]) -> dict:
    url_params = "&".join(f"ids={query_id}" for query_id in ids)
    return http_request("GET", f"/ods/entities/scheduled-scans/v1?{url_params}")


def map_scheduled_scan_resource_to_UI(resource: dict) -> dict:
    output = {
        "ID": resource.get("id"),
        "Hosts targeted": len(resource.get("metadata", [])),
        "Description": resource.get("description"),
        "Host groups": resource.get("host_groups"),
        "Start time": resource.get("schedule", {}).get("start_timestamp"),
        "Created by": resource.get("created_by"),
    }
    return output


def ODS_get_scheduled_scan_resources_to_human_readable(resources: list[dict]) -> str:
    human_readable = tableToMarkdown(
        "CrowdStrike Falcon ODS Scheduled Scans",
        [map_scheduled_scan_resource_to_UI(resource) for resource in resources],
        headers=["ID", "Hosts targeted", "Description", "Host groups", "Start time", "Created by"],
    )

    return human_readable


def get_ODS_scheduled_scan_ids(args: dict) -> list[str] | None:
    demisto.debug("Fetching IDs from query api")

    query_filter = build_cs_falcon_filter(
        **{
            "custom_filter": args.get("filter"),
            "initiated_from": args.get("initiated_from"),
            "status": args.get("status"),
            "created_on": args.get("created_on"),
            "created_by": args.get("created_by"),
            "schedule.start_timestamp": args.get("start_timestamp"),
            "deleted": args.get("deleted"),
        }
    )

    raw_response = ODS_query_scheduled_scans_request(
        filter=query_filter,
        offset=args.get("offset"),
        limit=args.get("limit"),
    )

    return raw_response.get("resources")


def cs_falcon_ODS_query_scheduled_scan_command(args: dict) -> CommandResults:
    # call the query api if no ids given
    ids = argToList(args.get("ids")) or get_ODS_scheduled_scan_ids(args)

    if not ids:
        return CommandResults(readable_output="No scheduled scans match the arguments/filter.")

    response = ODS_get_scheduled_scans_by_id_request(ids)
    resources = response.get("resources", [])
    human_readable = ODS_get_scheduled_scan_resources_to_human_readable(resources)

    command_results = CommandResults(
        raw_response=response,
        outputs_prefix="CrowdStrike.ODSScheduledScan",
        outputs_key_field="id",
        outputs=resources,
        readable_output=human_readable,
    )

    return command_results


def ODS_query_scan_hosts_request(**query_params) -> dict:
    remove_nulls_from_dictionary(query_params)
    # http_request messes up the params, so they were put directly in the url:
    url_params = "&".join(f"{k}={v}" for k, v in query_params.items())
    return http_request("GET", f"/ods/queries/scan-hosts/v1?{url_params}")


def ODS_get_scan_hosts_by_id_request(ids: list[str]) -> dict:
    url_params = "&".join(f"ids={query_id}" for query_id in ids)
    return http_request("GET", f"/ods/entities/scan-hosts/v1?{url_params}")


def get_ODS_scan_host_ids(args: dict) -> list[str]:
    query_filter = build_cs_falcon_filter(
        custom_filter=args.get("filter"),
        host_id=args.get("host_ids"),
        scan_id=args.get("scan_ids"),
        status=args.get("status"),
        started_on=args.get("started_on"),
        completed_on=args.get("completed_on"),
    )

    raw_response = ODS_query_scan_hosts_request(
        filter=query_filter,
        offset=args.get("offset"),
        limit=args.get("limit"),
    )

    return raw_response.get("resources", [])


def map_scan_host_resource_to_UI(resource: dict) -> dict:
    output = {
        "ID": resource.get("id"),
        "Scan ID": resource.get("scan_id"),
        "Host ID": resource.get("host_id"),
        "Filecount": resource.get("filecount"),
        "Status": resource.get("status"),
        "Severity": resource.get("severity"),
        "Started on": resource.get("started_on"),
    }
    return output


def ODS_get_scan_hosts_resources_to_human_readable(resources: list[dict]) -> str:
    human_readable = tableToMarkdown(
        "CrowdStrike Falcon ODS Scan Hosts",
        [map_scan_host_resource_to_UI(resource) for resource in resources],
        headers=["ID", "Scan ID", "Host ID", "Filecount", "Status", "Severity", "Started on"],
    )

    return human_readable


def cs_falcon_ods_query_scan_host_command(args: dict) -> CommandResults:
    ids = get_ODS_scan_host_ids(args)

    if not ids:
        return CommandResults(readable_output="No hosts to display.")

    response = ODS_get_scan_hosts_by_id_request(ids)
    resources = response.get("resources", [])
    human_readable = ODS_get_scan_hosts_resources_to_human_readable(resources)

    command_results = CommandResults(
        raw_response=response,
        outputs_prefix="CrowdStrike.ODSScanHost",
        outputs_key_field="id",
        outputs=resources,
        readable_output=human_readable,
    )

    return command_results


def ODS_query_malicious_files_request(**query_params) -> dict:
    remove_nulls_from_dictionary(query_params)
    # http_request messes up the params, so they were put directly in the url:
    url_params = "&".join(f"{k}={v}" for k, v in query_params.items())
    return http_request("GET", f"/ods/queries/malicious-files/v1?{url_params}")


def ODS_get_malicious_files_by_id_request(ids: list[str]) -> dict:
    url_params = "&".join(f"ids={query_id}" for query_id in ids)
    return http_request("GET", f"/ods/entities/malicious-files/v1?{url_params}")


def map_malicious_file_resource_to_UI(resource: dict) -> dict:
    output = {
        "ID": resource.get("id"),
        "Scan id": resource.get("scan_id"),
        "Filename": resource.get("filename"),
        "Hash": resource.get("hash"),
        "Severity": resource.get("severity"),
        "Last updated": resource.get("last_updated"),
    }
    return output


def ODS_get_malicious_files_resources_to_human_readable(resources: list[dict]) -> str:
    human_readable = tableToMarkdown(
        "CrowdStrike Falcon ODS Malicious Files",
        [map_malicious_file_resource_to_UI(resource) for resource in resources],
        headers=["ID", "Scan id", "Filename", "Hash", "Severity", "Last updated"],
    )

    return human_readable


def get_ODS_malicious_files_ids(args: dict) -> list[str] | None:
    demisto.debug("Fetching IDs from query api")

    query_filter = build_cs_falcon_filter(
        custom_filter=args.get("filter"),
        host_id=args.get("host_ids"),
        scan_id=args.get("scan_ids"),
        filepath=args.get("file_paths"),
        filename=args.get("file_names"),
        hash=args.get("hash"),
    )

    raw_response = ODS_query_malicious_files_request(
        filter=query_filter,
        offset=args.get("offset"),
        limit=args.get("limit"),
    )

    return raw_response.get("resources")


def cs_falcon_ODS_query_malicious_files_command(args: dict) -> CommandResults:
    # call the query api if no file_ids given
    ids = argToList(args.get("file_ids")) or get_ODS_malicious_files_ids(args)

    if not ids:
        return CommandResults(readable_output="No malicious files match the arguments/filter.")

    response = ODS_get_malicious_files_by_id_request(ids)
    resources = response.get("resources", [])
    human_readable = ODS_get_malicious_files_resources_to_human_readable(resources)

    command_results = CommandResults(
        raw_response=response,
        outputs_prefix="CrowdStrike.ODSMaliciousFile",
        outputs_key_field="id",
        outputs=resources,
        readable_output=human_readable,
    )

    return command_results


def make_create_scan_request_body(args: dict, is_scheduled: bool) -> dict:
    result = {
        "host_groups": argToList(args.get("host_groups")),
        "file_paths": argToList(args.get("file_paths")),
        "scan_exclusions": argToList(args.get("scan_exclusions")),
        "scan_inclusions": argToList(args.get("scan_inclusions")),
        "initiated_from": args.get("initiated_from"),
        "cpu_priority": CPU_UTILITY_STR_TO_INT_KEY_MAP.get(args.get("cpu_priority")),  # type: ignore[arg-type]
        "description": args.get("description"),
        "quarantine": argToBoolean(args.get("quarantine")) if args.get("quarantine") is not None else None,
        "pause_duration": arg_to_number(args.get("pause_duration")),
        "sensor_ml_level_detection": arg_to_number(args.get("sensor_ml_level_detection")),
        "sensor_ml_level_prevention": arg_to_number(args.get("sensor_ml_level_prevention")),
        "cloud_ml_level_detection": arg_to_number(args.get("cloud_ml_level_detection")),
        "cloud_ml_level_prevention": arg_to_number(args.get("cloud_ml_level_prevention")),
        "cloud_pup_adware_level_detection": arg_to_number(args.get("cloud_pup_adware_level_detection")),
        "cloud_pup_adware_level_prevention": arg_to_number(args.get("cloud_pup_adware_level_prevention")),
        "max_duration": arg_to_number(args.get("max_duration")),
    }

    if is_scheduled:
        result["schedule"] = {
            "interval": SCHEDULE_INTERVAL_STR_TO_INT.get(args["schedule_interval"].lower()),
            "start_timestamp": (
                dateparser.parse(args["schedule_start_timestamp"]) or return_error("Invalid start_timestamp.")
            ).strftime("%Y-%m-%dT%H:%M"),
        }

    else:
        result["hosts"] = argToList(args.get("hosts"))

    return result


def ODS_create_scan_request(args: dict, is_scheduled: bool) -> dict:
    body = make_create_scan_request_body(args, is_scheduled)
    remove_nulls_from_dictionary(body)
    return http_request("POST", f'/ods/entities/{"scheduled-" * is_scheduled}scans/v1', json=body)


def ODS_verify_create_scan_command(args: dict) -> None:
    if not (args.get("hosts") or args.get("host_groups")):
        raise DemistoException("MUST set either hosts OR host_groups.")

    if not (args.get("file_paths") or args.get("scan_inclusions")):
        raise DemistoException("MUST set either file_paths OR scan_inclusions.")


def ods_create_scan(args: dict, is_scheduled: bool) -> dict:
    ODS_verify_create_scan_command(args)

    response = ODS_create_scan_request(args, is_scheduled)
    resource = dict_safe_get(response, ("resources", 0), return_type=dict, raise_return_type=False)

    if not (resource and resource.get("id")):
        raise DemistoException("Unexpected response from CrowdStrike Falcon")

    return resource


def cs_falcon_ods_create_scan_command(args: dict) -> CommandResults:
    resource = ods_create_scan(args, is_scheduled=False)
    scan_id = resource.get("id")

    polling = argToBoolean(args.get("polling", True))

    if not polling:
        human_readable = f"Successfully created scan with ID: {scan_id}"
        return CommandResults(
            raw_response=resource,
            outputs_prefix="CrowdStrike.ODSScan",
            outputs_key_field="id",
            outputs=resource,
            readable_output=human_readable,
        )

    query_scan_args = {
        "ids": scan_id,
        "wait_for_result": True,
        "interval_in_seconds": args.get("interval_in_seconds"),
        "timeout_in_seconds": args.get("timeout_in_seconds"),
    }
    if args.get("member_cid"):
        # Keep the scan's child CID for the scheduled cs-falcon-ods-query-scan runs.
        query_scan_args["member_cid"] = args.get("member_cid")

    return cs_falcon_ODS_query_scans_command(query_scan_args)


def cs_falcon_ods_create_scheduled_scan_command(args: dict) -> CommandResults:
    resource = ods_create_scan(args, is_scheduled=True)

    human_readable = f'Successfully created scheduled scan with ID: {resource.get("id")}'

    command_results = CommandResults(
        raw_response=resource,
        outputs_prefix="CrowdStrike.ODSScheduledScan",
        outputs_key_field="id",
        outputs=resource,
        readable_output=human_readable,
    )

    return command_results


def ODS_delete_scheduled_scans_request(ids: list[str], scan_filter: str | None = None) -> dict:
    ids_params = [f"ids={scan_id}" for scan_id in ids]
    filter_param = [f'filter={scan_filter.replace("+", "%2B")}'] if scan_filter else []
    url_params = "&".join(ids_params + filter_param)
    return http_request("DELETE", f"/ods/entities/scheduled-scans/v1?{url_params}", status_code=500)


def cs_falcon_ods_delete_scheduled_scan_command(args: dict) -> CommandResults:
    ids, scan_filter = argToList(args.get("ids")), args.get("filter")
    response = ODS_delete_scheduled_scans_request(ids, scan_filter)

    if dict_safe_get(response, ["errors", 0, "code"]) == 500:
        raise DemistoException(
            'CS Falcon returned an error.\n'
            'Code: 500\n'
            f'Message: {dict_safe_get(response, ["errors", 0, "message"])}\n'
            'Perhaps there are no scans to delete?'
        )

    human_readable = tableToMarkdown("Deleted Scans:", response.get("resources", []), headers=["Scan ID"])

    command_results = CommandResults(
        raw_response=response,
        readable_output=human_readable,
    )

    return command_results


def list_identity_entities_command(args: dict) -> CommandResults:
    """List identity entities
    Args:
        args: The demisto.args() dict object.
    Returns:
        The command result object.
    """
    client = create_gql_client()
    args_keys_ls = ["sort_key", "sort_order", "max_risk_score_severity", "min_risk_score_severity"]
    ls_args_keys_ls = ["type", "entity_id", "primary_display_name", "secondary_display_name", "email"]
    variables = {}
    for key in args_keys_ls:
        if key in args:
            variables[key] = args.get(key)
    for key in ls_args_keys_ls:
        if key in args:
            variables[key] = args.get(key, "").split(",")
    if "enabled" in args:
        variables["enabled"] = argToBoolean(args.get("enabled"))
    idp_query = gql("""
    query ($sort_key: EntitySortKey, $type: [EntityType!], $sort_order: SortOrder, $entity_id: [UUID!],
           $primary_display_name: [String!], $secondary_display_name: [String!], $max_risk_score_severity: ScoreSeverity,
           $min_risk_score_severity: ScoreSeverity, $enabled: Boolean, $email: [String!], $first: Int, $after: Cursor) {
        entities(types: $type, sortKey: $sort_key, sortOrder: $sort_order, entityIds: $entity_id, enabled: $enabled,
                 primaryDisplayNames: $primary_display_name, secondaryDisplayNames: $secondary_display_name,
                 maxRiskScoreSeverity: $max_risk_score_severity, minRiskScoreSeverity: $min_risk_score_severity,
                 emailAddresses: $email, first: $first, after: $after) {
            pageInfo{
                hasNextPage
                endCursor
            }
            nodes{
                primaryDisplayName
                secondaryDisplayName
                isHuman:hasRole(type: HumanUserAccountRole)
                isProgrammatic:hasRole(type: ProgrammaticUserAccountRole)
                ...
                on
                UserEntity{
                    emailAddresses
                }
                riskScore
                riskScoreSeverity
                riskFactors{
                    type
                    severity
                }
            }
        }
    }
""")
    identity_entities_ls = []
    next_token = args.get("next_token", "")
    limit = arg_to_number(args.get("limit", "50")) or 50
    page = arg_to_number(args.get("page", "0"))
    page_size = arg_to_number(args.get("page_size", "50"))
    res_ls = []
    has_next_page = True
    if page:
        variables["first"] = page_size
        while has_next_page and page:
            if next_token:
                variables["after"] = next_token
            res = client.execute(idp_query, variable_values=variables)
            res_ls.append(res)
            page -= 1
            pageInfo = res.get("entities", {}).get("pageInfo", {})
            has_next_page = pageInfo.get("hasNextPage", False)
            if page == 0:
                identity_entities_ls.extend(res.get("entities", {}).get("nodes", []))
            if has_next_page:
                next_token = pageInfo.get("endCursor", "")
    else:
        while has_next_page and limit > 0:
            variables["first"] = min(1000, limit)
            if next_token:
                variables["after"] = next_token
            res = client.execute(idp_query, variable_values=variables)
            res_ls.append(res)
            pageInfo = res.get("entities", {}).get("pageInfo", {})
            has_next_page = pageInfo.get("hasNextPage", False)
            identity_entities_ls.extend(res.get("entities", {}).get("nodes", []))
            if has_next_page:
                next_token = pageInfo.get("endCursor", "")
            limit -= 1000
    headers = [
        "primaryDisplayName",
        "secondaryDisplayName",
        "isHuman",
        "isProgrammatic",
        "isAdmin",
        "emailAddresses",
        "riskScore",
        "riskScoreSeverity",
        "riskFactors",
    ]

    return CommandResults(
        outputs_prefix="CrowdStrike.IDPEntity",
        outputs=createContext(response_to_context(identity_entities_ls), removeNull=True),
        readable_output=tableToMarkdown(
            "Identity entities", identity_entities_ls, headers=headers, removeNull=True, headerTransform=pascalToSpace
        ),
        raw_response=res_ls,
    )


def create_gql_client(url_suffix="identity-protection/combined/graphql/v1"):
    """
        Creates a gql client to handle the gql requests.
    Args:
        url_suffix: The url suffix for the request.
    Returns:
        The created client.
    """
    url_suffix = url_suffix["url"][1:] if url_suffix.startswith("/") else url_suffix
    kwargs = {
        "url": f"{SERVER}/{url_suffix}",
        "verify": USE_SSL,
        "retries": 10,
        "headers": {"Authorization": f"Bearer {get_token()}", "Accept": "application/json", "Content-Type": "application/json"},
    }
    transport = RequestsHTTPTransport(**kwargs)  # type: ignore[arg-type]
    client = Client(
        transport=transport,
        fetch_schema_from_transport=False,
    )
    return client


def cspm_list_policy_details_request(policy_ids: list[str]) -> dict[str, Any]:
    """Do an API call to retrieve policy details.

    Args:
        policy_ids (list[str]): The policy ids.

    Returns:
        dict[str, Any]: The raw response of the API.
    """
    query_params = "&".join(f"ids={policy_id}" for policy_id in policy_ids)
    # Status codes of 500 and 400 are sometimes returned when the policy IDs given do not exist, therefore we want
    # to catch this case so we can return a proper message to the user
    # Status code of 207 is returned when the API returns data about the policy IDs that were found,
    # and an error for the policy IDs that were not found, in the same response
    return http_request(
        method="GET", url_suffix="/settings/entities/policy-details/v1", params=query_params, status_code=[500, 400, 207]
    )


def cs_falcon_cspm_list_policy_details_command(args: dict[str, Any]) -> CommandResults:
    """Command to list policy details.

    Args:
        args (dict[str, Any]): The arguments of the command

    Raises:
        DemistoException: If a status code of 500 is returned.

    Returns:
        CommandResults: The command results object.
    """
    policy_ids = argToList(args.get("policy_ids"))
    raw_response = cspm_list_policy_details_request(policy_ids=policy_ids)
    # The API returns errors in the form of a list, under the key 'errors'
    if errors := raw_response.get("errors", []):
        if errors[0].get("code", "") == 500:
            raise DemistoException(
                'CS Falcon CSPM returned an error.\n'
                'Code: 500\n'
                f'Message: {dict_safe_get(raw_response, ["errors", 0, "message"])}\n'
                'Perhaps the policy IDs are invalid?'
            )
        for error in errors:
            if error.get("code") == 400:
                return_warning(
                    f'CS Falcon CSPM returned an error.\nCode:  {error.get("code")}\nMessage: {error.get("message")}\n'
                )

    if resources := raw_response.get("resources", []):
        human_readable = tableToMarkdown(
            "CSPM Policy Details:",
            resources,
            headers=[
                "ID",
                "description",
                "policy_statement",
                "policy_remediation",
                "cloud_service_subtype",
                "cloud_platform_type",
                "cloud_service_type",
                "default_severity",
                "policy_type",
                "tactic",
                "technique",
            ],
            headerTransform=string_to_table_header,
        )
        return CommandResults(
            readable_output=human_readable,
            outputs=resources,
            outputs_key_field="ID",
            outputs_prefix="CrowdStrike.CSPMPolicy",
            raw_response=raw_response,
        )
    return CommandResults(readable_output="No policy details were found for the given policy IDs.")


def cspm_list_service_policy_settings_request(policy_id: str, cloud_platform: str, service: str) -> dict[str, Any]:
    """Do an API call to retrieve the policy settings.

    Args:
        policy_id (str): The policy ID.
        cloud_platform (str): The cloud platform to filter by.
        service (str): The service type to filter by.

    Returns:
        dict[str, Any]: The raw response of the API.
    """
    query_params: dict[str, Any] = assign_params(service=service)
    if policy_id:
        query_params["policy-id"] = policy_id
    if cloud_platform:
        query_params["cloud-platform"] = cloud_platform
    return http_request(method="GET", url_suffix="/settings/entities/policy/v1", params=query_params, status_code=[207])


def cs_falcon_cspm_list_service_policy_settings_command(args: dict[str, Any]) -> CommandResults:
    """Command to list service policy settings.

    Args:
        args (dict[str, Any]): The arguments of the command.

    Returns:
        CommandResults: The command results object.
    """
    policy_id = args.get("policy_id", "")
    cloud_platform = args.get("cloud_platform", "")
    service = args.get("service", "")
    limit = arg_to_number(args.get("limit")) or 50

    raw_response = cspm_list_service_policy_settings_request(policy_id=policy_id, cloud_platform=cloud_platform, service=service)
    if resources := raw_response.get("resources", []):
        # The API does not support pagination, therefore we have to do it manually
        paginated_resources = resources[:limit]
        human_readable = tableToMarkdown(
            "CSPM Policy Settings:",
            paginated_resources,
            headers=[
                "policy_id",
                "is_remediable",
                "remediation_summary",
                "name",
                "policy_type",
                "cloud_service_subtype",
                "cloud_service",
                "default_severity",
            ],
            headerTransform=string_to_table_header,
        )
        return CommandResults(
            readable_output=human_readable,
            outputs=paginated_resources,
            outputs_key_field="policy_id",
            outputs_prefix="CrowdStrike.CSPMPolicySetting",
            raw_response=raw_response,
        )
    return CommandResults(readable_output="No policy settings were found for the given arguments.")


def cspm_update_policy_settings_request(
    account_id: str, enabled: bool, policy_id: int, regions: list[str], severity: str, tag_excluded: bool | None
) -> dict[str, Any]:
    """Do an API call to update the policy settings.

    Args:
        account_id (str): The account ID.
        enabled (bool): Whether to enable the policy or not.
        policy_id (int): The policy ID.
        regions (list[str]): The regions of the policy.
        severity (str): The severity of the policy.
        tag_excluded (bool | None): Whether to exclude tag or not.

    Returns:
        dict[str, Any]: The raw response of the API.
    """
    # https://assets.falcon.crowdstrike.com/support/api/swagger.html#/cspm-registration/UpdateCSPMPolicySettings
    # You have to be logged into https://falcon.crowdstrike.com/
    resources_body: dict[str, Any] = {
        "resources": [
            assign_params(
                account_id=account_id,
                enabled=enabled,
                policy_id=policy_id,
                regions=regions,
                severity=severity,
                tag_excluded=tag_excluded,
            )
        ]
    }
    return http_request(method="PATCH", url_suffix="/settings/entities/policy/v1", json=resources_body, status_code=500)


def cs_falcon_cspm_update_policy_settings_command(args: dict[str, Any]) -> CommandResults:
    """Command to update policy settings.

    Args:
        args (dict[str, Any]): The arguments of the command.

    Raises:
        DemistoException: If the policy ID is not an integer.
        DemistoException: If a status code 500 is returned.

    Returns:
        CommandResults: The command results object.
    """
    account_id = args.get("account_id", "")
    enabled = argToBoolean(args.get("enabled", "true"))
    policy_id = arg_to_number(args.get("policy_id"))
    if policy_id is None:
        raise DemistoException("policy_id must be an integer")
    regions = argToList(args.get("regions", []))
    severity = args.get("severity", "")
    tag_excluded = args.get("tag_excluded")
    tag_excluded = argToBoolean(tag_excluded) if tag_excluded else tag_excluded
    raw_response = cspm_update_policy_settings_request(
        account_id=account_id, enabled=enabled, policy_id=policy_id, regions=regions, severity=severity, tag_excluded=tag_excluded
    )
    if (errors := raw_response.get("errors", [])) and errors[0].get("code", "") == 500:
        raise DemistoException(
            'CS Falcon CSPM returned an error.\n'
            'Code: 500\n'
            f'Message: {dict_safe_get(raw_response, ["errors", 0, "message"])}\n'
            'Perhaps the policy ID or account ID are invalid?'
        )
    return CommandResults(readable_output=f"Policy {policy_id} was updated successfully")


def resolve_detections_prepare_body_request(ids: list[str], action_params_values: dict[str, Any]) -> dict[str, Any]:
    """Create the body of the request to resolve detections.

    Args:
        ids (list[str]): The IDs of the detections.
        action_params_values (dict[str, Any]): A dictionary that holds key-value pairs corresponding
        to the action_parameters object of the API request.

    Returns:
        dict[str, Any]: The body of the request.
    """
    # Values need to be in the form {'name': name_of_key, 'value': value_of_key}, as can be seen here
    # https://assets.falcon.crowdstrike.com/support/api/swagger.html#/Alerts/PatchEntitiesAlertsV2

    # Implemented the same as:
    # https://github.com/CrowdStrike/falconpy/blob/main/src/falconpy/_payload/_alerts.py#L40
    action_params = []
    for key, value in action_params_values.items():
        if value:
            param = {"name": key, "value": value}
            action_params.append(param)
    ids_request_key = "composite_ids"
    return {"action_parameters": action_params, ids_request_key: ids}


def resolve_detections_request(ids: list[str], **kwargs) -> dict[str, Any]:
    """Do an API call to resolve detections.

    Args:
        ids (list[str]): The IDs of the detections.

    Returns:
        dict[str, Any]: The raw response of the API.
    """
    url_suffix = "/alerts/entities/alerts/v3"
    body_payload = resolve_detections_prepare_body_request(ids=ids, action_params_values=kwargs)
    demisto.debug(f"In resolve_detections: {url_suffix=}, {body_payload=} ")
    return http_request(method="PATCH", url_suffix=url_suffix, json=body_payload)


def cs_falcon_resolve_identity_detection(args: dict[str, Any]) -> CommandResults:
    """Command to resolve identity detections.

    Args:
        args (dict[str, Any]): The arguments of the command.

    Returns:
        CommandResults: The command results object.
    """
    return handle_resolve_detections(args, "IDP Detection(s) {} were successfully updated")


def cs_falcon_resolve_mobile_detection(args: dict[str, Any]) -> CommandResults:
    """Command to resolve mobile detections.

    Args:
        args (dict[str, Any]): The arguments of the command.

    Returns:
        CommandResults: The command results object.
    """
    return handle_resolve_detections(args, "Mobile Detection(s) {} were successfully updated")


def handle_resolve_detections(args: dict[str, Any], hr_template: str) -> CommandResults:
    """Handle the mobile & identity detections resolve commands.

    Args:
        args (dict[str, Any]): The arguments of the command.

    Returns:
        CommandResults: The command results object.
    """
    ids = argToList(args.get("ids", "")) or []
    update_status = args.get("update_status", "")
    assign_to_name = args.get("assign_to_name", "")
    assign_to_uuid = args.get("assign_to_uuid", "")
    assign_to_user_id = args.get("assign_to_user_id", "")

    # This argument is sent to the API in the form of a string, having the values 'true' or 'false'
    unassign = args.get("unassign", "")

    append_comment = args.get("append_comment", "")
    add_tag = args.get("add_tag", "")
    remove_tag = args.get("remove_tag", "")

    # This argument is sent to the API in the form of a string, having the values 'true' or 'false'
    show_in_ui = args.get("show_in_ui", "")
    # We pass the arguments in the form of **kwargs, since we also need the arguments' names for the API,
    # and it easier to achieve that using **kwargs

    if sum(map(bool, [assign_to_uuid, assign_to_name, assign_to_user_id])) > 1:
        raise ValueError("Only one of the arguments assign_to_uuid, assign_to_name, assign_to_user_id should be provided.")

    resolve_detections_request(
        ids=ids,
        update_status=update_status,
        assign_to_name=assign_to_name,
        assign_to_uuid=assign_to_uuid,
        assign_to_user_id=assign_to_user_id,
        unassign=unassign,
        append_comment=append_comment,
        add_tag=add_tag,
        remove_tag=remove_tag,
        show_in_ui=show_in_ui,
    )
    return CommandResults(readable_output=hr_template.format(", ".join(ids)))


def cs_falcon_list_users_command(args: dict[str, Any]) -> CommandResults:
    users_ids = argToList(args.get("id"))
    offset = arg_to_number(args.get("offset")) or 0
    limit = arg_to_number(args.get("limit")) or 50
    query_filter = args.get("filter")

    if not users_ids:
        users_api_response = get_users(offset=offset, limit=limit, query_filter=query_filter)
        users_ids = users_api_response.get("resources", [])

        if not users_ids:
            return CommandResults(readable_output="No matching results found.")

    users_data_api_response = get_users_data(user_ids=users_ids)
    users_data = users_data_api_response.get("resources", [])

    def table_headers_transformer(header: str) -> str:
        mapping = {
            "uuid": "UUID",
            "first_name": "First Name",
            "last_name": "Last Name",
            "uid": "E-Mail (UID)",
            "last_login_at": "Last Login",
        }

        return mapping.get(header, header)

    return CommandResults(
        outputs_prefix="CrowdStrike.Users",
        outputs_key_field="uuid",
        outputs=users_data,
        readable_output=tableToMarkdown(
            name="CrowdStrike Users",
            t=users_data,
            headers=["uuid", "first_name", "last_name", "uid", "last_login_at"],
            headerTransform=table_headers_transformer,
            sort_headers=False,
        ),
        raw_response=users_data_api_response,
    )


def get_ioarules_command(args: dict) -> CommandResults:
    rule_ids = argToList(args["rule_ids"])
    ioarules_response_data = get_ioarules(rule_ids)

    ioarules = ioarules_response_data.get("resources", [])

    return CommandResults(
        outputs_prefix="CrowdStrike.IOARules",
        outputs_key_field="instance_id",
        outputs=ioarules,
        readable_output=tableToMarkdown(
            name="CrowdStrike IOA Rules",
            t=ioarules,
            headers=["instance_id", "description", "enabled", "name", "pattern_id"],
            headerTransform=string_to_table_header,
            removeNull=True,
            sort_headers=False,
        ),
        raw_response=ioarules_response_data,
    )


def list_workflow_definitions_command(args: dict[str, Any]) -> CommandResults:
    """
    Lists workflow definitions from CrowdStrike Falcon.
    Builds an FQL filter from convenience arguments and calls the API.
    """
    if raw_filter := args.get("filter"):
        # If explicit filter is provided, use it exclusively (ignore convenience args)
        filter_query = raw_filter
    else:
        # Build FQL filter from convenience arguments
        filter_parts: list[str] = []
        if definition_id := args.get("definition_id"):
            filter_parts.append(f"id:'{definition_id}'")
        if activity_id := args.get("activity_id"):
            filter_parts.append(f"activity_id:'{activity_id}'")
        if name := args.get("name"):
            filter_parts.append(f"name:~'{name}'")
        if description := args.get("description"):
            filter_parts.append(f"description:~'{description}'")
        filter_query = "+".join(filter_parts)
    demisto.debug(f"[Workflow] list_workflow_definitions_command: built {filter_query=}")
    offset = args.get("offset", "0")
    limit = arg_to_number(args.get("limit", 50)) or 50
    sort = args.get("sort", "")

    response = list_workflow_definitions(filter_query=filter_query, offset=offset, limit=limit, sort=sort)
    definitions = response.get("resources", [])
    demisto.debug(f"[Workflow] list_workflow_definitions_command: found {len(definitions)} definitions")

    # Build human-readable table
    hr_data = []
    for definition in definitions:
        trigger = definition.get("trigger", {})
        hr_data.append(
            {
                "Definition ID": definition.get("id"),
                "Name": definition.get("name"),
                "Description": definition.get("description"),
                "Trigger Event": trigger.get("event"),
                "Trigger Name": trigger.get("name"),
                "Trigger Schedule": trigger.get("schedule"),
                "Trigger Type": trigger.get("type"),
            }
        )

    readable_output = tableToMarkdown(
        name="Workflow Definitions",
        t=hr_data,
        headers=["Definition ID", "Name", "Description", "Trigger Event", "Trigger Name", "Trigger Schedule", "Trigger Type"],
        removeNull=True,
    )

    return CommandResults(
        outputs_prefix="CrowdStrike.WorkflowDefinition",
        outputs_key_field="id",
        outputs=definitions,
        readable_output=readable_output,
        raw_response=response,
    )


def workflow_execute_command(args: dict[str, Any]) -> CommandResults:
    """
    Executes an on-demand workflow in CrowdStrike Falcon.
    Either definition_id or name must be provided.
    """
    definition_id = argToList(args.get("definition_id"))
    name = args.get("name")

    if not definition_id and not name:
        raise DemistoException("Either 'definition_id' or 'name' must be provided.")

    execution_cid = argToList(args.get("execution_cid"))
    key = args.get("key")
    source_event_url = args.get("source_event_url")
    # body is mendatory in the http request - if not provided, we set to empty dict
    body = args.get("body", "{}")

    response = execute_workflow(
        definition_id=definition_id or None,
        name=name,
        execution_cid=execution_cid or None,
        key=key,
        source_event_url=source_event_url,
        body=body,
    )

    resources = response.get("resources", [])
    demisto.debug(f"[Workflow] workflow_execute_command: got {len(resources)} resources")

    # Build human-readable output
    # The API returns resources as a list of execution ID strings, not dicts.
    hr_data = [{"Execution ID": resource} for resource in resources]

    readable_output = tableToMarkdown(
        name="Workflow Execution",
        t=hr_data,
        headers=["Execution ID"],
        removeNull=True,
    )

    return CommandResults(
        outputs_prefix="CrowdStrike.Workflow",
        outputs=resources,
        readable_output=readable_output,
        raw_response=response,
    )


def list_workflow_executions_command(args: dict[str, Any]) -> CommandResults:
    """
    Lists workflow executions from CrowdStrike Falcon.
    Builds an FQL filter from convenience arguments and calls the API.
    """
    if raw_filter := args.get("filter"):
        # If explicit filter is provided, use it exclusively (ignore convenience args)
        filter_query = raw_filter
    else:
        # Build FQL filter from convenience arguments
        filter_parts: list[str] = []
        if definition_id := args.get("definition_id"):
            filter_parts.append(f"definition_id:'{definition_id}'")
        if definition_name := args.get("definition_name"):
            filter_parts.append(f"definition_name:~'{definition_name}'")
        if execution_id := args.get("execution_id"):
            filter_parts.append(f"id:'{execution_id}'")
        filter_query = "+".join(filter_parts)
    demisto.debug(f"[Workflow] list_workflow_executions_command: built {filter_query=}")
    offset = args.get("offset", "0")
    limit = arg_to_number(args.get("limit", 50)) or 50
    sort = args.get("sort", "")

    response = list_workflow_executions(filter_query=filter_query, offset=offset, limit=limit, sort=sort)
    executions = response.get("resources", [])
    demisto.debug(f"[Workflow] list_workflow_executions_command: found {len(executions)} executions")

    # Build human-readable table from activities
    hr_data = []
    for execution in executions:
        execution_id_val = execution.get("execution_id", execution.get("id"))
        activities = execution.get("activities", [])
        if activities:
            for activity in activities:
                hr_data.append(
                    {
                        "Execution ID": execution_id_val,
                        "Activity Node ID": activity.get("node_id"),
                        "Activity Start Timestamp": activity.get("start_timestamp"),
                        "Activity End Timestamp": activity.get("end_timestamp"),
                        "Activity Status": activity.get("status"),
                        "Activity Name": activity.get("name"),
                        "Activity Type": activity.get("type"),
                    }
                )
        else:
            hr_data.append({"Execution ID": execution_id_val})

    readable_output = tableToMarkdown(
        name="Workflow Executions",
        t=hr_data,
        headers=[
            "Execution ID",
            "Activity Node ID",
            "Activity Start Timestamp",
            "Activity End Timestamp",
            "Activity Status",
            "Activity Name",
            "Activity Type",
        ],
        removeNull=True,
    )

    return CommandResults(
        outputs_prefix="CrowdStrike.Workflows.Execution",
        outputs_key_field="execution_id",
        outputs=executions,
        readable_output=readable_output,
        raw_response=response,
    )


def list_workflow_execution_results_command(args: dict[str, Any]) -> CommandResults:
    """
    Gets detailed results for specific workflow executions.
    """
    ids = argToList(args.get("ids"))

    response = get_workflow_execution_results(ids=ids)
    results = response.get("resources", [])
    demisto.debug(f"[Workflow] list_workflow_execution_results_command: got {len(results)} results")

    # Build human-readable table from nested activities
    hr_data = []
    for result in results:
        execution_id = result.get("execution_id")
        activities = result.get("activities", [])
        for activity in activities:
            hr_data.append(
                {
                    "Execution ID": execution_id,
                    "Activity Node ID": activity.get("node_id"),
                    "Activity Start Timestamp": activity.get("start_timestamp"),
                    "Activity End Timestamp": activity.get("end_timestamp"),
                    "Activity Status": activity.get("status"),
                    "Activity ID": activity.get("id"),
                    "Activity Name": activity.get("name"),
                    "Activity Type": activity.get("type"),
                }
            )

    readable_output = tableToMarkdown(
        name="Workflow Execution Results",
        t=hr_data,
        headers=[
            "Execution ID",
            "Activity Node ID",
            "Activity Start Timestamp",
            "Activity End Timestamp",
            "Activity Status",
            "Activity ID",
            "Activity Name",
            "Activity Type",
        ],
        removeNull=True,
    )

    # Append errors if any (e.g., some IDs not found)
    errors = response.get("errors", [])
    if errors:
        error_lines = ["\n**Errors:**"]
        for error in errors:
            error_code = error.get("code", "Unknown")
            error_message = error.get("message", "Unknown error")
            error_lines.append(f"- Code: {error_code}, Message: {error_message}")
        readable_output += "\n".join(error_lines)

    return CommandResults(
        outputs_prefix="CrowdStrike.Workflows.ExecutionResult",
        outputs_key_field="execution_id",
        outputs=results,
        readable_output=readable_output,
        raw_response=response,
    )


def workflow_execution_action_command(args: dict[str, Any]) -> CommandResults:
    """
    Performs an action (cancel or resume) on one or more workflow executions.
    Handles partial success where some IDs are affected and others return errors.
    """
    ids = argToList(args.get("ids"))
    action_name = args.get("action_name", "")

    if action_name not in ("cancel", "resume"):
        raise DemistoException(f"Invalid action_name '{action_name}'. Must be 'cancel' or 'resume'.")

    response = perform_workflow_execution_action(ids=ids, action_name=action_name)

    action_past_tense = "cancelled" if action_name == "cancel" else "resumed"

    # Extract resources_affected from meta.writes
    resources_affected = response.get("meta", {}).get("writes", {}).get("resources_affected", 0)

    # Extract errors if any
    errors = response.get("errors", [])

    # Calculate succeeded IDs
    error_ids = {error.get("id") for error in errors if error.get("id")}
    succeeded_ids = [id_ for id_ in ids if id_ not in error_ids]

    # Build readable output
    hr_parts: list[str] = []
    if succeeded_ids:
        hr_parts.append(f"{len(succeeded_ids)} workflow execution(s) {action_past_tense}: {', '.join(succeeded_ids)}")
    else:
        hr_parts.append(f"0 workflow execution(s) {action_past_tense}.")

    if errors:
        hr_parts.append("\n**Errors:**")
        for error in errors:
            error_id = error.get("id", "Unknown")
            error_code = error.get("code", "Unknown")
            error_message = error.get("message", "Unknown error")
            hr_parts.append(f"- ID: {error_id} — Code: {error_code}, Message: {error_message}")

    readable_output = "\n".join(hr_parts)

    demisto.debug(
        f"[Workflow] workflow_execution_action_command: {action_name} completed, "
        f"{resources_affected} affected, {len(errors)} errors for {len(ids)} ids"
    )

    return CommandResults(
        readable_output=readable_output,
        raw_response=response,
    )


def get_args_without_member_cid(args: dict) -> dict:
    """
    Returns the command arguments without member_cid, for commands whose function takes the arguments as keyword
    arguments. member_cid is only used to pick the token, which get_token() reads from demisto.args() directly.

    :param args: The command arguments.

    :rtype: ``dict``
    :return: A copy of the arguments without member_cid.
    """
    return {key: value for key, value in args.items() if key != "member_cid"}


def main():  # pragma: no cover
    command = demisto.command()
    args = demisto.args()
    demisto.debug(f"Command being called is {command}")

    try:
        if command == "test-module":
            result = module_test()
            return_results(result)
        elif command == "fetch-incidents":
            last_run, incidents = fetch_items(command=command)
            demisto.incidents(incidents)
        elif command == "fetch-events":
            last_run, events = fetch_items(command=command)
            send_events_to_xsiam(events, vendor=VENDOR, product=PRODUCT)
            demisto.setLastRun(last_run)
        # Mirroring commands
        elif command == "get-remote-data":
            disable_for_xsiam()
            return_results(get_remote_data_command(args))
        elif command == "get-modified-remote-data":
            disable_for_xsiam()
            return_results(get_modified_remote_data_command(args))
        elif command == "update-remote-system":
            disable_for_xsiam()
            return_results(update_remote_system_command(args))
        elif command == "get-mapping-fields":
            disable_for_xsiam()
            return_results(get_mapping_fields_command())
        # ------- End Mirroring commands ----------

        elif command in ("cs-device-ran-on", "cs-falcon-device-ran-on"):
            return_results(get_indicator_device_id())
        elif demisto.command() == "cs-falcon-search-device":
            return_results(search_device_command())
        elif command == "cs-falcon-get-behavior":
            demisto.results(get_behavior_command())
        elif command == "cs-falcon-search-detection":
            return_results(search_detections_command())
        elif command == "cs-falcon-resolve-detection":
            demisto.results(resolve_detection_command())
        elif command == "cs-falcon-contain-host":
            demisto.results(contain_host_command())
        elif command == "cs-falcon-lift-host-containment":
            demisto.results(lift_host_containment_command())
        elif command == "cs-falcon-run-command":
            demisto.results(run_command())
        elif command == "cs-falcon-upload-script":
            demisto.results(upload_script_command())
        elif command == "cs-falcon-get-script":
            demisto.results(get_script_command())
        elif command == "cs-falcon-delete-script":
            demisto.results(delete_script_command())
        elif command == "cs-falcon-list-scripts":
            demisto.results(list_scripts_command())
        elif command == "cs-falcon-upload-file":
            demisto.results(upload_file_command())
        elif command == "cs-falcon-delete-file":
            demisto.results(delete_file_command())
        elif command == "cs-falcon-get-file":
            demisto.results(get_file_command())
        elif command == "cs-falcon-list-files":
            demisto.results(list_files_command())
        elif command == "cs-falcon-run-script":
            demisto.results(run_script_command())
        elif command == "cs-falcon-run-get-command":
            demisto.results(run_get_command())
        elif command == "cs-falcon-status-get-command":
            demisto.results(status_get_command(args))
        elif command == "cs-falcon-status-command":
            demisto.results(status_command())
        elif command == "cs-falcon-get-extracted-file":
            demisto.results(get_extracted_file_command(args))
        elif command == "cs-falcon-list-host-files":
            demisto.results(list_host_files_command())
        elif command == "cs-falcon-refresh-session":
            demisto.results(refresh_session_command())
        elif command == "cs-falcon-list-detection-summaries":
            return_results(list_detection_summaries_command())
        elif command == "cs-falcon-list-case-summaries":
            return_results(list_case_summaries_command())
        elif command == "cs-falcon-get-evidence-for-case":
            return_results(get_evidence_for_case_command(args))
        elif command == "cs-falcon-search-iocs":
            return_results(search_iocs_command(**get_args_without_member_cid(args)))
        elif command == "cs-falcon-get-ioc":
            return_results(get_ioc_command(ioc_type=args.get("type"), value=args.get("value")))
        elif command == "cs-falcon-upload-ioc":
            return_results(upload_ioc_command(**get_args_without_member_cid(args)))
        elif command == "cs-falcon-update-ioc":
            return_results(update_ioc_command(**get_args_without_member_cid(args)))
        elif command == "cs-falcon-delete-ioc":
            return_results(delete_ioc_command(ioc_type=args.get("type"), value=args.get("value")))
        elif command == "cs-falcon-search-custom-iocs":
            return_results(search_custom_iocs_command(**get_args_without_member_cid(args)))
        elif command == "cs-falcon-get-custom-ioc":
            return_results(get_custom_ioc_command(ioc_type=args.get("type"), value=args.get("value"), ioc_id=args.get("ioc_id")))
        elif command == "cs-falcon-upload-custom-ioc":
            return_results(upload_custom_ioc_command(**get_args_without_member_cid(args)))
        elif command == "cs-falcon-update-custom-ioc":
            return_results(update_custom_ioc_command(**get_args_without_member_cid(args)))
        elif command == "cs-falcon-delete-custom-ioc":
            return_results(delete_custom_ioc_command(ioc_id=args.get("ioc_id")))
        elif command == "cs-falcon-device-count-ioc":
            return_results(get_ioc_device_count_command(ioc_type=args.get("type"), value=args.get("value")))
        elif command == "cs-falcon-process-details":
            return_results(get_process_details_command(**get_args_without_member_cid(args)))
        elif command == "cs-falcon-processes-ran-on":
            return_results(
                get_proccesses_ran_on_command(ioc_type=args.get("type"), value=args.get("value"), device_id=args.get("device_id"))
            )
        elif command == "endpoint":
            return_results(get_endpoint_command())
        elif command == "cs-falcon-create-host-group":
            return_results(create_host_group_command(**get_args_without_member_cid(args)))
        elif command == "cs-falcon-update-host-group":
            return_results(update_host_group_command(**get_args_without_member_cid(args)))
        elif command == "cs-falcon-list-host-groups":
            return_results(list_host_groups_command(**get_args_without_member_cid(args)))
        elif command == "cs-falcon-delete-host-groups":
            return_results(delete_host_groups_command(host_group_ids=argToList(args.get("host_group_id"))))
        elif command == "cs-falcon-list-host-group-members":
            return_results(list_host_group_members_command(**get_args_without_member_cid(args)))
        elif command == "cs-falcon-add-host-group-members":
            return_results(
                add_host_group_members_command(host_group_id=args.get("host_group_id"), host_ids=argToList(args.get("host_ids")))
            )
        elif command == "cs-falcon-remove-host-group-members":
            return_results(
                remove_host_group_members_command(
                    host_group_id=args.get("host_group_id"), host_ids=argToList(args.get("host_ids"))
                )
            )
        elif command == "cs-falcon-batch-upload-custom-ioc":
            return_results(upload_batch_custom_ioc_command(**get_args_without_member_cid(args)))

        elif command == "cs-falcon-rtr-kill-process":
            return_results(rtr_kill_process_command(args))

        elif command == "cs-falcon-rtr-remove-file":
            return_results(rtr_remove_file_command(args))

        elif command == "cs-falcon-rtr-list-processes":
            host_id = args.get("host_id")
            offline = argToBoolean(args.get("queue_offline", False))
            timeout = arg_to_number(args.get("timeout"))
            return_results(
                rtr_general_command_on_hosts(
                    [host_id], "ps", "ps", execute_run_batch_write_cmd_with_timer, True, offline, timeout=timeout
                )
            )

        elif command == "cs-falcon-rtr-list-network-stats":
            host_id = args.get("host_id")

            offline = argToBoolean(args.get("queue_offline", False))
            timeout = arg_to_number(args.get("timeout"))
            return_results(
                rtr_general_command_on_hosts(
                    [host_id], "netstat", "netstat", execute_run_batch_write_cmd_with_timer, True, offline, timeout=timeout
                )
            )

        elif command == "cs-falcon-rtr-read-registry":
            return_results(rtr_read_registry_keys_command(args))

        elif command == "cs-falcon-rtr-list-scheduled-tasks":
            full_command = f"runscript -Raw=```schtasks /query /fo LIST /v```"  # noqa: F541
            host_ids = argToList(args.get("host_ids"))
            offline = argToBoolean(args.get("queue_offline", False))
            timeout = arg_to_number(args.get("timeout"))
            return_results(
                rtr_general_command_on_hosts(
                    host_ids, "runscript", full_command, execute_run_batch_admin_cmd_with_timer, offline, timeout=timeout
                )
            )
        elif command == "cs-falcon-rtr-retrieve-file":
            return_results(rtr_polling_retrieve_file_command(args))
        elif command == "cs-falcon-spotlight-search-vulnerability":
            return_results(cs_falcon_spotlight_search_vulnerability_command(args))
        elif command == "cs-falcon-spotlight-list-host-by-vulnerability":
            return_results(cs_falcon_spotlight_list_host_by_vulnerability_command(args))
        elif command == "cve":
            return_results(get_cve_command(args))
        elif command == "cs-falcon-create-ml-exclusion":
            return_results(create_ml_exclusion_command(args))
        elif command == "cs-falcon-update-ml-exclusion":
            return_results(update_ml_exclusion_command(args))
        elif command == "cs-falcon-delete-ml-exclusion":
            return_results(delete_ml_exclusion_command(args))
        elif command == "cs-falcon-search-ml-exclusion":
            return_results(search_ml_exclusion_command(args))
        elif command == "cs-falcon-create-ioa-exclusion":
            return_results(create_ioa_exclusion_command(args))
        elif command == "cs-falcon-update-ioa-exclusion":
            return_results(update_ioa_exclusion_command(args))
        elif command == "cs-falcon-delete-ioa-exclusion":
            return_results(delete_ioa_exclusion_command(args))
        elif command == "cs-falcon-search-ioa-exclusion":
            return_results(search_ioa_exclusion_command(args))
        elif command == "cs-falcon-list-quarantined-file":
            return_results(list_quarantined_file_command(args))
        elif command == "cs-falcon-apply-quarantine-file-action":
            return_results(apply_quarantine_file_action_command(args))
        elif command == "cs-falcon-ods-query-scan":
            return_results(cs_falcon_ODS_query_scans_command(args))
        elif command == "cs-falcon-ods-query-scheduled-scan":
            return_results(cs_falcon_ODS_query_scheduled_scan_command(args))
        elif command == "cs-falcon-ods-query-scan-host":
            return_results(cs_falcon_ods_query_scan_host_command(args))
        elif command == "cs-falcon-ods-query-malicious-files":
            return_results(cs_falcon_ODS_query_malicious_files_command(args))
        elif command == "cs-falcon-ods-create-scan":
            return_results(cs_falcon_ods_create_scan_command(args))
        elif command == "cs-falcon-ods-create-scheduled-scan":
            return_results(cs_falcon_ods_create_scheduled_scan_command(args))
        elif command == "cs-falcon-ods-delete-scheduled-scan":
            return_results(cs_falcon_ods_delete_scheduled_scan_command(args))
        elif command == "cs-falcon-list-identity-entities":
            return_results(list_identity_entities_command(args))
        # New commands
        elif command == "cs-falcon-cspm-list-policy-details":
            return_results(cs_falcon_cspm_list_policy_details_command(args=args))
        elif command == "cs-falcon-cspm-list-service-policy-settings":
            return_results(cs_falcon_cspm_list_service_policy_settings_command(args=args))
        elif command == "cs-falcon-cspm-update-policy_settings":
            return_results(cs_falcon_cspm_update_policy_settings_command(args=args))
        elif command == "cs-falcon-resolve-identity-detection":
            return_results(cs_falcon_resolve_identity_detection(args=args))
        elif command == "cs-falcon-resolve-mobile-detection":
            return_results(cs_falcon_resolve_mobile_detection(args=args))
        elif command == "cs-falcon-list-users":
            return_results(cs_falcon_list_users_command(args=args))
        elif command == "cs-falcon-get-ioarules":
            return_results(get_ioarules_command(args=args))
        elif command == "fetch-assets":
            fetch_assets_command()
        elif command == "long-running-execution":
            long_running_spotlight_execution()
        elif command == "cs-falcon-list-cnapp-alerts":
            return_results(list_cnapp_alerts_command(args=args))
        elif command == "cs-falcon-add-case-tag":
            return_results(add_case_tags_command(args))
        elif command == "cs-falcon-delete-case-tag":
            return_results(delete_case_tags_command(args))
        elif command == "cs-falcon-resolve-case":
            return_results(resolve_case_command(args))
        elif command == "cs-falcon-search-ngsiem-events":
            return_results(cs_falcon_search_ngsiem_events_command(args))
        elif command == "cs-falcon-list-workflow-definitions":
            return_results(list_workflow_definitions_command(args))
        elif command == "cs-falcon-workflow-execute":
            return_results(workflow_execute_command(args))
        elif command == "cs-falcon-list-workflow-executions":
            return_results(list_workflow_executions_command(args))
        elif command == "cs-falcon-list-workflow-execution-results":
            return_results(list_workflow_execution_results_command(args))
        elif command == "cs-falcon-workflow-execution-action":
            return_results(workflow_execution_action_command(args))
        else:
            raise NotImplementedError(f"CrowdStrike Falcon error: command {command} is not implemented")
    except Exception as e:
        return_error(f"Failed to execute {command!r} command.\nError:\n{e!s}")


if __name__ in ("__main__", "builtin", "builtins"):
    main()
