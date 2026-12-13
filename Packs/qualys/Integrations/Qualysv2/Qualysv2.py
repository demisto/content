import copy
import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
from collections.abc import Callable, Iterable, Iterator
from typing import Any
import csv
import io
import requests
from xml.etree import ElementTree

from urllib3 import disable_warnings
from urllib3.exceptions import ProtocolError, ReadTimeoutError

disable_warnings()  # pylint: disable=no-member

""" CONSTANTS """

VENDOR = "qualys"
PRODUCT = "qualys"
BEGIN_RESPONSE_LOGS_CSV = "----BEGIN_RESPONSE_BODY_CSV"
END_RESPONSE_LOGS_CSV = "----END_RESPONSE_BODY_CSV"
BEGIN_RESPONSE_FOOTER_CSV = "----BEGIN_RESPONSE_FOOTER_CSV"
END_RESPONSE_FOOTER_CSV = "----END_RESPONSE_FOOTER_CSV"
WARNING = "WARNING"
ACTIVITY_LOGS_NEWEST_EVENT_DATETIME = "activity_logs_newest_event_datetime"
ACTIVITY_LOGS_NEXT_PAGE = "activity_logs_next_page"
ACTIVITY_LOGS_SINCE_DATETIME_PREV_RUN = "activity_logs_since_datetime_prev_run"
HOST_DETECTIONS_NEWEST_EVENT_DATETIME = "host_detections_newest_event_datetime"
HOST_DETECTIONS_NEXT_PAGE = "host_detections_next_page"
HOST_DETECTIONS_SINCE_DATETIME_PREV_RUN = "host_detections_since_datetime_prev_run"
HOST_LAST_FETCH = "host_last_fetch"
ASSETS_FETCH_FROM = "90 days"
HOST_LIMIT = 1000
ASSET_SIZE_LIMIT = 10**6  # 1MB
TEST_FROM_DATE = "one day"
QIDS_BATCH_SIZE = 500
# Batch size for the by-date streamed sends. The by-date assets and vulnerabilities responses are streamed and
# flushed in fixed-size batches into a single snapshot, keeping peak memory ~O(batch) instead of ~O(full response).
VULNERABILITIES_SEND_BATCH_SIZE = 5000
# Hosts per commit: their detections are sent together, then the last run is saved with the next host ID as cursor.
ASSETS_COMMIT_HOSTS_BATCH_SIZE = 100
# Detections (asset rows) per commit: a batch also closes once its hosts reach this many detections, so a few hosts
# with many detections cannot hold too many rows in memory at once. Hosts are never split: a single host with more
# detections than this is sent as a batch of its own.
ASSETS_COMMIT_DETECTIONS_BATCH_SIZE = 5000
# Assets runs in a row that may make no progress before the error is raised (fetch shows as failed). Counted: errors
# before the first commit (including concurrency-limit errors) and host list timeouts once the limit is already 1.
ASSETS_MAX_CONSECUTIVE_FAILURES = 5
# Errors an assets page run recovers from: dropped connections, timeouts, XML cut off mid-stream, and Qualys / XSIAM
# API errors. The run keeps its last commit, or counts toward ASSETS_MAX_CONSECUTIVE_FAILURES if nothing was committed.
# Any other error (likely a code bug) is raised right away, since the next run would hit it again.
RECOVERABLE_PAGE_ERRORS = (
    requests.exceptions.RequestException,
    ProtocolError,
    ReadTimeoutError,
    ElementTree.ParseError,
    DemistoException,
)
# "nextTrigger" value in the assets last run that makes the server trigger the next fetch iteration immediately.
ASSETS_NEXT_TRIGGER = "1"
# Retry configuration for Qualys rate-limit (HTTP 409, Error Code 1965) responses.
RATE_LIMIT_STATUS_CODE = 409
RATE_LIMIT_TO_WAIT_HEADER = "X-RateLimit-ToWait-Sec"
RATE_LIMIT_WAIT_BUFFER_SEC = 2
RATE_LIMIT_MAX_WAIT_SEC = 45
RATE_LIMIT_DEFAULT_WAIT_SEC = 30

# Retry configuration for Qualys concurrency-limit (HTTP 409, Error Code 1960) responses.
# 1960 means a previous long-running instance of this API is still executing on Qualys' side.
# Unlike the 1965 rate-limit, the `X-RateLimit-ToWait-Sec` header is unreliable here (returns 0),
# so we back off by a fixed interval to let the previous instance finish before retrying.
CONCURRENCY_LIMIT_ERROR_CODE = "1960"
CONCURRENCY_LIMIT_WAIT_SEC = 60
CONCURRENCY_LIMIT_MAX_RETRIES = 2
# Interactive calls (test-module, qualys-get-assets) do not back off on 1960: two 60s waits exceed the 60s test timeout.
CONCURRENCY_LIMIT_INTERACTIVE_ERROR = (
    f"Qualys concurrency limit reached (Error Code {CONCURRENCY_LIMIT_ERROR_CODE}): the Qualys account is already running "
    "the maximum number of host list detection requests, usually because the assets and vulnerabilities fetch is running. "
    "Try again after it finishes."
)

# Retry configuration for sending assets and vulnerabilities into XSIAM.
# The XSIAM ingestion gateway intermittently answers with transient errors (502 from nginx, connection resets,
# read timeouts). Without a retry a single transient error fails the whole fetch-assets cycle.
XSIAM_SEND_MAX_ATTEMPTS = 3
XSIAM_SEND_BACKOFF_SECONDS = 5
XSIAM_SEND_RETRYABLE_STATUS_CODES = frozenset({408, 500, 502, 503, 504})

ASSETS_DATE_FORMAT = "%Y-%m-%d"
DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"  # ISO8601 format with UTC, default in XSOAR
EXECUTION_START_TIME = time.time()
API_SUFFIX = "/api/2.0/fo/"
# New API version suffixes per endpoint group (replacing some deprecated v2.0 endpoints)
API_SUFFIX_HOST = "/api/5.0/fo/"  # asset/host/ endpoints (list, update, purge)
API_SUFFIX_DETECTION = "/api/5.0/fo/"  # asset/host/vm/detection/ endpoints
API_SUFFIX_KNOWLEDGEBASE = "/api/4.0/fo/"  # knowledge_base/vuln/ endpoints
API_SUFFIX_SCAN = "/api/3.0/fo/"  # scan/ endpoints
API_SUFFIX_REPORT = "/api/3.0/fo/"  # report/ endpoints
TAG_API_SUFFIX = "/qps/rest/2.0/"

FETCH_COMMAND = {"events": 0, "assets": 1}
DEFAULT_LAST_ASSETS_RUN = {
    "stage": "assets",
    "next_page": "",
    "total_assets": 0,
    "nextTrigger": None,
    "type": FETCH_COMMAND.get("assets"),
}

# Arguments that need to be parsed as dates
DATE_ARGUMENTS = {
    "launched_after_datetime": "%Y-%m-%d",
    "launched_before_datetime": "%Y-%m-%d",
    "expires_before_datetime": "%Y-%m-%d",
    "no_vm_scan_since": "%Y-%m-%d",
    "vm_scan_since": "%Y-%m-%d",
    "no_compliance_scan_since": "%Y-%m-%d",
    "last_modified_after": "%Y-%m-%d",
    "last_modified_before": "%Y-%m-%d",
    "last_modified_by_user_after": "%Y-%m-%d",
    "last_modified_by_user_before": "%Y-%m-%d",
    "last_modified_by_service_after": "%Y-%m-%d",
    "last_modified_by_service_before": "%Y-%m-%d",
    "published_after": "%Y-%m-%d",
    "published_before": "%Y-%m-%d",
    "start_date": "%m/%d/%Y",
}

# Data for parsing and creating output
COMMANDS_PARSE_AND_OUTPUT_DATA: dict[str, dict[Any, Any]] = {
    "qualys-purge-scan-host-data": {
        "table_name": "Deleted report",
        "json_path": ["BATCH_RETURN", "RESPONSE", "BATCH_LIST", "BATCH"],
        "table_headers": ["ID"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-report-list": {
        "collection_name": "REPORT_LIST",
        "table_name": "Report List",
        "table_headers": [
            "ID",
            "TITLE",
            "TYPE",
            "STATUS",
            "OUTPUT_FORMAT",
            "LAUNCH_DATETIME",
            "EXPIRATION_DATETIME",
            "SIZE",
            "USER_LOGIN",
        ],
        "json_path": ["REPORT_LIST_OUTPUT", "RESPONSE"],
    },
    "qualys-ip-list": {
        "collection_name": "IP_SET",
        "table_names": ["Range List", "Address List"],
        "json_path": ["IP_LIST_OUTPUT", "RESPONSE"],
        "new_names_dict": {"IP": "Address", "IP_RANGE": "Range"},
    },
    "qualys-vm-scan-list": {
        "collection_name": "SCAN_LIST",
        "table_name": "Scan List",
        "table_headers": [
            "REF",
            "TITLE",
            "STATUS",
            "PROCESSED",
            "TYPE",
            "TARGET",
            "PROCESSING_PRIORITY",
            "LAUNCH_DATETIME",
            "DURATION",
            "USER_LOGIN",
        ],
        "json_path": ["SCAN_LIST_OUTPUT", "RESPONSE"],
    },
    "qualys-scap-scan-list": {
        "collection_name": "SCAN_LIST",
        "table_name": "Scap Scan List",
        "json_path": ["SCAN_LIST_OUTPUT", "RESPONSE"],
    },
    "qualys-pc-scan-list": {
        "collection_name": "SCAN_LIST",
        "table_name": "PC Scan List",
        "json_path": ["SCAN_LIST_OUTPUT", "RESPONSE"],
    },
    "qualys-schedule-scan-list": {
        "collection_name": "SCHEDULE_SCAN_LIST",
        "table_name": "Schedule Scan List",
        "json_path": ["SCHEDULE_SCAN_LIST_OUTPUT", "RESPONSE"],
    },
    "qualys-ip-restricted-list": {
        "collection_name": "IP_SET",
        "table_names": ["Range List", "Address List"],
        "json_path": ["RESTRICTED_IPS_OUTPUT", "RESPONSE"],
        "new_names_dict": {"IP": "Address", "IP_RANGE": "Range"},
    },
    "qualys-ip-restricted-manage": {
        "collection_name": "",
        "table_name": "Restricted IPs",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
    },
    "qualys-host-list": {
        "collection_name": "HOST_LIST",
        "table_name": "Host List",
        "json_path": ["HOST_LIST_OUTPUT", "RESPONSE"],
    },
    "qualys-virtual-host-list": {
        "collection_name": "VIRTUAL_HOST_LIST",
        "table_name": "Virtual Host List",
        "json_path": ["VIRTUAL_HOST_LIST_OUTPUT", "RESPONSE"],
    },
    "qualys-host-excluded-list": {
        "collection_name": "IP_SET",
        "table_names": ["Range List", "Address List"],
        "json_path": ["IP_LIST_OUTPUT", "RESPONSE"],
        "new_names_dict": {"IP": "Address", "IP_RANGE": "Range"},
    },
    "qualys-scheduled-report-list": {
        "collection_name": "SCHEDULE_REPORT_LIST",
        "table_name": "Scheduled Report List",
        "json_path": ["SCHEDULE_REPORT_LIST_OUTPUT", "RESPONSE"],
    },
    "qualys-report-template-list": {
        "collection_name": "REPORT_TEMPLATE",
        "table_name": "Template Report List",
        "json_path": ["REPORT_TEMPLATE_LIST", "REPORT_TEMPLATE"],
    },
    "qualys-vulnerability-list": {
        "collection_name": "VULN_LIST",
        "table_name": "Scheduled Report List",
        "json_path": ["KNOWLEDGE_BASE_VULN_LIST_OUTPUT", "RESPONSE"],
    },
    "qualys-group-list": {
        "collection_name": "ASSET_GROUP_LIST",
        "table_name": "Group List",
        "json_path": ["ASSET_GROUP_LIST_OUTPUT", "RESPONSE"],
        "table_headers": ["APPLIANCE_IDS", "DEFAULT_APPLIANCE_ID", "ID", "IP_SET", "TITLE"],
    },
    "qualys-report-fetch": {"file_prefix": "report", "file_id": "id"},
    "qualys-vm-scan-fetch": {
        "table_name": "VM Scan Fetch",
        "json_path": [],
        "file_prefix": "vm_scan",
        "file_id": "scan_ref",
        "new_names_dict": {
            "dns": "Dns",
            "instance": "Instance",
            "ip": "IP",
            "netbios": "Netbios",
            "qid": "QID",
            "result": "Result",
        },
    },
    "qualys-pc-scan-fetch": {
        "table_name": "Policy Compliance Scan",
        "json_path": ["COMPLIANCE_SCAN_RESULT_OUTPUT", "RESPONSE", "COMPLIANCE_SCAN", "HEADER", "KEY"],
    },
    "qualys-report-cancel": {
        "table_name": "Canceled report",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-report-delete": {
        "table_name": "Deleted report",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "table_headers": ["Deleted", "ID"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-scorecard-launch": {
        "table_name": "New scorecard launched",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-vm-scan-launch": {
        "collection_name": "ITEM_LIST",
        "table_name": "New Vulnerability Scan launched",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
    },
    "qualys-vm-scan-action": {
        "json_path": ["SIMPLE_RETURN", "RESPONSE", "ITEM_LIST", "ITEM"],
        "output_texts": {
            "delete": "Deleting scan",
            "pause": "Pausing scan",
            "resume": "Resuming scan",
            "cancel": "Canceling scan",
        },
    },
    "qualys-pc-scan-launch": {
        "collection_name": "ITEM_LIST",
        "table_name": "New PC Scan launched",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
    },
    "qualys-pc-scan-manage": {
        "table_name": "PC Scan",
        "json_path": ["SIMPLE_RETURN", "RESPONSE", "ITEM_LIST", "ITEM"],
    },
    "qualys-ip-add": {
        "table_name": "IP Added",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
    },
    "qualys-ip-update": {
        "table_name": "IP updated",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
    },
    "qualys-host-excluded-manage": {
        "table_name": "Manage Excluded Hosts",
        "json_path": ["SIMPLE_RETURN", "RESPONSE", "ITEM_LIST", "ITEM"],
    },
    "qualys-scheduled-report-launch": {
        "table_name": "Launch Scheduled Report",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-report-launch-map": {
        "table_name": " New report launched",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-report-launch-scan-based-findings": {
        "table_name": "Scan Based Findings Report Launch",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-report-launch-host-based-findings": {
        "table_name": "Host Based Findings Report Launch",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-report-launch-patch": {
        "table_name": "Patch Report Launch",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-report-launch-remediation": {
        "table_name": "Remediation Report Launch",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-report-launch-compliance": {
        "table_name": "Compliance Report Launch",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-report-launch-compliance-policy": {
        "table_name": "Policy Report Launch",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-virtual-host-manage": {
        "table_name": "",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
    },
    "qualys-host-list-detection": {
        "json_path": ["HOST_LIST_VM_DETECTION_OUTPUT", "RESPONSE"],
        "collection_name": "HOST_LIST",
    },
    "qualys-host-update": {
        "table_name": "Host updated",
        "json_path": ["HOST_UPDATE_OUTPUT", "RESPONSE"],
    },
    "qualys-update-unix-record": {
        "table_name": "Update Unix Record",
        "json_path": ["BATCH_RETURN", "RESPONSE", "BATCH_LIST", "BATCH"],
    },
    "qualys-asset-group-add": {
        "table_name": "Asset Group Add",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-asset-group-delete": {
        "table_name": "Asset Group Delete",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-asset-group-edit": {
        "table_name": "Asset Group Edit",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-schedule-scan-create": {
        "table_name": "Schedule Scan Create",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-schedule-scan-update": {
        "table_name": "Schedule Scan Update",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-schedule-scan-delete": {
        "table_name": "Schedule Scan Delete",
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
        "collection_name": "ITEM_LIST",
    },
    "qualys-time-zone-code": {
        "table_name": "Time Zone Codes",
        "json_path": ["TIME_ZONES"],
    },
    "qualys-asset-tag-list": {
        "table_name": "Tags identified by the specified filter",
        "json_path": ["ServiceResponse", "data", "Tag"],
        "table_headers": ["id", "name", "criticalityScore", "ruleType", "ruleText", "childTags"],
    },
    "qualys-asset-tag-create": {
        "table_name": "Asset Tags Created",
        "json_path": ["ServiceResponse", "data", "Tag"],
        "table_headers": ["id", "name", "criticalityScore", "ruleType", "ruleText", "childTags"],
    },
    "qualys-asset-tag-update": {
        "human_readable_massage": "Asset tag updated.",
        "json_path": ["ServiceResponse", "data", "Tag"],
    },
    "qualys-asset-tag-delete": {
        "human_readable_massage": "Asset tag deleted.",
        "json_path": ["ServiceResponse", "data", "Tag"],
    },
    "qualys-update-vmware-record": {
        "json_path": ["BATCH_RETURN", "RESPONSE", "BATCH_LIST", "BATCH"],
    },
    "qualys-update-vcenter-record": {
        "json_path": ["BATCH_RETURN", "RESPONSE", "BATCH_LIST", "BATCH"],
    },
    "qualys-vcenter-esxi-mapped-record-list": {
        "collection_name": "VCENTER_ESXI_MAP",
        "table_name": "Vcenter ESXI IP List",
        "json_path": ["VCENTER_ESXI_MAP_LIST_OUTPUT", "RESPONSE", "VCENTER_ESXI_MAP_LIST", "VCENTER_ESXI_MAP"],
    },
    "qualys-vcenter-esxi-mapped-record-import": {
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
    },
    "qualys-vcenter-esxi-mapped-record-purge": {
        "json_path": ["SIMPLE_RETURN", "RESPONSE"],
    },
}

# Context prefix and key for each command
COMMANDS_CONTEXT_DATA = {
    "qualys-purge-scan-host-data": {"context_prefix": "Qualys.Purge", "context_key": "ID"},
    "qualys-report-list": {
        "context_prefix": "Qualys.Report",
        "context_key": "ID",
    },
    "qualys-ip-list": {
        "context_prefix": "Qualys.IP",
        "context_key": "IP",
    },
    "qualys-vm-scan-list": {
        "context_prefix": "Qualys.Scan",
        "context_key": "REF",
    },
    "qualys-scap-scan-list": {
        "context_prefix": "Qualys.SCAP.Scan",
        "context_key": "ID",
    },
    "qualys-pc-scan-list": {
        "context_prefix": "Qualys.Scan",
        "context_key": "ID",
    },
    "qualys-schedule-scan-list": {
        "context_prefix": "Qualys.Scan",
        "context_key": "ID",
    },
    "qualys-ip-restricted-list": {
        "context_prefix": "Qualys.Restricted",
        "context_key": "DATETIME",
    },
    "qualys-ip-restricted-manage": {
        "context_prefix": "Qualys.Restricted.Manage",
        "context_key": "DATETIME",
    },
    "qualys-host-list": {
        "context_prefix": "Qualys.Endpoint",
        "context_key": "ID",
    },
    "qualys-virtual-host-list": {
        "context_prefix": "Qualys.VirtualEndpoint",
        "context_key": "IP",
    },
    "qualys-host-excluded-list": {
        "context_prefix": "Qualys.Excluded.Host",
        "context_key": "Host",
    },
    "qualys-scheduled-report-list": {
        "context_prefix": "Qualys.Report",
        "context_key": "ID",
    },
    "qualys-report-template-list": {
        "context_prefix": "Qualys.ReportTemplate",
        "context_key": "ID",
    },
    "qualys-vulnerability-list": {
        "context_prefix": "Qualys.Vulnerability.List",
        "context_key": "QID",
    },
    "qualys-group-list": {
        "context_prefix": "Qualys.AssetGroup",
        "context_key": "ID",
    },
    "qualys-vm-scan-fetch": {
        "context_prefix": "Qualys.VM",
        "context_key": "QID",
    },
    "qualys-pc-scan-fetch": {"context_prefix": "Qualys.PC", "context_key": "TITLE"},
    "qualys-report-cancel": {
        "context_prefix": "Qualys.Report",
        "context_key": "ID",
    },
    "qualys-report-delete": {
        "context_prefix": "Qualys.Report",
        "context_key": "ID",
    },
    "qualys-scorecard-launch": {
        "context_prefix": "Qualys.Report",
        "context_key": "ID",
    },
    "qualys-vm-scan-launch": {
        "context_prefix": "Qualys.Report.VM.Launched",
        "context_key": "KEY",
    },
    "qualys-vm-scan-action": {
        "context_prefix": "",
        "context_key": "ID",
    },
    "qualys-pc-scan-launch": {
        "context_prefix": "Qualys.Scan",
        "context_key": "ID",
    },
    "qualys-pc-scan-manage": {
        "context_prefix": "Qualys.Scan",
        "context_key": "scan_ref",
    },
    "qualys-ip-add": {
        "context_prefix": "Qualys.IP.Add",
        "context_key": "IP",
    },
    "qualys-ip-update": {
        "context_prefix": "Qualys.IP.Update",
        "context_key": "IP",
    },
    "qualys-host-excluded-manage": {
        "context_prefix": "Qualys.Endpoint",
        "context_key": "KEY",
    },
    "qualys-scheduled-report-launch": {
        "context_prefix": "Qualys.Report",
        "context_key": "ID",
    },
    "qualys-report-launch-map": {
        "context_prefix": "Qualys.Report",
        "context_key": "ID",
    },
    "qualys-report-launch-scan-based-findings": {
        "context_prefix": "Qualys.Report",
        "context_key": "ID",
    },
    "qualys-report-launch-host-based-findings": {
        "context_prefix": "Qualys.Report",
        "context_key": "ID",
    },
    "qualys-report-launch-patch": {
        "context_prefix": "Qualys.Report",
        "context_key": "ID",
    },
    "qualys-report-launch-remediation": {
        "context_prefix": "Qualys.Report",
        "context_key": "ID",
    },
    "qualys-report-launch-compliance": {
        "context_prefix": "Qualys.Report",
        "context_key": "ID",
    },
    "qualys-report-launch-compliance-policy": {
        "context_prefix": "Qualys.Report",
        "context_key": "ID",
    },
    "qualys-virtual-host-manage": {
        "context_prefix": "Qualys.VirtualEndpoint",
        "context_key": "DATETIME",
    },
    "qualys-host-list-detection": {
        "context_prefix": "Qualys.HostDetections",
        "context_key": "ID",
    },
    "qualys-host-update": {
        "context_prefix": "Qualys.Endpoint.Update",
        "context_key": "ID",
    },
    "qualys-update-unix-record": {
        "context_prefix": "Qualys.UnixRecord",
        "context_key": "ID",
    },
    "qualys-asset-group-add": {
        "context_prefix": "Qualys.AssetGroup",
        "context_key": "ID",
    },
    "qualys-asset-group-edit": {
        "context_prefix": "Qualys.AssetGroup",
        "context_key": "ID",
    },
    "qualys-asset-group-delete": {"context_prefix": "Qualys.AssetGroup", "context_key": "ID"},
    "qualys-schedule-scan-create": {
        "context_prefix": "Qualys.ScheduleScan",
        "context_key": "ID",
    },
    "qualys-schedule-scan-update": {
        "context_prefix": "Qualys.ScheduleScan",
        "context_key": "ID",
    },
    "qualys-schedule-scan-delete": {
        "context_prefix": "Qualys.ScheduleScan",
        "context_key": "ID",
    },
    "qualys-time-zone-code": {
        "context_prefix": "Qualys.TimeZone",
        "context_key": "TIME_ZONE_CODE",
    },
    "qualys-asset-tag-list": {
        "context_prefix": "Qualys.AssetTags",
        "context_key": "AssetTags",
    },
    "qualys-asset-tag-create": {
        "context_prefix": "Qualys.AssetTags",
        "context_key": "AssetTags",
    },
    "qualys-asset-tag-update": {
        "context_prefix": "",
        "context_key": "",
    },
    "qualys-asset-tag-delete": {
        "context_prefix": "",
        "context_key": "",
    },
    "qualys-update-vmware-record": {
        "context_prefix": "",
        "context_key": "",
    },
    "qualys-update-vcenter-record": {
        "context_prefix": "",
        "context_key": "",
    },
    "qualys-vcenter-esxi-mapped-record-list": {
        "context_prefix": "Qualys.VcenterToEsxi",
        "context_key": "VCENTER_IP",
    },
    "qualys-vcenter-esxi-mapped-record-import": {
        "context_prefix": "",
        "context_key": "",
    },
    "qualys-vcenter-esxi-mapped-record-purge": {
        "context_prefix": "",
        "context_key": "",
    },
}

# Information about the API request of the commands
COMMANDS_API_DATA: dict[str, dict[str, str]] = {
    "qualys-purge-scan-host-data": {
        "api_route": API_SUFFIX_HOST + "asset/host/?action=purge",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-report-list": {
        "api_route": API_SUFFIX_REPORT + "/report/?action=list",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-ip-list": {
        "api_route": API_SUFFIX + "/asset/ip/?action=list",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-vm-scan-list": {
        "api_route": API_SUFFIX_SCAN + "/scan/?action=list",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-scap-scan-list": {
        "api_route": API_SUFFIX + "/scan/scap/?action=list",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-pc-scan-list": {
        "api_route": API_SUFFIX + "/scan/compliance/?action=list",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-schedule-scan-list": {
        "api_route": API_SUFFIX + "/schedule/scan/?action=list",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-ip-restricted-list": {
        "api_route": API_SUFFIX + "/setup/restricted_ips/?action=list&output_format=xml",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-ip-restricted-manage": {
        "api_route": API_SUFFIX + "/setup/restricted_ips/",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-host-list": {
        "api_route": API_SUFFIX_HOST + "/asset/host/?action=list",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-virtual-host-list": {
        "api_route": API_SUFFIX + "/asset/vhost/?action=list",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-host-excluded-list": {
        "api_route": API_SUFFIX + "/asset/excluded_ip/?action=list",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-scheduled-report-list": {
        "api_route": API_SUFFIX + "/schedule/report/?action=list",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-report-template-list": {
        "api_route": "/msp/report_template_list.php",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-vulnerability-list": {
        "api_route": API_SUFFIX_KNOWLEDGEBASE + "/knowledge_base/vuln/?action=list",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-group-list": {
        "api_route": API_SUFFIX + "/asset/group/?action=list",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-report-fetch": {
        "api_route": API_SUFFIX + "/report/?action=fetch",
        "call_method": "POST",
        "resp_type": "content",
    },
    "qualys-vm-scan-fetch": {
        "api_route": API_SUFFIX + "scan/?action=fetch&output_format=json",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-pc-scan-fetch": {
        "api_route": API_SUFFIX + "scan/compliance/?action=fetch",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-report-cancel": {
        "api_route": API_SUFFIX + "report/?action=cancel",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-report-delete": {
        "api_route": API_SUFFIX + "report/?action=delete",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-scorecard-launch": {
        "api_route": API_SUFFIX + "/report/scorecard/?action=launch",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-vm-scan-launch": {
        "api_route": API_SUFFIX + "/scan/?action=launch",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-vm-scan-action": {
        "api_route": API_SUFFIX + "/scan/",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-pc-scan-launch": {
        "api_route": API_SUFFIX + "/scan/compliance/?action=launch",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-pc-scan-manage": {
        "api_route": API_SUFFIX + "/scan/compliance/?action=launch",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-ip-add": {
        "api_route": API_SUFFIX + "/asset/ip/?action=add",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-ip-update": {
        "api_route": API_SUFFIX + "/asset/ip/?action=update",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-host-excluded-manage": {
        "api_route": API_SUFFIX + "/asset/excluded_ip/",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-scheduled-report-launch": {
        "api_route": API_SUFFIX + "/schedule/report/?action=launch_now",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-report-launch-map": {
        "api_route": API_SUFFIX + "/report/?action=launch&report_type=Map",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-report-launch-scan-based-findings": {
        "api_route": API_SUFFIX + "/report/?action=launch&report_type=Scan",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-report-launch-host-based-findings": {
        "api_route": API_SUFFIX + "/report/?action=launch&report_type=Scan",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-report-launch-patch": {
        "api_route": API_SUFFIX + "/report/?action=launch&report_type=Patch",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-report-launch-remediation": {
        "api_route": API_SUFFIX + "/report/?action=launch&report_type=Remediation",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-report-launch-compliance": {
        "api_route": API_SUFFIX + "report/?action=launch&report_type=Compliance",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-report-launch-compliance-policy": {
        "api_route": API_SUFFIX + "/report/?action=launch&report_type=Policy",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-virtual-host-manage": {
        "api_route": API_SUFFIX + "asset/vhost/",
        "call_method": "POST",
        "resp_type": "text",
    },
    "test-module": {
        "api_route": API_SUFFIX_SCAN + "/scan/?action=list",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-host-list-detection": {
        # show detection score `QDS` and score contributing factors `QDS_FACTORS`
        "api_route": API_SUFFIX_DETECTION
        + "asset/host/vm/detection/?action=list&show_qds=1&show_qds_factors=1&\
            host_metadata=all&show_cloud_tags=1",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-host-update": {
        "api_route": API_SUFFIX_HOST + "asset/host/?action=update",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-update-unix-record": {
        "api_route": API_SUFFIX + "auth/unix/?action=update",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-asset-group-add": {
        "api_route": API_SUFFIX + "asset/group/?action=add",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-asset-group-edit": {
        "api_route": API_SUFFIX + "asset/group/?action=edit",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-asset-group-delete": {
        "api_route": API_SUFFIX + "asset/group/?action=delete",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-schedule-scan-create": {
        "api_route": API_SUFFIX + "schedule/scan/?action=create&active=1",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-schedule-scan-update": {
        "api_route": API_SUFFIX + "schedule/scan/?action=update",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-schedule-scan-delete": {
        "api_route": API_SUFFIX + "schedule/scan/?action=delete",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-time-zone-code": {
        "api_route": "/msp/time_zone_code_list.php",
        "call_method": "GET",
        "resp_type": "text",
    },
    "qualys-update-vmware-record": {
        "api_route": API_SUFFIX + "auth/vmware/?action=update",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-update-vcenter-record": {
        "api_route": API_SUFFIX + "auth/vcenter/?action=update",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-vcenter-esxi-mapped-record-list": {
        "api_route": API_SUFFIX + "auth/vcenter/vcenter_mapping/?action=list&output_format=xml",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-vcenter-esxi-mapped-record-import": {
        "api_route": API_SUFFIX + "auth/vcenter/vcenter_mapping/?action=import",
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-vcenter-esxi-mapped-record-purge": {
        "api_route": API_SUFFIX + "auth/vcenter/vcenter_mapping/?action=purge",
        "call_method": "POST",
        "resp_type": "text",
    },
}

# Information about the API tag asset request of the commands
TAG_ASSET_COMMANDS_API_DATA: dict[str, dict[str, Any]] = {
    "qualys-asset-tag-create": {
        "api_route": urljoin(TAG_API_SUFFIX, "create/am/tag"),
        "call_method": "POST",
        "resp_type": "text",
        "request_body": {"ServiceRequest": {}},
        "Content-Type": "text/xml",
    },
    "qualys-asset-tag-update": {
        "api_route": urljoin(TAG_API_SUFFIX, "update/am/tag"),
        "call_method": "POST",
        "resp_type": "text",
        "request_body": {"ServiceRequest": {}},
        "Content-Type": "text/xml",
    },
    "qualys-asset-tag-delete": {
        "api_route": urljoin(TAG_API_SUFFIX, "delete/am/tag"),
        "call_method": "POST",
        "resp_type": "text",
    },
    "qualys-asset-tag-list": {
        "api_route": urljoin(TAG_API_SUFFIX, "search/am/tag"),
        "call_method": "POST",
        "resp_type": "text",
        "request_body": {"ServiceRequest": {}},
        "Content-Type": "text/xml",
    },
}

# Arguments' names of each command
COMMANDS_ARGS_DATA: dict[str, Any] = {
    "qualys-purge-scan-host-data": {
        "args": [
            "action",
            "echo_request",
            "ids",
            "ips",
            "ag_ids",
            "ag_titles",
            "network_ids",
            "no_vm_scan_since",
            "no_compliance_scan_since",
            "data_scope",
            "compliance_enabled",
            "os_pattern",
        ]
    },
    "qualys-report-list": {
        "args": ["id", "state", "user_login", "expires_before_datetime", "client_id", "client_name"],
        "inner_args": ["limit"],
    },
    "qualys-ip-list": {
        "args": ["ips", "network_id", "tracking_method", "compliance_enabled"],
        "inner_args": ["limit"],
    },
    "qualys-vm-scan-list": {
        "args": [
            "scan_ref",
            "state",
            "processed",
            "type",
            "target",
            "user_login",
            "launched_after_datetime",
            "launched_before_datetime",
            "show_ags",
            "show_op",
            "show_status",
            "show_last",
            "scan_id",
            "client_id",
            "client_name",
            "pci_only",
            "ignore_target",
        ],
        "inner_args": ["limit"],
    },
    "qualys-scap-scan-list": {
        "args": [
            "scan_ref",
            "state",
            "processed",
            "type",
            "target",
            "user_login",
            "launched_after_datetime",
            "launched_before_datetime",
            "show_ags",
            "show_op",
            "show_status",
            "show_last",
            "scan_id",
            "client_id",
            "client_name",
            "pci_only",
            "ignore_target",
        ],
        "inner_args": ["limit"],
    },
    "qualys-pc-scan-list": {
        "args": [
            "scan_id",
            "scan_ref",
            "state",
            "processed",
            "type",
            "target",
            "user_login",
            "launched_after_datetime",
            "launched_before_datetime",
            "show_ags",
            "show_op",
            "show_status",
            "show_last",
            "client_id",
            "client_name",
            "pci_only",
            "ignore_target",
        ],
        "inner_args": ["limit"],
    },
    "qualys-schedule-scan-list": {
        "args": [
            "id",
            "active",
            "show_notifications",
            "scan_type",
            "fqdn",
            "show_cloud_details",
            "client_id",
            "client_name",
            "show_cloud_details",
        ],
        "inner_args": ["limit"],
    },
    "qualys-ip-restricted-list": {
        "args": [],
        "inner_args": ["limit"],
    },
    "qualys-ip-restricted-manage": {
        "args": ["action", "enable", "ips"],
    },
    "qualys-host-list": {
        "args": [
            "os_pattern",
            "truncation_limit",
            "ips",
            "ag_titles",
            "ids",
            "network_ids",
            "no_vm_scan_since",
            "vm_scan_since",
            "no_compliance_scan_since",
            "use_tags",
            "tag_set_by",
            "tag_include_selector",
            "tag_exclude_selector",
            "tag_set_include",
            "tag_set_exclude",
            "show_tags",
            "host_metadata",
            "host_metadata_fields",
            "show_cloud_tags",
            "cloud_tag_fields",
            "details",
        ],
        "inner_args": ["limit"],
    },
    "qualys-virtual-host-list": {
        "args": ["port", "ip"],
        "inner_args": ["limit"],
    },
    "qualys-host-excluded-list": {
        "args": [
            "ips",
            "network_id",
            "ag_ids",
            "ag_titles",
            "use_tags",
            "tag_include_selector",
            "tag_exclude_selector",
            "tag_set_by",
            "tag_set_include",
            "tag_set_exclude",
        ],
        "inner_args": ["limit"],
    },
    "qualys-scheduled-report-list": {
        "args": ["id", "is_active"],
        "inner_args": ["limit"],
    },
    "qualys-report-template-list": {
        "args": [],
        "inner_args": ["limit"],
    },
    "qualys-vulnerability-list": {
        "args": [
            "details",
            "ids",
            "id_min",
            "id_max",
            "is_patchable",
            "last_modified_after",
            "last_modified_before",
            "last_modified_by_user_after",
            "last_modified_by_user_before",
            "last_modified_by_service_after",
            "last_modified_by_service_before",
            "published_after",
            "published_before",
            "discovery_method",
            "discovery_auth_types",
            "show_pci_reasons",
            "show_supported_modules_info",
            "show_disabled_flag",
            "show_qid_change_log",
            "cloud_agent_scan_type",
        ],
        "inner_args": ["limit"],
    },
    "qualys-group-list": {
        "args": ["ids", "id_min", "id_max", "truncation_limit", "network_ids", "unit_id", "user_id", "title", "show_attributes"],
        "inner_args": ["limit"],
    },
    "qualys-report-fetch": {
        "args": ["id"],
        "inner_args": ["file_format"],
    },
    "qualys-vm-scan-fetch": {
        "args": ["scan_ref", "ips", "mode", "client_id", "client_name"],
    },
    "qualys-pc-scan-fetch": {
        "args": ["scan_ref"],
    },
    "qualys-report-cancel": {
        "args": ["id"],
    },
    "qualys-report-delete": {
        "args": ["id"],
    },
    "qualys-scorecard-launch": {
        "args": [
            "name",
            "report_title",
            "output_format",
            "hide_header",
            "pdf_password",
            "recipient_group",
            "recipient_group_id",
            "source",
            "asset_groups",
            "all_asset_groups",
            "business_unit",
            "division",
            "function",
            "location",
            "patch_qids",
            "missing_qids",
        ],
    },
    "qualys-vm-scan-launch": {
        "args": [
            "scan_title",
            "target_from",
            "ip",
            "asset_groups",
            "asset_group_ids",
            "exclude_ip_per_scan",
            "tag_include_selector",
            "tag_exclude_selector",
            "tag_set_by",
            "tag_set_include",
            "tag_set_exclude",
            "use_ip_nt_range_tags_include",
            "use_ip_nt_range_tags_exclude",
            "use_ip_nt_range_tags",
            "iscanner_id",
            "iscanner_name",
            "default_scanner",
            "scanners_in_ag",
            "scanners_in_tagset",
            "scanners_in_network",
            "option_title",
            "option_id",
            "priority",
            "connector_name",
            "ec2_endpoint",
            "ec2_instance_ids",
            "ip_network_id",
            "runtime_http_header",
            "scan_type",
            "fqdn",
            "client_id",
            "client_name",
            "include_agent_targets",
        ],
        "required_groups": [
            ["option_id", "option_title"],
        ],
    },
    "qualys-vm-scan-action": {
        "args": ["action", "scan_ref"],
    },
    "qualys-pc-scan-launch": {
        "args": [
            "scan_title",
            "option_id",
            "option_title",
            "ip",
            "asset_group_ids",
            "asset_groups",
            "runtime_http_header",
            "exclude_ip_per_scan",
            "default_scanner",
            "scanners_in_ag",
            "target_from",
            "tag_include_selector",
            "tag_exclude_selector",
            "tag_set_by",
            "tag_set_include",
            "tag_set_exclude",
            "use_ip_nt_range_tags",
            "ip_network_id",
            "iscanner_name",
        ],
        "required_groups": [
            ["option_id", "option_title"],
        ],
    },
    "qualys-pc-scan-manage": {
        "args": ["action", "scan_ref"],
    },
    "qualys-ip-add": {
        "args": ["ips", "tracking_method", "enable_vm", "enable_pc", "owner", "ud1", "ud2", "ud3", "comment", "ag_title"],
    },
    "qualys-ip-update": {
        "args": ["ips", "network_id", "tracking_method", "host_dns", "host_netbios", "owner", "ud1", "ud2", "ud3", "comment"],
    },
    "qualys-host-excluded-manage": {
        "args": ["action", "ips", "expiry_days", "dg_names", "comment", "network_id"],
    },
    "qualys-scheduled-report-launch": {
        "args": ["id"],
    },
    "qualys-report-launch-map": {
        "args": [
            "domain",
            "ip_restriction",
            "report_refs",
            "template_id",
            "report_title",
            "output_format",
            "hide_header",
            "pdf_password",
            "recipient_group",
            "recipient_group_id",
        ],
    },
    "qualys-report-launch-scan-based-findings": {
        "args": [
            "template_id",
            "report_title",
            "output_format",
            "hide_header",
            "recipient_group_id",
            "pdf_password",
            "recipient_group",
            "ip_restriction",
            "report_refs",
        ],
    },
    "qualys-report-launch-host-based-findings": {
        "args": [
            "template_id",
            "report_title",
            "output_format",
            "hide_header",
            "recipient_group_id",
            "pdf_password",
            "recipient_group",
            "ips",
            "asset_group_ids",
            "ips_network_id",
        ],
    },
    "qualys-report-launch-patch": {
        "args": [
            "template_id",
            "report_title",
            "output_format",
            "hide_header",
            "recipient_group_id",
            "pdf_password",
            "recipient_group",
            "ips",
            "asset_group_ids",
        ],
    },
    "qualys-report-launch-remediation": {
        "args": [
            "template_id",
            "report_title",
            "output_format",
            "hide_header",
            "recipient_group_id",
            "pdf_password",
            "recipient_group",
            "ips",
            "asset_group_ids",
            "asignee_type",
        ],
    },
    "qualys-report-launch-compliance": {
        "args": [
            "template_id",
            "report_title",
            "output_format",
            "hide_header",
            "recipient_group_id",
            "pdf_password",
            "recipient_group",
            "ips",
            "asset_group_ids",
            "report_refs",
        ],
    },
    "qualys-report-launch-compliance-policy": {
        "args": [
            "template_id",
            "report_title",
            "output_format",
            "hide_header",
            "recipient_group_id",
            "pdf_password",
            "recipient_group",
            "ips",
            "asset_group_ids",
            "policy_id",
            "host_id",
            "instance_string",
        ],
    },
    "qualys-virtual-host-manage": {
        "args": ["action", "ip", "network_id", "port", "fqdn"],
    },
    "test-module": {"args": ["launched_after_datetime"]},
    "qualys-host-list-detection": {
        "args": [
            "ids",
            "ips",
            "qids",
            "severities",
            "use_tags",
            "tag_set_by",
            "tag_include_selector",
            "tag_exclude_selector",
            "tag_set_include",
            "tag_set_exclude",
            "detection_processed_before",
            "detection_processed_after",
            "vm_scan_since",
            "no_vm_scan_since",
            "truncation_limit",
        ]
    },
    "qualys-host-update": {
        "args": [
            "ids",
            "ips",
            "network_id",
            "host_dns",
            "host_netbios",
            "tracking_method",
            "new_tracking_method",
            "new_owner",
            "new_comment",
            "new_ud1",
            "new_ud2",
            "new_ud3",
        ],
        "required_groups": [
            [
                "ids",
                "ips",
            ]
        ],
    },
    "qualys-update-unix-record": {
        "args": ["ids", "add_ips"],
    },
    "qualys-update-vmware-record": {
        "args": ["ids", "add_ips"],
    },
    "qualys-update-vcenter-record": {
        "args": ["ids", "add_ips"],
    },
    "qualys-vcenter-esxi-mapped-record-list": {
        "args": [],
        "inner_args": ["limit"],
    },
    "qualys-vcenter-esxi-mapped-record-import": {
        "args": ["csv_data"],
    },
    "qualys-vcenter-esxi-mapped-record-purge": {
        "args": ["csv_data"],
    },
    "qualys-asset-group-add": {
        "args": [
            "title",
            "network_id",
            "ips",
            "domains",
            "dns_names",
            "netbios_names",
            "cvss_enviro_td",
            "cvss_enviro_cr",
            "cvss_enviro_ir",
            "cvss_enviro_ar",
            "appliance_ids",
        ]
    },
    "qualys-asset-group-edit": {
        "args": [
            "set_title",
            "id",
            "add_ips",
            "set_ips",
            "remove_ips",
            "add_domains",
            "remove_domains",
            "set_domains",
            "add_dns_names",
            "set_dns_names",
            "remove_dns_names",
            "add_netbios_names",
            "set_netbios_names",
            "remove_netbios_names",
            "set_cvss_enviro_td",
            "set_cvss_enviro_cr",
            "set_cvss_enviro_ir",
            "set_cvss_enviro_ar",
            "add_appliance_ids",
            "set_appliance_ids",
            "remove_appliance_ids",
        ]
    },
    "qualys-asset-group-delete": {"args": ["id"]},
    "qualys-schedule-scan-create": {
        "args": [
            "scan_title",
            "asset_group_ids",
            "asset_groups",
            "ip",
            "option_title",
            "frequency_days",
            "weekdays",
            "frequency_weeks",
            "frequency_months",
            "day_of_month",
            "day_of_week",
            "week_of_month",
            "start_date",
            "start_hour",
            "start_minute",
            "time_zone_code",
            "exclude_ip_per_scan",
            "default_scanner",
            "scanners_in_ag",
            "observe_dst",
            "ip_network_id",
            "option_id",
            "end_after",
            "target_from",
            "tag_include_selector",
            "tag_exclude_selector",
            "tag_set_by",
            "tag_set_include",
            "tag_set_exclude",
            "use_ip_nt_range_tags_include",
            "use_ip_nt_range_tags_exclude",
            "active",
            "scanners_in_network",
            "fqdn",
            "recurrence",
            "end_after_mins",
            "iscanner_id",
            "iscanner_name",
        ],
        "required_groups": [
            [
                "asset_group_ids",
                "asset_groups",
                "ip",
                "fqdn",
            ],
            [
                "frequency_days",
                "frequency_weeks",
                "frequency_months",
            ],
            [
                "scanners_in_ag",
                "default_scanner",
            ],
        ],
        "required_depended_args": {
            "day_of_month": "frequency_months",
            "day_of_week": "frequency_months",
            "week_of_month": "frequency_months",
            "weekdays": "frequency_weeks",
        },
        "default_added_depended_args": {
            "frequency_days": {
                "occurrence": "daily",
            },
            "frequency_weeks": {
                "occurrence": "weekly",
            },
            "frequency_months": {
                "occurrence": "monthly",
            },
        },
    },
    "qualys-schedule-scan-update": {
        "args": [
            "id",
            "scan_title",
            "asset_group_ids",
            "asset_groups",
            "ip",
            "frequency_days",
            "weekdays",
            "frequency_weeks",
            "frequency_months",
            "day_of_month",
            "day_of_week",
            "week_of_month",
            "start_date",
            "start_hour",
            "start_minute",
            "time_zone_code",
            "exclude_ip_per_scan",
            "default_scanner",
            "scanners_in_ag",
            "active",
            "observe_dst",
            "target_from",
            "iscanner_name",
            "ip_network_id",
            "option_id",
            "end_after",
            "tag_include_selector",
            "tag_exclude_selector",
            "tag_set_by",
            "tag_set_include",
            "tag_set_exclude",
            "use_ip_nt_range_tags_include",
            "use_ip_nt_range_tags_exclude",
        ],
        "default_added_depended_args": {
            "frequency_days": {
                "occurrence": "daily",
            },
            "frequency_weeks": {
                "occurrence": "weekly",
            },
            "frequency_months": {
                "occurrence": "monthly",
            },
            "start_hour": {
                "set_start_time": 1,
            },
            "start_minute": {
                "set_start_time": 1,
            },
            "start_date": {
                "set_start_time": 1,
            },
            "observe_dst": {
                "set_start_time": 1,
            },
            "time_zone_code": {
                "set_start_time": 1,
            },
        },
        "required_depended_args": {
            "day_of_month": "frequency_months",
            "day_of_week": "frequency_months",
            "week_of_month": "frequency_months",
            "weekdays": "frequency_weeks",
            "start_hour": "start_date",
            "start_minute": "start_date",
            "time_zone_code": "start_date",
            "observe_dst": "start_date",
        },
        "at_most_one_groups": [
            [
                "asset_group_ids",
                "asset_groups",
                "ip",
            ],
            [
                "frequency_days",
                "frequency_weeks",
                "frequency_months",
            ],
            [
                "scanners_in_ag",
                "default_scanner",
            ],
        ],
    },
    "qualys-schedule-scan-delete": {
        "args": [
            "id",
        ]
    },
    "qualys-time-zone-code": {"args": []},
    "qualys-asset-tag-create": {"args": ["name", "child_name", "rule_type", "rule_text", "criticality_score"]},
    "qualys-asset-tag-update": {"args": ["id", "name", "rule_type", "rule_text", "child_to_remove", "criticality_score"]},
    "qualys-asset-tag-delete": {"args": ["id"]},
    "qualys-asset-tag-list": {"args": ["criteria", "operator", "search_data", "limit"]},
}

# Dictionary for arguments used by Qualys API
args_values: dict[str, Any] = {}

# Dictionary for arguments used internally by this integration
inner_args_values: dict[str, Any] = {}


""" CLIENT CLASS """


class XSIAMSendError(DemistoException):
    """A failed XSIAM ingestion request that carries the HTTP status code of the response."""

    def __init__(self, message: str, status_code: int | None = None, exception: Exception | None = None):
        super().__init__(message, exception)
        self.status_code = status_code


class XSIAMIngestionClient(BaseClient):
    """Client passed to ``send_assets_and_vulnerabilities_to_xsiam`` so a failed response keeps its HTTP status code.

    ``send_data_to_xsiam`` raises a plain ``DemistoException`` whose message does not include the
    status code, which makes transient errors indistinguishable from permanent ones.
    """

    def _handle_error(self, error_handler: Any, res: requests.Response, should_update_metrics: bool) -> None:
        try:
            super()._handle_error(error_handler, res, should_update_metrics)
        except DemistoException as exc:
            raise XSIAMSendError(str(exc.message), status_code=res.status_code, exception=exc) from exc


class Client(BaseClient):
    def __init__(self, base_url, username, password, verify=True, proxy=False, headers=None):
        super().__init__(base_url, verify=verify, proxy=proxy, headers=headers, auth=(username, password))

    @staticmethod
    def error_handler(res):
        err_msg = ""
        if res.status_code == 414 or res.status_code == 520:
            err_msg += (
                "If this error was produced by a schedule-scan-create, "
                "please execute it again with IP list of less than 5000 characters\n\n"
            )
        if res.status_code == 409:
            err_msg += "Rate limit reached - the Qualys API rate limit was exceeded.\n"
        err_msg += f"Error in API call [{res.status_code}] - {res.reason}"
        try:
            simple_response = get_simple_response_from_raw(parse_raw_response(res.text))
            err_msg = f"{err_msg}\nError Code: {simple_response.get('CODE')}\nError Message: {simple_response.get('TEXT')}"
        except Exception:
            try:
                # Try to parse json error response
                error_entry = res.json()
                err_msg += f"\n{json.dumps(error_entry)}"
                raise DemistoException(err_msg, res=res)
            except (ValueError, TypeError):
                err_msg += f"\n{res.text}"
                raise DemistoException(err_msg, res=res)
        raise DemistoException(err_msg, res=res)

    def _http_request_with_rate_limit_retry(self, **kwargs):
        """
        Wraps _http_request and retries once on a Qualys rate-limit (HTTP 409) response.
        Qualys returns a custom `X-RateLimit-ToWait-Sec` header indicating how long to
        wait before retrying, so we honor that value (with a buffer and a cap) instead
        of relying on static backoff.
        """
        try:
            return self._http_request(**kwargs)
        except DemistoException as exc:
            response = exc.res
            if getattr(response, "status_code", None) != RATE_LIMIT_STATUS_CODE:
                raise
            wait_seconds = self._get_rate_limit_wait_seconds(response)
            demisto.debug(
                f"[HTTP Error] Hit Qualys rate limit (HTTP {RATE_LIMIT_STATUS_CODE}). "
                f"Waiting {wait_seconds}s before retrying once."
            )
            time.sleep(wait_seconds)  # xsoar-lint: disable=E9003
        # Single retry after waiting; let any error propagate to the caller.
        return self._http_request(**kwargs)

    @staticmethod
    def _get_rate_limit_wait_seconds(response) -> int:
        """Read X-RateLimit-ToWait-Sec from the response, add a buffer, and cap the result."""
        headers = getattr(response, "headers", {}) or {}
        raw_wait = headers.get(RATE_LIMIT_TO_WAIT_HEADER, RATE_LIMIT_DEFAULT_WAIT_SEC)
        try:
            wait_seconds = int(raw_wait) + RATE_LIMIT_WAIT_BUFFER_SEC
        except (TypeError, ValueError):
            wait_seconds = RATE_LIMIT_DEFAULT_WAIT_SEC + RATE_LIMIT_WAIT_BUFFER_SEC
        return min(wait_seconds, RATE_LIMIT_MAX_WAIT_SEC)

    @logger
    def command_http_request(self, command_api_data: dict[str, str]) -> Union[str, bytes]:
        """
        Make a http request to Qualys API
        Args:
            command_api_data: Information about the API request of the requested command
        Returns:
            response from Qualys API
        Raises:
            DemistoException: can be raised by the _http_request function
        """
        if content_type := command_api_data.get("Content-Type"):
            self._headers.update({"Content-Type": content_type})

        return self._http_request(
            method=command_api_data["call_method"],
            url_suffix=command_api_data["api_route"],
            params=args_values,
            resp_type=command_api_data["resp_type"],
            timeout=60,
            data=command_api_data.get("request_body", None),
            error_handler=self.error_handler,
        )

    def get_user_activity_logs(self, since_datetime: str, max_fetch: int = 0, next_page=None) -> Union[str, bytes]:
        """
        Make a http request to Qualys API to get user activities logs
        Args:
        Returns:
            response from Qualys API
        Raises:
            DemistoException: can be raised by the _http_request function
        """
        self._headers.update({"Content-Type": "application/json"})
        params: dict[str, Any] = {"truncation_limit": max_fetch}
        if since_datetime:
            params["since_datetime"] = since_datetime
        if next_page:
            params["id_max"] = next_page

        response = self._http_request_with_rate_limit_retry(
            method="GET",
            url_suffix=urljoin(API_SUFFIX, "activity_log/?action=list"),  # Activity log is not deprecated; stays on v2.0
            resp_type="text/csv",
            params=params,
            timeout=60,
            error_handler=self.error_handler,
        )

        return response.text

    def get_host_list_detection(
        self,
        since_datetime: str,
        next_page: str | None = None,
        limit: int = HOST_LIMIT,
        qid: Optional[str] = None,
        retry_on_concurrency_limit: bool = True,
    ) -> tuple[Optional[requests.Response], bool]:
        """
        Make a http request to Qualys API to get assets.

        The response is requested as a *streamed* response (``stream=True``) so the (potentially very large) XML body
        is not buffered in memory. The caller is responsible for consuming the body incrementally
        (see ``handle_host_list_detection_result``).

        Args:
            since_datetime (str): Filter hosts by vulnerability scan end date. Specify in the `YYYY-MM-DD[THH:MM:SSZ]` format.
            next_page (str | None): For pagination; show hosts starting from a minimum host ID value.
            limit (int): Maximum number of host records returned; should be <= 1000000. Specify 0 for no truncation limit.
            qid: The Qualys ID (QID).
            retry_on_concurrency_limit (bool): Whether to back off and retry on a concurrency-limit error
                (HTTP 409, Error Code 1960). True for the assets fetch; False for interactive calls, which must fail fast.
        Returns:
            A tuple of (streamed ``requests.Response`` or ``None`` on timeout, ``set_new_limit`` flag).
            ``set_new_limit`` is True only when the request timed out, so the caller can retry with a smaller limit.
        Raises:
            DemistoException: can be raised by the _http_request function, including a concurrency-limit error
                (HTTP 409, Error Code 1960) that is still active after the in-run retries (if any).
        """
        set_new_limit = False
        self._headers.update({"Content-Type": "application/json"})

        params: dict[str, Any] = {
            "truncation_limit": limit,
            "vm_scan_date_after": since_datetime,
            "show_qds": 1,  # Show host detection score `QDS` and score contributing factors `QDS_FACTORS`
            "show_qds_factors": 1,
        }

        if qid:
            params["qids"] = qid

        if next_page:
            params["id_min"] = next_page

        timeout = (
            60,  # Connection Timeout: max seconds to wait for a connection to the server to be established
            150,  # Read Timeout: max seconds to wait between streamed bytes of the response body from the server
        )
        # Read Timeout does *not* specify request max execution time! Handle using a timed thread (via `ThreadPoolExecutor`)

        response: Optional[requests.Response] = None
        max_retries = CONCURRENCY_LIMIT_MAX_RETRIES if retry_on_concurrency_limit else 0
        request_start = time.monotonic()
        try:
            demisto.debug(
                f"[HTTP Call] Requesting host list detections (streamed). Used query params: {params}. "
                f"Concurrency-limit retries: {max_retries}."
            )
            url_suffix = urljoin(API_SUFFIX_DETECTION, "asset/host/vm/detection/?action=list&host_metadata=all&show_cloud_tags=1")
            response = self._request_with_concurrency_retry("GET", url_suffix, params, timeout, max_retries=max_retries)
            demisto.debug(f"[HTTP Call] Host list detections request returned after {time.monotonic() - request_start:.1f}s.")

        # Handle response timeout (`ReadTimeout`) or response ending prematurely (`ChunkedEncodingError`)
        except (requests.exceptions.ReadTimeout, requests.exceptions.ChunkedEncodingError) as e:
            demisto.debug(
                f"[HTTP Error] An error occurred during the request: {str(e)}. "
                f"Trying again in the next fetch with a reduced limit.\n{traceback.format_exc()}"
            )
            set_new_limit = True
            response = None

        if not set_new_limit:
            demisto.debug(f"[HTTP Call] Got streamed host list detections response. Set new limit: {set_new_limit}.")
        return response, set_new_limit

    def _request_with_concurrency_retry(
        self,
        method: str,
        url_suffix: str,
        params: dict[str, Any],
        timeout: tuple[int, int],
        max_retries: Optional[int] = None,
    ) -> Optional[requests.Response]:
        """Perform a streamed Qualys request, retrying on Qualys concurrency-limit (Error Code 1960).

        Qualys allows only one running instance of certain long-running APIs (host list detection, knowledge base)
        per account. If a previous (possibly timed-out) instance is still executing, Qualys returns HTTP 409 with
        Error Code 1960. The `X-RateLimit-ToWait-Sec` header is unreliable for this case, so we back off by a fixed
        interval before retrying.

        The response is requested as a *streamed* response (``stream=True``) so the (potentially very large) XML body
        is not buffered in memory. The caller is responsible for consuming the body incrementally.

        Args:
            method (str): HTTP method for the request (e.g. "GET", "POST").
            url_suffix (str): The URL suffix for the request.
            params (dict[str, Any]): Query params for the request.
            timeout (tuple[int, int]): (connection, read) timeout for the request.
            max_retries (Optional[int]): Retries on a 1960 error. Defaults to ``CONCURRENCY_LIMIT_MAX_RETRIES``;
                0 raises the first 1960 error without waiting.

        Returns:
            Optional[requests.Response]: The streamed response.

        Raises:
            DemistoException: For non-1960 errors, or a 1960 error after retries are exhausted.
        """
        retries = CONCURRENCY_LIMIT_MAX_RETRIES if max_retries is None else max_retries
        for attempt in range(retries + 1):
            try:
                return self._http_request(
                    method=method,
                    url_suffix=url_suffix,
                    resp_type="response",
                    params=params,
                    timeout=timeout,
                    error_handler=self.error_handler,
                    stream=True,
                )
            except DemistoException as e:
                res = getattr(e, "res", None)
                if not self._is_concurrency_limit_error(res):
                    raise
                headers = getattr(res, "headers", None) or {}
                demisto.debug(
                    f"[HTTP Error] Qualys concurrency limit (Error Code {CONCURRENCY_LIMIT_ERROR_CODE}) on attempt "
                    f"{attempt + 1}/{retries + 1}: running={headers.get('x-concurrency-limit-running')}, "
                    f"limit={headers.get('x-concurrency-limit-limit')}."
                )
                if attempt == retries:
                    raise
                demisto.debug(
                    f"[HTTP Error] Hit Qualys concurrency limit (Error Code {CONCURRENCY_LIMIT_ERROR_CODE}). "
                    f"Waiting {CONCURRENCY_LIMIT_WAIT_SEC}s before retry {attempt + 1}/{retries}. "
                    f"Error: {str(e)}\n{traceback.format_exc()}"
                )
                time.sleep(CONCURRENCY_LIMIT_WAIT_SEC)  # xsoar-lint: disable=E9003
        # Unreachable: the loop either returns or raises, but keeps type checkers satisfied.
        raise DemistoException(f"Qualys concurrency limit (Error Code {CONCURRENCY_LIMIT_ERROR_CODE}) not resolved.")

    @staticmethod
    def _is_concurrency_limit_error(response: Optional[requests.Response]) -> bool:
        """Return True if the response is a Qualys concurrency-limit error (HTTP 409, Error Code 1960)."""
        if response is None:
            demisto.debug("No response object available; cannot be a concurrency-limit error.")
            return False
        status_code = response.status_code
        if status_code != RATE_LIMIT_STATUS_CODE:
            demisto.debug(f"Response status code {status_code} is not a concurrency-limit status ({RATE_LIMIT_STATUS_CODE}).")
            return False
        try:
            simple_response = get_simple_response_from_raw(parse_raw_response(response.text))
            error_code = simple_response.get("CODE") if simple_response else None
            is_concurrency_limit = bool(simple_response) and error_code == CONCURRENCY_LIMIT_ERROR_CODE
            demisto.debug(
                f"Checked response for concurrency limit: status_code={status_code}, error_code={error_code}, "
                f"is_concurrency_limit={is_concurrency_limit}."
            )
            return is_concurrency_limit
        except Exception as e:
            demisto.debug(f"Failed to parse response while checking for concurrency limit: {str(e)}\n{traceback.format_exc()}")
            return False

    def get_vulnerabilities(
        self, since_datetime: str | None = None, detection_qids: str | None = None
    ) -> Optional[requests.Response]:
        """
        Make a http request to Qualys API to get vulnerabilities.

        The response is requested as a *streamed* response (``stream=True``) so the (potentially very large) XML body
        is not buffered in memory. The caller is responsible for consuming the body incrementally
        (see ``handle_vulnerabilities_result``).

        Args:
            since_datetime (str | None): Optional timestamp for filtering vulnerabilities that have been modified afterwards.
            detection_qids (str | None): Optional string of comma-separated values for filtering by Qualys host detection IDs.
        Returns:
            A streamed ``requests.Response`` from the Qualys API.
        Raises:
            DemistoException: can be raised by the _http_request function
        """
        self._headers.update({"Content-Type": "application/json"})

        params: dict[str, Any] = assign_params(ids=detection_qids, last_modified_after=since_datetime)

        timeout = (
            60,  # Connection Timeout: max seconds to wait for a connection to the server to be established
            150,  # Read Timeout: max seconds to wait between streamed bytes of the response body from the server
        )

        try:
            demisto.debug(f"[HTTP Call] Requesting vulnerabilities (streamed). Used query params: {params}.")
            url_suffix = urljoin(API_SUFFIX_KNOWLEDGEBASE, "knowledge_base/vuln/?action=list")
            response = self._request_with_concurrency_retry("POST", url_suffix, params, timeout)
        except (requests.exceptions.ReadTimeout, requests.exceptions.ChunkedEncodingError) as e:
            demisto.error(
                f"[HTTP Error] An error occurred during the vulnerabilities request: {str(e)}. "
                f"Will retry in the next fetch cycle.\n{traceback.format_exc()}"
            )
            raise

        return response

    def get_qid_for_cve(self, cve: str, cloud_agent_scan_type: str | None = None) -> requests.Response:
        """
        This method retrieves the Qualys QID (Qualys ID) associated with a specified CVE.
        """
        self._headers.update({"Content-Type": "application/json"})

        params: dict[str, Any] = assign_params(cve=cve, cloud_agent_scan_type=cloud_agent_scan_type)

        response = self._http_request(
            method="GET",
            url_suffix=urljoin(API_SUFFIX_KNOWLEDGEBASE, "knowledge_base/vuln/?action=list"),
            params=params,
            resp_type="xml",
            timeout=60,
            error_handler=self.error_handler,
        )

        return response


""" HELPER FUNCTIONS """


@logger
def create_ip_list_dict(res_json: dict[str, Any], type_of_dict: str) -> dict[str, Any]:
    """
    Creates a dictionary of a range type of ips or single address type of ips
    Args:
        res_json: Dictionary received from ip list command with 'Address' or 'Range' keys
        type_of_dict: The wanted type of dictionary: 'Range' or 'Address'
    Returns:
        A dictionary with the specified type of ips values
    """
    ips_dict = {}

    if type_of_dict in res_json:
        ips = res_json[type_of_dict]
        # In case a single value returned it can be either a Dict or a str
        if isinstance(ips, dict | str):
            ips_dict = {"0": ips}
        else:
            for index, ip in enumerate(ips):
                ips_dict[str(index)] = ip
        return ips_dict
    return {}


@logger
def build_ip_and_range_dicts(ips_and_ranges: List[str]) -> List[List[dict[str, str]]]:
    """
    Separates the list of ips and ranges to two lists, one of singles ips
    and the other of ranges of ips
    Args:
        ips_and_ranges: A list that might contain both ips and ranges of ips
    Returns: A list that has one list which consists of single value dictionaries of ips
             and another list which consists of single values dictionaries of ranges
    """
    list_of_ips = []
    list_of_ranges = []
    for value in ips_and_ranges:
        if "-" in value:
            list_of_ranges.append({"range": value})
        else:
            list_of_ips.append({"ip": value})
    return [list_of_ips, list_of_ranges]


@logger
def create_single_host_list(ip_and_range_lists: dict[str, Union[str, List]]) -> List[str]:
    """
    Creates a single list containing both single ips and ranges of ips
    Args:
        ip_and_range_lists: A dictionary that can have either a single ip as a string or
        a list of single ips in the key 'Address' and/or a single range as a string or
        a list of range of ips in the key 'Range'
    Returns: A list that has both ips and ranges of ips
    """
    ip_and_range_list = []

    if "Address" in ip_and_range_lists:
        if isinstance(ip_and_range_lists["Address"], str):
            ip_and_range_list.extend([ip_and_range_lists["Address"]])
        else:
            for address in ip_and_range_lists["Address"]:
                ip_and_range_list.append(address)
    if "Range" in ip_and_range_lists:
        if isinstance(ip_and_range_lists["Range"], str):
            ip_and_range_list.extend([ip_and_range_lists["Range"]])
        else:
            for ip_range in ip_and_range_lists["Range"]:
                ip_and_range_list.append(ip_range)
    return ip_and_range_list


@logger
def create_ip_list_markdown_table(dicts_of_ranges_and_ips: List[List[dict[str, str]]]) -> str:
    """
    Creates two tables one describes a list of ips and the other a list of ranges
    Args:
        dicts_of_ranges_and_ips: A list which might contain one or two lists of dictionaries. One is a list of Ips
                                 and the other a list of ranges
    Returns: A string which is a markdown representation of the lists
    """
    readable_output = ""
    if dicts_of_ranges_and_ips[0]:
        readable_output += f"{tableToMarkdown(name='', t=dicts_of_ranges_and_ips[0])}\n"
    if dicts_of_ranges_and_ips[1]:
        readable_output += tableToMarkdown(name="", t=dicts_of_ranges_and_ips[1])
    return readable_output


@logger
def create_ip_list_dicts(res_json: dict[str, Any]) -> List[dict[str, Any]]:
    """
    Creates separate dictionaries of addresses and ranges
    Args:
        res_json: Dictionary received from ip list command with 'Address' or 'Range' keys
    Returns:
        List with address dictionary and ranges of addresses dictionary
    Raises:
        DemistoException: dictionary doesn't have any of the expected keys
        TypeError: res_json is not a dictionary
    """
    output_list = []

    address_dict = create_ip_list_dict(res_json, "Address")
    range_dict = create_ip_list_dict(res_json, "Range")
    if address_dict:
        output_list.append(address_dict)
    if range_dict:
        output_list.append(range_dict)

    if not output_list:
        raise DemistoException("IP list command is missing keys")

    return output_list


@logger
def generate_list_dicts(asset_dict: dict[str, Any]) -> Union[List[Any], dict]:
    """
        Takes a dictionary with a specific structure of a single key containing
        a list of dictionaries and returns the list of dictionaries
    Args:
        asset_dict: Dictionary that contains a single asset type returned from the API
    Returns:
        A list of assets of the asset type requested
    """
    return list(asset_dict.values())[0]


@logger
def build_args_dict(args: Optional[dict[str, str]], command_args_data: dict[str, Any], is_inner_args: bool) -> None:
    """
    Takes the arguments needed by the command that were received by the user
    and stores them in the general commands data dictionary
    Args:
        args: Dictionary of arguments received by the user
        command_args_data: names of the arguments used by the command
        is_inner_args: if True - will create dict for inner args otherwise will create dict args for the API
    Returns:
        None
    """
    global inner_args_values, args_values
    if is_inner_args and "inner_args" in command_args_data:
        type_of_args_name = "inner_args"
    else:
        type_of_args_name = "args"

    args_dict = {}
    if args:
        for arg in command_args_data[type_of_args_name]:
            if args.get(arg):
                if arg in DATE_ARGUMENTS:
                    datetime_arg = arg_to_datetime(args.get(arg))
                    if datetime_arg:
                        args[arg] = datetime_arg.strftime(DATE_ARGUMENTS.get(arg, "%Y-%m-%d"))
                args_dict[arg] = args.get(arg)

    # If some args are given, we want to add more args with default value.
    for arg_depending_on, depended_args_dict in command_args_data.get("default_added_depended_args", {}).items():
        if arg_depending_on in args_dict:
            args_dict.update(depended_args_dict)

    if type_of_args_name == "inner_args":
        inner_args_values = args_dict
    else:
        args_values = args_dict


@logger
def is_empty_result(json_response: dict[str, Any]) -> bool:
    """
    Checking whether the response object contains no object or only timestamp object,
    both are considered an empty result, otherwise it's not empty
    Args:
        json_response: Dictionary received by the request to the API

    Returns: True if the dictionary is empty, otherwise return False
    """
    return bool(not json_response or len(json_response) == 1 and json_response.get("DATETIME"))


@logger
def limit_result(result: List[Any], limit: Union[int, str]) -> List[Any]:
    """
    Given the result and a limit amount,  the result will be limited to amount requested
    Args:
        result: A list of results received
        limit: either int or string representing how many entries should be shown
    Returns:
        returns result after applying slicing so only the wanted amount of entries will be shown.
    """
    limit = int(limit)
    limited_list = result[:limit]
    return limited_list


@logger
def calculate_ip_original_amount(result: dict[str, Any]) -> int:
    """
    Calculating the amount of ip addresses and ranges returned.
    Args:
        result: Parsed output, a dictionary that might contain a list of single ips and a list of ranges of ips.
        IP addresses and ranges are represented by a list of items, unless there's only a single item,
        then it's a string.
    Returns: An integer which is the amount of ip addresses and ranges
    """
    original_amount = 0
    if "Address" in result:
        if isinstance(result["Address"], str):
            original_amount += 1
        else:
            original_amount += len(result["Address"])
    if "Range" in result:
        if isinstance(result["Range"], str):
            original_amount += 1
        else:
            original_amount += len(result["Range"])
    return original_amount


@logger
def limit_ip_results(result: dict[str, Any], limit: int) -> dict[str, Any]:
    """
    Limiting the results of commands like qualys-ip-list and qualys-excluded-host-list.
    First will limit the single ips and if needed will also limit the ranges of ips list
    Args:
        result: Parsed output, a dictionary that might contain a list of single ips and a list of ranges of ips
        limit: The limit of the presented list, cannot be smaller than 1
    Returns:
        The given dictionary but after the limit was applied
    """
    if "Address" in result:
        if isinstance(result["Address"], list):
            if len(result["Address"]) > limit:
                result["Address"] = limit_result(result["Address"], limit)
            limit = limit - len(result["Address"])
        else:
            # When there's a single IP it's not a list but a single string, therefore subtract 1 from the limit
            limit -= 1

    if "Range" in result:
        if isinstance(result["Range"], list):
            result["Range"] = limit_result(result["Range"], limit)
        else:
            if limit == 0:
                # When there's a single IP it's not a list but a single string, the 'Range' key will be changed only if
                # limit is 0
                result["Range"] = []

    return result


@logger
def validate_required_group(command_data: dict) -> None:
    """
    Validates that if exactly one of each `required_group` have been given.
    Args:
        command_data (Dict): Command data.

    Returns:
        (None): Validates input.
    Raises:
        (DemistoException): If there exists a group in `required_group` whom arguments were given were not exactly one.
    """
    for group in command_data.get("required_groups", []):
        existing_args = [arg for arg in group if arg in inner_args_values or arg in args_values]
        if len(existing_args) != 1:
            raise DemistoException(f"Exactly one of the arguments {group} must be provided.")


@logger
def validate_depended_args(command_data: dict) -> None:
    """
    Validates that if one arg was given, and other arg is dependant on given arg, that it was given as well.
    Args:
        command_data (Dict): Command data.

    Returns:
        (None): Validates input.
    Raises:
        (DemistoException): If expected dependant arg is missing.
    """
    # Args that are required depending if other argument was given.
    for required_depended_arg, depended_on_arg in command_data.get("required_depended_args", {}).items():
        if depended_on_arg not in args_values and depended_on_arg not in inner_args_values:
            continue
        if required_depended_arg not in args_values and required_depended_arg not in inner_args_values:
            raise DemistoException(f"Argument {required_depended_arg} is required when argument {depended_on_arg} is given.")


@logger
def validate_at_most_one_group(command_data: dict) -> None:
    """
    Validates that for each group, at most one argument was given.
    Args:
        command_data (Dict): Command data.

    Returns:
        (None): Validates input.
    Raises:
        (DemistoException): If more than one arg in group was given.
    """
    #   At most one argument can be given
    for group in command_data.get("at_most_one_groups", []):
        existing_args = [arg for arg in group if arg in inner_args_values or arg in args_values]
        if len(existing_args) > 1:
            raise DemistoException(f"At most one of the following args can be given: {existing_args}")


@logger
def input_validation(command_name: str) -> None:
    """
    Takes the arguments received by the user and validates them.
    limit parameter - validates that it's a positive integer
    required groups - each command might have groups of parameters that only one argument from each group must be
                      provided. If there exists a group which none of the parameters in it were provided it's
                      considered an invalid input.
    A message will be printed explaining why the input is invalid.א
    Args:
        command_name: Name of the requested command
    Raises:
        DemistoException: Will be raised if input failed the validation
    """
    command_data = COMMANDS_ARGS_DATA[command_name]
    if limit := inner_args_values.get("limit"):
        try:
            if int(limit) < 1:
                raise ValueError
        except ValueError as exc:
            raise DemistoException("Limit parameter must be an integer bigger than 0") from exc

    validate_required_group(command_data)
    validate_depended_args(command_data)
    validate_at_most_one_group(command_data)


def generate_asset_tag_xml_request_body(args: dict[str, str], command_name: str):
    """generate asset tag xml request body according to passed command

    Args:
        args (Dict[str, str]): command arguments
        command_name (str): command name

    Returns:
        str: string representing xml
    """
    match command_name:
        case "qualys-asset-tag-list":
            ServiceRequest = ET.Element("ServiceRequest")
            if limit := args.get("limit"):
                preferences = ET.SubElement(ServiceRequest, "preferences")
                limit_results = ET.SubElement(preferences, "limitResults")
                limit_results.text = limit
            filters = ET.SubElement(ServiceRequest, "filters")
            criteria = ET.SubElement(filters, "Criteria")
            criteria.set("field", args.get("criteria", ""))
            criteria.set("operator", args.get("operator", ""))
            criteria.text = args.get("search_data", "")

        case "qualys-asset-tag-create" | "qualys-asset-tag-update":
            rule_text_arg = args.get("rule_text", "")
            rule_type_arg = args.get("rule_type", "")
            if rule_type_arg != "STATIC" and not rule_text_arg:
                raise DemistoException(
                    message="Rule Type argument is passed but Rule Text argument is missing."
                    + " Rule Text is optional only when Rule Type is 'STATIC'."
                )

            ServiceRequest = ET.Element("ServiceRequest")
            data = ET.SubElement(ServiceRequest, "data")
            tag = ET.SubElement(data, "Tag")
            name = ET.SubElement(tag, "name")
            name.text = args.get("name", "")
            rule_type = ET.SubElement(tag, "ruleType")
            rule_type.text = rule_type_arg
            if rule_text_arg:
                rule_text = ET.SubElement(tag, "ruleText")
                rule_text.text = rule_text_arg

            if criticality_score_arg := args.get("criticality_score"):
                criticality_score = ET.SubElement(tag, "criticalityScore")
                criticality_score.text = str(criticality_score_arg)

            if child_names := argToList(args.get("child_name")):
                children = ET.SubElement(tag, "children")
                action = ET.SubElement(children, "set")

                for child in child_names:
                    tag_simple = ET.SubElement(action, "TagSimple")
                    child_name_tag = ET.SubElement(tag_simple, "name")
                    child_name_tag.text = str(child)

            elif child_ids := argToList(args.get("child_to_remove")):
                children = ET.SubElement(tag, "children")
                action = ET.SubElement(children, "remove")
                for child in child_ids:
                    tag_simple = ET.SubElement(action, "TagSimple")
                    child_name_tag = ET.SubElement(tag_simple, "id")
                    child_name_tag.text = str(child)

    return ET.tostring(ServiceRequest)


def handle_asset_tag_request_parameters(args: dict[str, str], command_name: str) -> None:
    """Handle 'asset tag' command parameters related to the HTTP request.
    Add 'id' argument to URL suffix if required by the command.
    Generate a request body if required by the command.

    Args:
        args (Dict[str, str]): command arguments
        command_name (str): command name

    Returns:
        None: the function will make the necessary changes (if required by the command) and will return None.
    """
    # add 'id' argument to URL suffix if exists
    if id := args.get("id"):
        api_route = TAG_ASSET_COMMANDS_API_DATA[command_name].get("api_route")
        TAG_ASSET_COMMANDS_API_DATA[command_name]["api_route"] = urljoin(api_route, str(id))

    # generate request body if required by the command
    if TAG_ASSET_COMMANDS_API_DATA[command_name].get("request_body"):
        TAG_ASSET_COMMANDS_API_DATA[command_name]["request_body"] = generate_asset_tag_xml_request_body(args, command_name)


""" PARSERS """


@logger
def change_dict_keys(new_names_dict: dict[str, str], output_dict: dict[str, Any]) -> dict[str, Any]:
    """
    Takes a dictionary and changes the names of the keys
    Args:
        new_names_dict: a dictionary with the old names as keys and their new names as their values
        output_dict: Dictionary with string keys
    Returns:
        Same dictionary but with keys with the new names or the same dictionary if the old keys don't exist
    Raises:
        TypeError: output_dict is not a dictionary
    """
    for key, new_name in new_names_dict.items():
        if key in output_dict:
            output_dict[new_name] = output_dict.pop(key)
    return output_dict


@logger
def change_list_dicts_names(command_parse_and_output_data: dict[str, Any], output: List[dict[str, Any]]) -> List[dict[str, Any]]:
    """
    Changing keys names of a list of dicts
    Args:
        command_parse_and_output_data (Dict): Data for parsing and creating output for a specific command
        output: list of dictionaries. all the dictionaries must have the same keys
    Returns:
        Same list but with dicts that have keys with the new names
    Raises:
        KeyError: can be raised by change_dict_keys
        TypeError: can be raised by change_dict_keys
    """
    new_names_dict = command_parse_and_output_data["new_names_dict"]

    for item in output:
        change_dict_keys(new_names_dict, item)
    return output


@logger
def parse_two_keys_dict(json_res: dict[str, Any]) -> dict[str, Any]:
    """
    Takes a dictionary in a specific format creates a new dictionary
    Args:
        json_res: Dictionary with two keys 'VALUE' and 'KEY'

    Returns: new dictionary with the 'KEY' value being the key and the value of the
             new key being the value of the key 'VALUE'
    Raises:
            KeyError: json_res doesn't have the expected keys
            TypeError: json_res is not a dictionary
    """
    res = {json_res["KEY"]: json_res["VALUE"]}
    return res


@logger
def parse_text_value_pairs_list(multiple_key_list: List[dict[str, Any]]) -> dict[str, Any]:
    """
    Creates a single dictionary from a list of dictionaries
    Args:
        multiple_key_list: List of dictionaries where each dictionary has the keys @value and #text
    Returns:
        A single dictionary where the keys are the '@value's and the values are the '#text's
    """
    parsed_dict = {}
    for obj in multiple_key_list:
        parsed_dict[obj["@value"]] = obj["#text"]
    return parsed_dict


def parse_raw_response(response: Union[bytes, requests.Response, str]) -> dict:
    """
    Parses raw response from Qualys.
    Tries to load as JSON. If fails to do so, tries to load as XML.
    If both fails, returns an empty dict.
    Args:
        response (Union[bytes, requests.Response]): Response from Qualys service.

    Returns:
        (Dict): Dict representing the data returned by Qualys service.
    """
    try:
        return json.loads(str(response))
    except Exception:
        try:
            return json.loads(xml2json(response))
        except Exception:
            return {}


@logger
def get_simple_response_from_raw(raw_response: Any) -> Union[Any, dict]:
    """
    Gets the simple response from a given JSON dict structure returned by Qualys service
    If object is not a dict, returns the response as is.
    Args:
        raw_response (Any): Raw response from Qualys service.

    Returns:
        (Union[Any, Dict]): Simple response path if object is a dict, else response as is.
    """
    simple_response = None
    if raw_response and isinstance(raw_response, dict):
        simple_response = raw_response.get("SIMPLE_RETURN", {}).get("RESPONSE", {})
    return simple_response


@logger
def format_and_validate_response(response: Union[bytes, requests.Response]) -> dict[str, Any]:
    """
    first tries to load the response as json if possible, if not will
    try to convert from xml to json, then it validates the response
    Args:
        response: Response received from Qualys API
    Returns:
        Dict: If response can be parsed and valid will return the parsed dictionary
        None: If response cant be parsed to json it will return None
    Raises:
        DemistoException: if the response has an error code
    """
    raw_response = parse_raw_response(response)
    simple_response = get_simple_response_from_raw(raw_response)
    if simple_response and simple_response.get("CODE"):
        raise DemistoException(f"\n{simple_response.get('TEXT')} \nCode: {simple_response.get('CODE')}")
    return raw_response


""" HANDLERS """


@logger
def handle_asset_tag_result(raw_response: requests.Response, command_name: str):
    """
    Handles asset tag commands. Parses, validates and finally returns the response parsed.
    Will raise an exception if needed.
    Args:
        raw_response (requests.Response): the raw result received from Qualys API command
        command_name (str): name of the command to handle
    Returns:
        CommandResults with data generated for the result given
    Raises:
        DemistoException: can be raised by parse_and_validate_response for bad input
    """

    formatted_response = format_and_validate_response(raw_response)

    if response_error_details := formatted_response.get("ServiceResponse", {}).get("responseErrorDetails"):
        raise DemistoException(response_error_details.get("errorMessage"))

    elif formatted_response.get("ServiceResponse", {}).get("count") == "0":
        return None

    elif path_list := COMMANDS_PARSE_AND_OUTPUT_DATA[command_name]["json_path"]:
        if len(path_list) == 0:
            return formatted_response
        response_requested_value = dict_safe_get(formatted_response, path_list)

        if not response_requested_value:
            raise ValueError
        return response_requested_value
    return None


@logger
def handle_general_result(raw_response: requests.Response, command_name: str) -> object:
    """
    Handles commands that don't return files, parses, validates and finally returns the response parsed .
    Args:
        raw_response (requests.Response): the raw result received from Qualys API command
        command_name (str): name of the command to handle
    Returns:
        CommandResults with data generated for the result given
    Raises:
        DemistoException: can be raised by parse_and_validate_response for bad input
    """
    path_list = COMMANDS_PARSE_AND_OUTPUT_DATA[command_name]["json_path"]
    formatted_response = format_and_validate_response(raw_response)

    if len(path_list) == 0:
        return formatted_response
    response_requested_value = dict_safe_get(formatted_response, path_list)

    if not response_requested_value:
        raise ValueError
    return response_requested_value


@logger
def handle_report_list_result(raw_response: requests.Response, command_name: str) -> object:
    """
    Handles report list command, parses, validates and finally returns the response parsed .
    Args:
        raw_response (requests.Response): the raw result received from Qualys API command
        command_name (str): name of the command to handle
    Returns:
        CommandResults with the report metadata
    Raises:
        DemistoException: can be raised if there is no report for given id
    """
    response_requested_value = handle_general_result(raw_response, command_name)

    if is_empty_result(response_requested_value) and (report_id := demisto.args().get("id")):
        raise DemistoException(f"No report exist for the id {report_id}")

    return response_requested_value


@logger
def handle_fetch_result(raw_response: Union[bytes, requests.Response], command_name: str) -> dict:
    """
    Handles fetch file commands
    Args:
        raw_response (requests.Response): response received from qualys
        command_name (str): name of the command to handle
    Returns:
        A Demisto war room entry
    """
    command_parse_and_output_data = COMMANDS_PARSE_AND_OUTPUT_DATA[command_name]

    format_and_validate_response(raw_response)
    file_id = args_values[command_parse_and_output_data["file_id"]]
    file_format = inner_args_values["file_format"]
    file_name = f"{command_parse_and_output_data['file_prefix']}_{file_id}.{file_format}"

    file_type = entryTypes["entryInfoFile"]
    entry = fileResult(file_name, raw_response, file_type)

    return entry


""" OUTPUT BUILDERS """


@logger
def build_one_value_parsed_output(**kwargs) -> tuple[dict[str, Any], str]:
    """
    creates a dictionary with a single key for command_results outputs field
    and a markdown table with a single value
    Args:
        **kwargs:
                command_parse_and_output_data (Dict): Data for parsing and creating output for a specific command
                handled_result (Dict): response received from Qualys API
    Returns:
        Tuple containing a dictionary with a single key and a markdown table string
    Raises:
        DemistoException: if the response has no collection (e.g. Qualys refused the request with only a TEXT message)
        KeyError: will be raised by parse_two_keys_dict if response has unexpected keys
        TypeError: will be raised by  parse_two_keys_dict response is not a dictionary
    """
    command_parse_and_output_data = kwargs["command_parse_and_output_data"]
    collection_name = command_parse_and_output_data.get("collection_name")
    response = kwargs["handled_result"]
    if collection_name not in response:
        raise DemistoException(f"Qualys did not return {collection_name}. Qualys response: {response.get('TEXT')}")
    output = parse_two_keys_dict(generate_list_dicts(response[collection_name]))
    output["DATETIME"] = response.get("DATETIME")
    output["TEXT"] = response.get("TEXT")
    readable_output = tableToMarkdown(name=command_parse_and_output_data["table_name"], t=output)
    return output, readable_output


@logger
def build_single_text_output(**kwargs) -> tuple[dict[str, Any], str]:
    """
    creates output with the dictionary returned from the request and the text attached to it
    Args:
        **kwargs:
                handled_result (Dict): response received from Qualys API
    Returns:
            Tuple containing a dictionary and the text returned in the response
    """
    output = kwargs["handled_result"]
    readable_output = output["TEXT"]
    return output, readable_output


@logger
def build_unparsed_output(**kwargs) -> tuple[dict[str, Any], str]:
    """
    creates output with the dictionary returned from the request and a markdown table generated
    from the unparsed response received
    Args:
        **kwargs:
                handled_result (Dict): response received from Qualys API
                command_parse_and_output_data (Dict): Data for parsing and creating output for a specific command
    Returns:
            Tuple containing a dictionary and a markdown table generated from the response
    """
    command_parse_and_output_data = kwargs["command_parse_and_output_data"]
    unparsed_output = kwargs["handled_result"]
    original_amount = None
    limit_msg = ""

    if "limit" in inner_args_values and isinstance(unparsed_output, list):
        original_amount = len(unparsed_output)
        unparsed_output = limit_result(unparsed_output, inner_args_values["limit"])
    if original_amount and original_amount > int(inner_args_values["limit"]):
        limit_msg = f"Currently displaying {inner_args_values['limit']} out of {original_amount} results."
    readable_output = tableToMarkdown(name=f"{command_parse_and_output_data['table_name']}\n{limit_msg}", t=unparsed_output)

    return unparsed_output, readable_output


@logger
def build_ip_list_output(**kwargs) -> tuple[dict[str, List[str]], str]:
    """
    creates output with a new dictionary parsed from the original response and two markdown tables, generated
    for commands which output is a dictionary containing two lists, one of single IPs and the other of ranges of ips.
    Args:
        **kwargs:
                handled_result (Dict): response received from Qualys API
                command_parse_and_output_data (Dict): Data for parsing and creating output for a specific command
    Returns:
            Tuple containing a dictionary created and a markdown table generated from the response
    Raises:
            KeyError: can be raised by either change_dict_keys or create_ip_list_dicts
            TypeError: can be raised by either change_dict_keys or create_ip_list_dicts
    """
    command_parse_and_output_data = kwargs["command_parse_and_output_data"]
    handled_result = kwargs["handled_result"]
    readable_output = ""
    original_amount = None
    limit_msg = ""

    if "STATUS" in handled_result:
        readable_output += f"### Current Status: {handled_result['STATUS']}\n"

    if command_parse_and_output_data["collection_name"] in handled_result:
        asset_collection = handled_result[command_parse_and_output_data["collection_name"]]
        handled_result = change_dict_keys(command_parse_and_output_data["new_names_dict"], asset_collection)

        if "limit" in inner_args_values and inner_args_values["limit"]:
            original_amount = calculate_ip_original_amount(handled_result)
            handled_result = limit_ip_results(handled_result, int(inner_args_values["limit"]))

        if original_amount and original_amount > int(inner_args_values["limit"]):
            limit_msg = f"Currently displaying {inner_args_values['limit']} out of {original_amount} results."

        ip_and_range_list = create_single_host_list(handled_result)
        dicts_of_ranges_and_ips = build_ip_and_range_dicts(ip_and_range_list)
        readable_output = f"{limit_msg}\n"
        readable_output += create_ip_list_markdown_table(dicts_of_ranges_and_ips)

    return handled_result, readable_output


@logger
def build_multiple_values_parsed_output(**kwargs) -> tuple[List[Any], str]:
    """
    When the response from Qualys has a list of dictionaries this function will get this list and
    will generate a markdown table from it
    Args:
        **kwargs:
                handled_result (Dict): response received from Qualys API
                command_parse_and_output_data (Dict): Data for parsing and creating output for a specific command
    Returns:
            Tuple containing a List of dictionaries parsed from the original response and a markdown table
            generated from the parsed response
    """
    command_parse_and_output_data = kwargs["command_parse_and_output_data"]
    handled_result = kwargs["handled_result"]
    if collection_name := command_parse_and_output_data.get("collection_name"):
        asset_collection = handled_result[collection_name]
    else:
        asset_collection = handled_result
    original_amount = None
    limit_msg = ""
    parsed_output = generate_list_dicts(asset_collection)

    if "limit" in inner_args_values and inner_args_values["limit"] and isinstance(parsed_output, list):
        original_amount = len(parsed_output)
        parsed_output = limit_result(parsed_output, inner_args_values["limit"])

    if original_amount and original_amount > int(inner_args_values["limit"]):
        limit_msg = f"Currently displaying {inner_args_values['limit']} out of {original_amount} results."
    headers = command_parse_and_output_data.get("table_headers") if command_parse_and_output_data.get("table_headers") else None
    readable_output = tableToMarkdown(
        name=f"{command_parse_and_output_data['table_name']}\n{limit_msg}", t=parsed_output, headers=headers
    )
    return parsed_output, readable_output


@logger
def build_host_list_detection_outputs(**kwargs) -> tuple[List[Any], str]:
    """
    Builds the outputs and readable output for host list detection.
    Args:
        kwargs: Output builder args.

    Returns:
        (Tuple[List[Any], str]): Outputs and readable outputs.
    """
    command_parse_and_output_data = kwargs["command_parse_and_output_data"]
    handled_result = kwargs["handled_result"]
    if collection_name := command_parse_and_output_data.get("collection_name"):
        asset_collection = handled_result[collection_name]
    else:
        asset_collection = handled_result
    original_amount = None
    limit_msg = ""
    parsed_output = generate_list_dicts(asset_collection)
    parsed_output = parsed_output if isinstance(parsed_output, List) else [parsed_output]
    if "limit" in inner_args_values and inner_args_values["limit"] and isinstance(parsed_output, list):
        original_amount = len(parsed_output)
        parsed_output = limit_result(parsed_output, inner_args_values["limit"])

    if original_amount and original_amount > int(inner_args_values["limit"]):
        limit_msg = f"Currently displaying {inner_args_values['limit']} out of {original_amount} results."
    readable = ""
    for output in parsed_output:
        headers = ["ID", "IP", "DNS_DATA"]
        ip = output.get("IP")
        readable_output = {
            "ID": output.get("ID"),
            "IP": ip,
            "DNS_DATA": {k: v for k, v in output.get("DNS_DATA", {}).items() if v is not None},
        }
        if detections := output.get("DETECTION_LIST", {}).get("DETECTION", []):
            detections = detections if isinstance(detections, List) else [detections]
            for detection in detections:
                qid = "QID: " + detection.get("QID")
                headers.append(qid)
                readable_output[qid] = detection.get("RESULTS")
        readable += tableToMarkdown(f"Host Detection List - {ip}\n{limit_msg}", readable_output, removeNull=True, headers=headers)
    return parsed_output, readable


@logger
def build_changed_names_output(**kwargs) -> tuple[List[Any], str]:
    """
    Takes the output and changes the output fields names as described in the command data
    Args:
        **kwargs:
                handled_result (Dict): response received from Qualys API
                command_parse_and_output_data (Dict): Data for parsing and creating output for a specific command
    Returns:
            Tuple containing a dictionary and a markdown table generated from the response
    """
    command_parse_and_output_data = kwargs["command_parse_and_output_data"]
    output = kwargs["handled_result"]

    output = change_list_dicts_names(command_parse_and_output_data, output)
    readable_output = tableToMarkdown(name=command_parse_and_output_data["table_name"], t=output)

    return output, readable_output


@logger
def build_multiple_text_options_output(**kwargs) -> tuple[None, str]:
    """
    When there's no need to build output from the response but output text is based on command's action requested
    this function will take the text based on the action and will return it
    Args:
        **kwargs:
                command_parse_and_output_data (Dict): Data for parsing and creating output for a specific command
    Returns:
            Tuple containing None and text based on the action requested
    """
    command_parse_and_output_data = kwargs["command_parse_and_output_data"]
    action = args_values["action"]

    readable_output = command_parse_and_output_data["output_texts"][action]

    return None, readable_output


@logger
def build_text_value_pairs_parsed_output(**kwargs) -> tuple[dict[str, Any], str]:
    """
    A command might have multiple key value pairs. The data is returned as a list of dictionaries, each dictionary has
    a key named '@value' which holds the name of the field, and a key named '#text' which holds the
    value of the same field.
    Args:
        **kwargs:
                handled_result (Dict): response received from Qualys API
                command_parse_and_output_data (Dict): Data for parsing and creating output for a specific command
    Returns:
        Tuple containing a dictionary created from those key-value pairs and a markdown table as a string
    """
    command_parse_and_output_data = kwargs["command_parse_and_output_data"]
    output = kwargs["handled_result"]

    parsed_output = parse_text_value_pairs_list(output)
    readable_output = tableToMarkdown(name=command_parse_and_output_data["table_name"], t=parsed_output)

    return parsed_output, readable_output


@logger
def build_ip_list_from_single_value(**kwargs) -> tuple[dict[str, Any], str]:
    """
    Given a command response that has a value which contains a list of ips in the following format:
    '1.1.1.1','1.1.1.2'
    this function will add each ip separately to the dictionary of results
    Args:
        **kwargs:
                handled_result (Dict): response received from Qualys API
    Returns:
        Tuple containing a dictionary created from those key-value pairs and a markdown table as a string
    """
    unparsed_output = kwargs["handled_result"]
    readable_output = f"### {unparsed_output['KEY']}\n"
    if unparsed_output["VALUE"]:
        list_of_hosts = unparsed_output["VALUE"].split(",")
        dicts_of_ranges_and_ips = build_ip_and_range_dicts(list_of_hosts)
        readable_output += create_ip_list_markdown_table(dicts_of_ranges_and_ips)
    else:
        readable_output = "No IPs were found"

    return unparsed_output, readable_output


@logger
def build_tag_asset_output(**kwargs) -> tuple[List[Any], str]:
    command_parse_and_output_data = kwargs["command_parse_and_output_data"]
    handled_result = kwargs["handled_result"]

    if human_readable_massage := command_parse_and_output_data.get("human_readable_massage"):
        readable_output = human_readable_massage
        return handled_result, readable_output

    if type(handled_result) is dict and (children_list := handled_result.get("children", {}).get("list", {}).get("TagSimple")):
        handled_result["childTags"] = children_list
        handled_result.pop("children")

    readable_output = tableToMarkdown(
        name=command_parse_and_output_data.get("table_name"),
        t=handled_result,
        headers=command_parse_and_output_data.get("table_headers"),
        is_auto_json_transform=True,
        removeNull=True,
        headerTransform=pascalToSpace,
    )
    return handled_result, readable_output


def get_partial_response(response: str, start: str, end: str):
    """Cut response string from start to end tokens."""
    if start not in response or end not in response:
        return None
    start_index = response.index(start) + len(start)
    end_index = response.index(end)
    result = response[start_index:end_index].strip()
    if result.startswith(WARNING):
        result = result.replace(WARNING, "").strip()
    return result


def csv2json(csv_data: str):
    """Converts data from csv to json
    Args:
        csv_data: data in csv format
    Returns:
        the same data in json formal
    """
    reader = csv.DictReader(io.StringIO(csv_data))
    json_data = list(reader)
    return json_data


def get_next_page_from_url(url, field):
    """
    Get the next page field from url.
    """
    match = re.search(rf"{field}=(\d+)", url)
    res = match.group(1) if match else None
    return res


def get_next_page_activity_logs(footer):
    """
    Extracts the next token from activity logs response.
    """
    if isinstance(footer, list):
        footer = footer[0]
    next_url = footer.get("URL", "")
    max_id = get_next_page_from_url(next_url, "id_max")
    return max_id


def handle_host_list_detection_result(raw_response: Optional[requests.Response]) -> tuple[list, Optional[str]]:
    """
    Handles Host list detection response.

    Consumes the (potentially very large) XML body *incrementally* using the shared ``stream_xml_elements`` helper,
    so the whole document is never held in memory at once. In a single pass over the stream it extracts three tags:
      - ``HOST``          -> a host record; the large, repeated element that we stream one at a time.
      - ``WARNING``       -> the pagination block; holds the "next page" URL at ``WARNING/URL``.
      - ``SIMPLE_RETURN`` -> the error envelope; if present, its ``RESPONSE/CODE`` signals an API error.

    ``WARNING`` and ``SIMPLE_RETURN`` are small, appear at most once, and are converted to JSON so we can navigate
    their exact nested paths (matching the previous ``xml2json`` behavior). Only the ``HOST`` stream is memory-heavy.

    Args:
        raw_response (Optional[requests.Response]): the streamed response received from the Qualys API command.
    Returns:
        A tuple of (list of host dicts, next page URL string).
    """
    demisto.debug("[Parse] Going to stream-parse the host list detection response into the hosts list")

    stream_state: dict = {}
    hosts = list(iter_host_list_detections(raw_response, stream_state))
    response_next_url = stream_state.get("next_url", "")

    demisto.debug(f"[Parse] Extracted a list of {len(hosts)} hosts, and next URL - {response_next_url}")

    return hosts, str(response_next_url)


def iter_host_list_detections(raw_response: Optional[requests.Response], stream_state: dict) -> Iterator[dict]:
    """Yields host dicts one at a time from the streamed host-list-detection response.

    Generator form of `handle_host_list_detection_result` and the single source of truth for parsing this response.
    Parsing semantics are identical, but hosts are yielded lazily instead of accumulated, so the (potentially large)
    hosts list is never fully held in memory. In a single pass it extracts three tags:
      - ``HOST``          -> a host record; the large, repeated element, yielded one at a time.
      - ``WARNING``       -> the pagination block; its ``URL`` is written to ``stream_state["next_url"]``.
      - ``SIMPLE_RETURN`` -> the error envelope; if present, its ``RESPONSE/CODE`` raises a DemistoException.

    Because ``WARNING``/``SIMPLE_RETURN`` are only known once iteration completes, the next-page URL is exposed via
    ``stream_state`` for the caller to read *after* the generator is exhausted, and an API error raises during iteration.

    Args:
        raw_response (Optional[requests.Response]): the streamed response received from the Qualys API command.
        stream_state (dict): mutable holder; populated with ``next_url`` (str) after the stream is consumed.
    Yields:
        One host dict per ``HOST`` element.
    """
    stream_state["next_url"] = ""

    if raw_response is None:
        demisto.debug("[Parse] Received an empty (None) host list detection response. Yielding no hosts.")
        return

    simple_response: dict = {}
    raw_response.raw.decode_content = True
    hosts_parsed = 0

    # Single low-memory pass over the streamed body. Data must be extracted from each element *during* iteration,
    # because `stream_xml_elements` clears each element once the generator advances past it.
    for local_tag, element in stream_xml_elements(raw_response.raw, tags=["HOST", "WARNING", "SIMPLE_RETURN"]):
        if local_tag == "HOST":
            hosts_parsed += 1
            # Logged before the dict conversion, so a run killed while converting a large host still names the host.
            demisto.debug(
                f"[Fetch] Parsing host #{hosts_parsed}: ID={element.findtext('ID')}, "
                f"detections={len(element.findall('DETECTION_LIST/DETECTION'))}."
            )
            # Convert this HOST subtree to a dict.
            host_dict = elem_to_internal(element)
            yield host_dict.get("HOST", host_dict)
        elif local_tag == "WARNING":
            # Pagination block (RESPONSE/WARNING/URL). Small subtree, parse fully and read the exact path.
            warning_dict = elem_to_internal(element).get("WARNING", {})
            stream_state["next_url"] = warning_dict.get("URL", "") or stream_state["next_url"]
        elif local_tag == "SIMPLE_RETURN":
            # Error envelope (SIMPLE_RETURN/RESPONSE/{CODE,TEXT}). Small subtree, parse fully.
            simple_return = elem_to_internal(element)
            simple_response = get_simple_response_from_raw(simple_return) or {}

    demisto.debug(
        f"[Fetch] Finished streaming the host list: {hosts_parsed} hosts, has next page: {bool(stream_state['next_url'])}, "
        f"API error code: {simple_response.get('CODE')}."
    )
    if simple_response and simple_response.get("CODE"):
        raise DemistoException(f"\n{simple_response.get('TEXT')} \nCode: {simple_response.get('CODE')}")


def handle_vulnerabilities_result(raw_response: Optional[requests.Response]) -> list:
    """
    Handles vulnerabilities response.

    Consumes the (potentially very large) XML body *incrementally* using the shared ``stream_xml_elements`` helper,
    so the whole document is never held in memory at once. Only the repeated ``VULN`` element is extracted - the
    large, memory-heavy part of the response - streamed one record at a time.

    API errors on this endpoint are surfaced by the HTTP-layer ``error_handler`` (which parses the ``SIMPLE_RETURN``
    envelope and raises before the body reaches this function), so a successful response contains only ``VULN``
    records. This preserves the original (pre-streaming) behavior, which likewise only read ``VULN`` elements.

    Args:
        raw_response (Optional[requests.Response]): the streamed response received from the Qualys API command.
    Returns:
        List of vulnerability dicts.
    """
    demisto.debug("[Parse] Going to stream-parse the vulnerabilities response into the vulnerabilities list")

    vulnerabilities = list(iter_vulnerabilities_result(raw_response))

    demisto.debug(f"[Parse] Extracted a list of {len(vulnerabilities)} vulnerabilities")

    return vulnerabilities


def iter_vulnerabilities_result(raw_response: Optional[requests.Response]) -> Iterator[dict]:
    """
    Yields vulnerability dicts one at a time from the streamed response, without accumulating the full list.

    This is the generator form of ``handle_vulnerabilities_result``: it enables the caller to consume and send
    vulnerabilities in bounded batches, keeping peak memory proportional to the batch size rather than the total
    number of vulnerabilities. Parsing semantics are identical to ``handle_vulnerabilities_result``.

    Args:
        raw_response (Optional[requests.Response]): the streamed response received from the Qualys API command.
    Yields:
        One vulnerability dict per ``VULN`` element.
    """
    if raw_response is None:
        demisto.debug("[Parse] Received an empty (None) vulnerabilities response. Yielding no vulnerabilities.")
        return

    raw_response.raw.decode_content = True

    for _local_tag, element in stream_xml_elements(raw_response.raw, tags=["VULN"]):
        vuln_dict = elem_to_internal(element)
        yield vuln_dict.get("VULN", vuln_dict)


def remove_last_events(events, time_to_remove, time_field):
    """Removes events with certain time.
    Args:
        events: list of events to remove the time from
        time_to_remove: remove events with this time
        time_field: the field name where the time is
    """
    new_events = []
    for event in events:
        if event.get(time_field) == time_to_remove:
            demisto.debug(f"Removed activity log event with time: {time_to_remove}, log: {event}")
        else:
            new_events.append(event)
    return new_events


def add_fields_to_events(events, time_field_path, event_type_field):
    """
    Adds the _time key to the events.
    Args:
        events: List[Dict] - list of events to add the _time key to.
        time_field_path: the list of fields to get _time from
        event_type_field: type field in order to distinguish between the API's
    Returns:
        list: The events with the _time key.
    """
    if events:
        for event in events:
            event["_time"] = dict_safe_get(event, time_field_path)
            event["event_type"] = event_type_field


def truncate_asset_size(asset):
    if results := asset.get("DETECTION", {}).get("RESULTS"):
        results_size = get_size_of_object(results)
        if results_size > ASSET_SIZE_LIMIT:
            host_id = asset.get("ID") or "NO_ID"
            detection_id = asset.get("DETECTION", {}).get("UNIQUE_VULN_ID", "No detection")
            detection_str = f" detection ID: {detection_id}" if detection_id else ""
            results_characters_lim = 10000

            asset["DETECTION"]["RESULTS"] = results[:results_characters_lim]
            asset["isTruncated"] = True
            demisto.debug(f"Truncated Asset ID: {host_id}{detection_str} to {results_characters_lim}")
            demisto.debug(json.dumps(asset))

        # For extra debugging in case other/additional keys has oversize data
        for key, val in asset.items():
            if (val_size := get_size_of_object(val)) > ASSET_SIZE_LIMIT:  # 1 MB
                demisto.debug(f'Data under key "{key}" has size of {val_size}:\n{str(val)[:10000]}...')


def get_detections_from_hosts(hosts):
    """
    Parses detections from hosts.
    Each host contains list of detections:
    {'ID':1,
    'IP': '1.1.1.1',
    'LAST_VM_SCANNED_DATE': '01-01-2020',
    'DETECTION_LIST': {'DETECTION': [first_detection_data, second_detection, ...]}
    'additional_fields': ...
    }

    The function parses the data in the following way:
    {''ID':1,
    'IP': '1.1.1.1',
    'LAST_VM_SCANNED_DATE': '01-01-2020',
    'DETECTION': first_detection_data
    'additional_fields': ...
    },
    {'ID':1,
    'IP': '1.1.1.1',
    'LAST_VM_SCANNED_DATE': '01-01-2020',
    'DETECTION': second_detection_data
    'additional_fields': ...
    }
    ....

    :param hosts: list of hosts that contains detections.
    :return: parsed events.
    """
    demisto.debug(f"Received {len(hosts)} hosts for extraction")
    fetched_assets = list(iter_detections_from_hosts(hosts))
    demisto.debug(f"[Parse] Extracted {len(fetched_assets)} assets from hosts")
    return fetched_assets, False


def get_host_detections(host: dict) -> list[dict]:
    """Returns the host's detections as a list, one per asset row. A host without detections yields one empty detection.

    Args:
        host (dict): A host dict from the host list detection response.
    Returns:
        list[dict]: The host's detections (a single detection parsed as a dict is wrapped in a list).
    """
    detections = (host.get("DETECTION_LIST") or {}).get("DETECTION") or [{}]
    return detections if isinstance(detections, list) else [detections]


def iter_detections_from_hosts(hosts: Iterable[dict]) -> Iterator[dict]:
    """Yields detection (asset) rows one at a time from a stream of hosts, without accumulating the full list.

    Generator form of `get_detections_from_hosts` and the single source of truth for the host->detection fan-out:
    one row per detection, with a deep copy of the host-without-detections per row so each row is fully independent
    (required because `truncate_asset_size`/`add_fields_to_events` mutate rows in place), plus the same per-row
    `truncate_asset_size`. This is also the single place where `_time` and `event_type` are added to asset rows.
    Yielding lazily keeps peak memory proportional to the consumer's batch size.

    Args:
        hosts (Iterable[dict]): an iterable (typically a generator) of host dicts.
    Yields:
        One detection (asset) row dict per detection.
    """
    for host in hosts:
        detections_list = get_host_detections(host)

        # Build the host-without-detections once per host so the (potentially large) detections list is not
        # deep-copied per detection (keeps it O(N) rather than O(N^2) for a host with N detections).
        host_without_detections = {key: value for key, value in host.items() if key != "DETECTION_LIST"}

        for detection in detections_list:
            new_detection = copy.deepcopy(host_without_detections)
            new_detection["DETECTION"] = detection
            truncate_asset_size(new_detection)
            add_fields_to_events([new_detection], ["DETECTION", "FIRST_FOUND_DATETIME"], "host_list_detection")
            yield new_detection


def is_retryable_xsiam_error(error: BaseException) -> bool:
    """Decide whether a failure while sending data into XSIAM is transient and worth retrying.

    Args:
        error (BaseException): The exception raised by ``send_assets_and_vulnerabilities_to_xsiam``.

    Returns:
        bool: True for retryable HTTP status codes, timeouts and dropped connections.
    """
    if isinstance(error, XSIAMSendError) and error.status_code is not None:
        return error.status_code in XSIAM_SEND_RETRYABLE_STATUS_CODES
    # SSL and proxy errors are configuration problems; retrying them only delays the failure.
    if isinstance(error, requests.exceptions.SSLError | requests.exceptions.ProxyError):
        return False
    if isinstance(
        error,
        requests.exceptions.Timeout | requests.exceptions.ConnectionError | requests.exceptions.ChunkedEncodingError,
    ):
        return True
    # BaseClient wraps network errors in a DemistoException and keeps the original as `.exception`.
    if isinstance(error, DemistoException) and isinstance(error.exception, BaseException):
        return is_retryable_xsiam_error(error.exception)
    return False


def send_assets_and_vulnerabilities_to_xsiam_with_retry(data: list, **kwargs: Any) -> None:
    """Call ``send_assets_and_vulnerabilities_to_xsiam`` with the same arguments, retrying transient ingestion errors.

    The only differences from a direct ``send_assets_and_vulnerabilities_to_xsiam`` call are:
        - ``client_class=XSIAMIngestionClient``, so a failed response keeps its HTTP status code.
        - Each attempt receives a shallow copy of ``data``. The streaming send path clears the items of the
          list it is given while serializing them, so the copy keeps the original rows intact for a retry.
        - A retry resends the whole batch. If the batch was split into several chunks and a later chunk failed,
          the earlier chunks are sent again into the same snapshot, so their rows may appear twice.
        - On a retryable error (see ``XSIAM_SEND_RETRYABLE_STATUS_CODES``, timeouts and dropped
          connections) the same call is repeated, up to ``XSIAM_SEND_MAX_ATTEMPTS`` times, with
          exponential backoff. Any other error is raised immediately, exactly as before.

    Only the product, the attempt number, the error class and the HTTP status code are logged here -
    never the payload, the headers or the response body.

    Args:
        data (list): The assets or vulnerabilities rows to send.
        **kwargs: Keyword arguments forwarded to ``send_assets_and_vulnerabilities_to_xsiam``.

    Raises:
        Exception: The last error, when it is not retryable or all attempts are exhausted.
    """
    label = f"product={kwargs.get('product')}"
    send_kwargs: dict[str, Any] = {**kwargs, "client_class": XSIAMIngestionClient}
    max_attempts = XSIAM_SEND_MAX_ATTEMPTS
    for attempt in range(1, max_attempts + 1):
        try:
            send_assets_and_vulnerabilities_to_xsiam(list(data), **send_kwargs)
        except Exception as exc:
            status_code = getattr(exc, "status_code", None)
            error_name = type(exc).__name__
            if not is_retryable_xsiam_error(exc):
                demisto.debug(f"[XSIAM Send] {label} failed with a non-retryable error ({error_name}, {status_code=}).")
                raise
            if attempt == max_attempts:
                demisto.error(
                    f"[XSIAM Send] {label} failed after {max_attempts} attempts. Last error: {error_name}, {status_code=}."
                )
                raise
            delay = XSIAM_SEND_BACKOFF_SECONDS * 2 ** (attempt - 1)
            demisto.debug(
                f"[XSIAM Send] {label} attempt {attempt}/{max_attempts} failed with a retryable error "
                f"({error_name}, {status_code=}). Retrying in {delay}s."
            )
            time.sleep(delay)  # xsoar-lint: disable=E9003  # intentional backoff before retrying a transient XSIAM error
            continue

        if attempt > 1:
            demisto.info(f"[XSIAM Send] {label} succeeded on attempt {attempt}/{max_attempts}.")
        else:
            demisto.debug(f"[XSIAM Send] {label} sent successfully on attempt 1/{max_attempts}.")
        return


def close_snapshot_if_empty(
    data: list,
    items_count: int,
    snapshot_id: str,
    product: str,
) -> tuple[list, int]:
    """Ensures a snapshot can be closed even when the last page returned 0 items.

    `send_data_to_xsiam` skips the API call when `data` is an empty list, which prevents the snapshot
    from being finalized with the correct `items_count`. When this happens, we send an empty JSON (`[{}]`)
    to trigger the API call and increment `items_count` by 1 to account for the extra row in the dataset.

    Args:
        data (list): The data to send. If empty and snapshot needs closing, will be replaced with [{}].
        items_count (int): The total items count to report for the snapshot.
        snapshot_id (str): The snapshot ID.
        product (str): The product name (for logging).

    Returns:
        tuple[list, int]: The (possibly modified) data and items_count.
    """
    if not data and items_count > 0:
        items_count += 1  # Account for the empty JSON row added to the dataset
        demisto.debug(
            f"Last page returned 0 {product}. "
            f"Sending snapshot closing signal with items_count={items_count} for snapshot {snapshot_id}."
        )
        data = [{}]
    return data, items_count


def publish_assets_and_vulnerabilities(
    assets: list,
    vulnerabilities: list,
    cumulative_assets_count: int,
    cumulative_vulns_count: int,
    has_next_page: bool,
    snapshot_id: str,
) -> None:
    """Sends assets and vulnerabilities to their respective snapshot datasets without updating module health.
    `demisto.updateModuleHealth()` should be called seperately afterwards uisng the cumulative counts.

    Args:
        assets (list): List of host detections (assets) dictionaries.
        vulnerabilities (list): List of vulnerabilities dictionaries.
        cumulative_assets_count (int): Total count of assets collected since resetting last run object.
        cumulative_vulns_count (int): Total count of vulnerabilities collected since resetting last run object.
        has_next_page (bool): Whether there is a next assets page url (indicates not done pulling all results).
        snapshot_id (str): Snapshot ID of the dataset (use the same snapshot ID to add more data to the same dataset snapshot).
    """
    # Set to 1 if not done pulling to signal to the server that the dataset snapshot is not yet complete
    total_assets_to_report = 1 if has_next_page else cumulative_assets_count
    total_vulns_to_report = 1 if has_next_page else cumulative_vulns_count
    is_closing_snapshot = not has_next_page

    demisto.debug(
        f"Sending {len(assets)} assets to XSIAM with snapshot ID: {snapshot_id}. "
        f"Total assets collected so far: {cumulative_assets_count}. "
        f"Reported items count: {total_assets_to_report}. Is closing snapshot: {is_closing_snapshot}."
    )

    if is_closing_snapshot:
        assets, total_assets_to_report = close_snapshot_if_empty(assets, total_assets_to_report, snapshot_id, "assets")

    send_assets_and_vulnerabilities_to_xsiam_with_retry(
        assets,
        vendor=VENDOR,
        product="assets",
        snapshot_id=snapshot_id,
        items_count=str(total_assets_to_report),
        should_update_health_module=False,
    )

    demisto.debug(
        f"Sending {len(vulnerabilities)} vulnerabilities to XSIAM with snapshot ID: {snapshot_id}. "
        f"Total vulnerabilities collected so far: {cumulative_vulns_count}. "
        f"Reported items count: {total_vulns_to_report}."
    )

    if is_closing_snapshot:
        vulnerabilities, total_vulns_to_report = close_snapshot_if_empty(
            vulnerabilities, total_vulns_to_report, snapshot_id, "vulnerabilities"
        )

    send_assets_and_vulnerabilities_to_xsiam_with_retry(
        vulnerabilities,
        vendor=VENDOR,
        product="vulnerabilities",
        snapshot_id=snapshot_id,
        items_count=str(total_vulns_to_report),
        should_update_health_module=False,
    )


def get_activity_logs_events(client, since_datetime, max_fetch, next_page=None) -> tuple[Optional[list], dict]:
    """Get logs activity from qualys
    API response returns events sorted in descending order. We are saving the next_page param and
    sending next request with next_page arg if needed. Saving the newest event fetched.
    We are deleting the newest event each time to avoid duplication.
    Args:
        client: Qualys client
        since_datetime: datetime to get events from
        max_fetch: max number of events to return
        next_page: pagination marking
    Returns:
        Logs activity events, Next run datetime
    """
    demisto.debug(f"Starting to fetch activity logs events: since_datetime={since_datetime}, next_page={next_page}")
    activity_logs = client.get_user_activity_logs(since_datetime=since_datetime, max_fetch=max_fetch, next_page=next_page)
    activity_logs_events = (
        csv2json(get_partial_response(activity_logs, BEGIN_RESPONSE_LOGS_CSV, END_RESPONSE_LOGS_CSV) or activity_logs) or []
    )
    footer_json = csv2json(get_partial_response(activity_logs, BEGIN_RESPONSE_FOOTER_CSV, END_RESPONSE_FOOTER_CSV)) or {}
    new_next_page = get_next_page_activity_logs(footer_json)
    demisto.debug(f"Got activity logs events from server: {len(activity_logs_events)=}.")

    newest_event_time = activity_logs_events[0].get("Date") if activity_logs_events else since_datetime

    if not next_page:
        activity_logs_events = remove_last_events(activity_logs_events, newest_event_time, "Date")
    add_fields_to_events(activity_logs_events, ["Date"], "activity_log")

    next_run_dict = {
        ACTIVITY_LOGS_NEWEST_EVENT_DATETIME: newest_event_time,
        ACTIVITY_LOGS_NEXT_PAGE: new_next_page,
        ACTIVITY_LOGS_SINCE_DATETIME_PREV_RUN: since_datetime,
    }
    demisto.debug(f"Done to fetch activity logs events: {next_run_dict=}, sending {len(activity_logs_events)} events.")
    return activity_logs_events, next_run_dict


def get_host_list_detections_events(
    client, since_datetime, next_page="", limit=HOST_LIMIT, is_test=False, qid: Optional[str] = None
) -> tuple:
    """Get host list detections from qualys for the interactive callers (test-module and qualys-get-assets).

    A Qualys concurrency-limit error (HTTP 409, Error Code 1960) is raised right away, without the fetch back-off,
    so the call fits in the 60s test timeout and does not hold the caller while the assets fetch runs.

    Args:
        client: Qualys client
        next_page: pagination marking
        since_datetime: The start fetch date.
        limit: The limit of the host list detections
        is_test: Indicates whether it's test-module run or regular run.
        qid: The Qualys ID (QID).
    Returns:
        Host list detections assets
    Raises:
        DemistoException: On a concurrency-limit error, with ``CONCURRENCY_LIMIT_INTERACTIVE_ERROR`` and the original error.
    """
    demisto.debug("Pulling host list detections")
    assets: list = []

    demisto.debug("Starting to get client host list detections.")
    try:
        host_list_detections, set_new_limit = client.get_host_list_detection(
            since_datetime, next_page, limit, qid, retry_on_concurrency_limit=False
        )
    except DemistoException as e:
        if not Client._is_concurrency_limit_error(getattr(e, "res", None)):
            raise
        demisto.debug(
            "[HTTP Error] Host list request hit the concurrency limit; failing fast for the interactive call.\n"
            f"{traceback.format_exc()}"
        )
        raise DemistoException(f"{CONCURRENCY_LIMIT_INTERACTIVE_ERROR}\n{e}", res=e.res) from e
    demisto.debug(f"Finished getting client host list detections. Set new limit: {set_new_limit}")

    if not set_new_limit:
        try:
            host_list_assets, next_url = handle_host_list_detection_result(host_list_detections)
        finally:
            if host_list_detections is not None:
                host_list_detections.close()

        demisto.debug("Starting to parse asset detections from hosts.")
        assets, set_new_limit = get_detections_from_hosts(host_list_assets) if (host_list_assets and not is_test) else ([], False)
        demisto.debug(f"Finished parsing asset detections from hosts, created {len(assets)} assets.")

        if not set_new_limit:
            demisto.debug(f"Extracting next page from URL: {next_url}.")
            next_page = get_next_page_from_url(next_url, "id_min")

    demisto.debug(f"Created {len(assets)} assets. Next page: {next_page}. Set new limit: {set_new_limit}.")
    return assets, next_page, set_new_limit


def fetch_vulnerabilities_of_new_qids(client: Client, assets: list[dict], fetched_qids: set) -> list[dict]:
    """Fetches the vulnerabilities of the assets' QIDs that were not fetched yet in this run, and marks them as fetched.

    The new QIDs are requested from the knowledge base in chunks of ``QIDS_BATCH_SIZE``. They are marked as fetched
    only after all chunks succeeded, so a failed request leaves them to be fetched again. A QID is marked even if the
    knowledge base returned no vulnerability for it.

    Args:
        client (Client): Qualys client.
        assets (list[dict]): Asset (detection) rows.
        fetched_qids (set): QIDs already fetched in this run. Updated in place.
    Returns:
        list[dict]: The vulnerabilities of the new QIDs.
    """
    new_qids = list({asset.get("DETECTION", {}).get("QID") for asset in assets} - fetched_qids - {None})
    if not new_qids:
        return []

    demisto.debug(f"[Vulnerabilities] Fetching vulnerabilities for {len(new_qids)} new QIDs.")
    vulnerabilities: list[dict] = []
    for qids_batch in batch(new_qids, QIDS_BATCH_SIZE):
        raw_response = client.get_vulnerabilities(detection_qids=",".join(qids_batch))
        try:
            vulnerabilities.extend(handle_vulnerabilities_result(raw_response) or [])
        finally:
            if raw_response is not None:
                raw_response.close()

    fetched_qids.update(new_qids)
    demisto.debug(f"[Vulnerabilities] Got {len(vulnerabilities)} vulnerabilities for {len(new_qids)} new QIDs.")
    return vulnerabilities


def schedule_next_assets_run_immediately(last_run: dict) -> dict:
    """Sets `nextTrigger` to 1 and `type` to 1 (assets), so the server triggers the next assets fetch right away.

    Args:
        last_run (dict): Last assets run dictionary. Updated in place.

    Returns:
        dict: The updated last assets run.
    """
    last_run["nextTrigger"] = ASSETS_NEXT_TRIGGER  # Trigger next fetch iteration immediately
    last_run["type"] = FETCH_COMMAND["assets"]  # Set next fetch iteration to type 'assets'
    return last_run


def set_assets_last_run_with_new_limit(last_run: dict, limit: int) -> dict:
    """Updates last assets run by setting `limit` to half (minimum 1) and scheduling the next run immediately.

    Args:
        last_run (dict): Last assets run dictionary.
        limit (int): Host detections limit.

    Returns:
        dict: Updated next assets run.
    """
    new_limit = int(limit / 2) if limit > 1 else 1
    demisto.debug(f"Starting setting host limit to: {new_limit}.")
    last_run["limit"] = new_limit
    schedule_next_assets_run_immediately(last_run)
    demisto.debug(f"Finished setting host limit to: {new_limit}.")
    return last_run


def count_assets_failure(last_run: dict[str, Any], reason: str, error: Optional[Exception] = None) -> dict[str, Any]:
    """Counts a run that made no progress, raising once ``ASSETS_MAX_CONSECUTIVE_FAILURES`` runs in a row failed.

    Args:
        last_run (dict): Last assets run dictionary.
        reason (str): Description of the failure, used in the raised error.
        error (Exception | None): The original error, chained to the raised error if given.

    Returns:
        dict: A copy of the last run with the incremented ``consecutive_failures``.
    """
    consecutive_failures = last_run.get("consecutive_failures", 0) + 1
    demisto.debug(
        f"[Assets] Run made no progress, counting failure {consecutive_failures}/{ASSETS_MAX_CONSECUTIVE_FAILURES}. "
        f"next_page={last_run.get('next_page')}, snapshot_id={last_run.get('snapshot_id')}, "
        f"limit={last_run.get('limit', HOST_LIMIT)}. Reason: {reason}"
    )
    if consecutive_failures >= ASSETS_MAX_CONSECUTIVE_FAILURES:
        raise DemistoException(
            f"Assets fetch failed {consecutive_failures} times in a row without progress. Last error: {reason}"
        ) from error
    return {**last_run, "consecutive_failures": consecutive_failures}


def iter_batches(records: Iterable[dict], size: int) -> Iterator[list[dict]]:
    """Groups an iterable into lists of at most ``size`` items. Only the last list can be shorter than ``size``."""
    batch: list[dict] = []
    for record in records:
        batch.append(record)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


def send_snapshot_batch(records: list[dict], product: str, snapshot_id: str, items_count: int) -> None:
    """Sends one batch into an assets-type snapshot.

    ``items_count=1`` keeps the snapshot unsealed; the cumulative total seals it on the final send.

    Args:
        records (list[dict]): The rows to send.
        product (str): The dataset product ("assets" or "vulnerabilities").
        snapshot_id (str): The snapshot ID.
        items_count (int): The items count to report for the snapshot.
    """
    demisto.debug(f"[Snapshot] Sending {len(records)} {product} rows to {snapshot_id=} with {items_count=}.")
    send_assets_and_vulnerabilities_to_xsiam_with_retry(
        records,
        vendor=VENDOR,
        product=product,
        snapshot_id=snapshot_id,
        items_count=str(items_count),
        should_update_health_module=False,
    )


def fetch_and_send_vulnerabilities_streamed(client: Client, last_run: dict[str, Any]) -> dict[str, Any]:
    """Fetches vulnerabilities (by last modified date) and sends them to XSIAM in bounded batches.

    Consumes the streamed response one record at a time and flushes every ``VULNERABILITIES_SEND_BATCH_SIZE``
    records into the *same* vulnerabilities snapshot, so peak memory is proportional to the batch size instead
    of the total number of vulnerabilities, while the externally-observable dataset is identical to a single
    send: every non-final batch carries ``items_count=1`` (unsealed) and only the final batch declares the
    cumulative total to seal the snapshot (one snapshot id per cycle, matching the previous single-send logic).

    On a recoverable error mid-stream (see ``RECOVERABLE_PAGE_ERRORS``) the stage is kept, the failure is counted, and
    the next run starts immediately and retries the whole stage with a new snapshot ID. Other errors are raised.

    Args:
        client (Client): Qualys client.
        last_run (dict): The last run.
    Returns:
        dict: The new last run to save.
    """
    since_datetime = (
        last_run.get("since_datetime") or arg_to_datetime(ASSETS_FETCH_FROM, required=True).strftime(ASSETS_DATE_FORMAT)  # type: ignore[union-attr]
    )
    snapshot_id = str(round(time.time() * 1000))
    demisto.debug(f"[Vulnerabilities] Getting vulnerabilities modified after {since_datetime} (streamed batches) {snapshot_id=}")

    raw_response = client.get_vulnerabilities(since_datetime=since_datetime)

    total_sent = 0
    remainder: list[dict] = []

    try:
        for batch in iter_batches(iter_vulnerabilities_result(raw_response), VULNERABILITIES_SEND_BATCH_SIZE):
            if len(batch) < VULNERABILITIES_SEND_BATCH_SIZE:
                remainder = batch  # only the last batch can be partial; it is sent below as the sealing send
                break
            send_snapshot_batch(batch, "vulnerabilities", snapshot_id, items_count=1)  # unsealed: more may follow
            total_sent += len(batch)
            batch.clear()  # free the sent rows before the next batch is parsed (keeps one batch in memory, not two)

        # The final send seals the snapshot with the cumulative total. If the rows divided evenly (empty remainder),
        # close_snapshot_if_empty emits a closing signal so the snapshot still seals with the correct count.
        total_sent += len(remainder)
        remainder, seal_count = close_snapshot_if_empty(remainder, total_sent, snapshot_id, "vulnerabilities")
        send_snapshot_batch(remainder, "vulnerabilities", snapshot_id, items_count=seal_count)
    except RECOVERABLE_PAGE_ERRORS as e:  # pylint: disable=catching-non-exception
        demisto.error(f"[Vulnerabilities] Run failed, the next run retries the stage. Error: {e}\n{traceback.format_exc()}")
        return schedule_next_assets_run_immediately(count_assets_failure(last_run, str(e), e))
    finally:
        if raw_response is not None:
            raw_response.close()

    demisto.debug(f"[Vulnerabilities] Finished streaming vulnerabilities to XSIAM. Total sent: {total_sent}. {snapshot_id=}")
    return DEFAULT_LAST_ASSETS_RUN


def build_next_last_run(
    stage: str,
    next_page: Optional[str],
    total_assets: int,
    since_datetime: str,
    snapshot_id: str,
    limit: Optional[int] = None,
    total_vulnerabilities: Optional[int] = None,
) -> dict[str, Any]:
    """Builds the assets last run that triggers the next fetch iteration immediately.

    ``limit`` and ``total_vulnerabilities`` are optional and added only when given, so each flow saves exactly the
    fields it uses. ``consecutive_failures`` is intentionally never set here: any commit resets it.
    """
    next_last_run: dict[str, Any] = {
        "stage": stage,
        "next_page": next_page,
        "total_assets": total_assets,
        "since_datetime": since_datetime,
        "snapshot_id": snapshot_id,
        "nextTrigger": ASSETS_NEXT_TRIGGER,
        "type": FETCH_COMMAND.get("assets"),
    }
    if limit is not None:
        next_last_run["limit"] = limit
    if total_vulnerabilities is not None:
        next_last_run["total_vulnerabilities"] = total_vulnerabilities
    return next_last_run


def send_assets_batch(rows: list[dict], snapshot_id: str, items_count: int) -> None:
    """Sends one batch of asset rows into the assets snapshot, logging its host IDs to verify their order."""
    demisto.debug(f"[HOST ORDER] Host IDs in batch: {list(dict.fromkeys(row.get('ID') for row in rows))}")
    send_snapshot_batch(rows, "assets", snapshot_id, items_count)


def log_unexpected_assets_error(error: Exception, committed_run: Optional[dict[str, Any]]) -> None:
    """Logs an error the page functions do not recover from (likely a code bug) before it is raised.

    Progress saved earlier in the run was already stored with ``demisto.setAssetsLastRun``,
    so raising loses nothing; the next run resumes from that point.
    """
    saved_page = committed_run.get("next_page") if committed_run else None
    demisto.error(
        f"[Assets] Unexpected {type(error).__name__} while processing the page; raising. "
        f"Progress saved in this run is kept ({saved_page=}). Error: {error}\n{traceback.format_exc()}"
    )


def handle_assets_page_error(
    error: Exception, last_run: dict[str, Any], committed_run: Optional[dict[str, Any]]
) -> tuple[dict[str, Any], bool]:
    """Ends the run after a recoverable page failure (see ``RECOVERABLE_PAGE_ERRORS``), keeping the last commit.

    - If a commit was made in this run, returns it with ``set_new_limit=False``.
    - Otherwise the failure counts toward ``consecutive_failures`` (raising once ``ASSETS_MAX_CONSECUTIVE_FAILURES``
      runs in a row made no progress):
        - A Qualys concurrency-limit error (HTTP 409, Error Code 1960) on either request (host list or knowledge
          base) keeps the limit, since the page size is not the cause, and schedules the next run immediately.
        - Any other error returns ``set_new_limit=True`` so the caller halves the limit.
    """
    if committed_run is not None:
        demisto.error(
            f"[Assets] Stopped mid-page after a commit; keeping the commit (next_page={committed_run.get('next_page')}) "
            f"without counting a failure. Error: {error}\n{traceback.format_exc()}"
        )
        return committed_run, False

    demisto.error(f"[Assets] Run failed with nothing committed. Error: {error}\n{traceback.format_exc()}")
    counted_run = count_assets_failure(last_run, str(error), error)
    failures, limit = counted_run["consecutive_failures"], counted_run.get("limit", HOST_LIMIT)
    if Client._is_concurrency_limit_error(getattr(error, "res", None)):
        demisto.debug(
            f"[Assets] Concurrency limit (Error Code {CONCURRENCY_LIMIT_ERROR_CODE}) still active: failure "
            f"{failures}/{ASSETS_MAX_CONSECUTIVE_FAILURES}, keeping {limit=}, next run starts immediately."
        )
        return schedule_next_assets_run_immediately(counted_run), False
    demisto.debug(
        f"[Assets] Error with nothing committed: failure {failures}/{ASSETS_MAX_CONSECUTIVE_FAILURES}, "
        f"the next run halves {limit=}."
    )
    return counted_run, True


def handle_assets_request_timeout(last_run: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Ends the run after the host list request timed out.

    While the limit is above 1, returns ``set_new_limit=True`` without counting, so the caller halves the limit
    (at most ~10 runs from the default limit). Once the limit is already 1, halving cannot help anymore, so the
    timeout counts toward ``consecutive_failures`` and the next run is scheduled immediately with the same limit.
    """
    limit = last_run.get("limit", HOST_LIMIT)
    if limit > 1:
        demisto.debug(f"[Assets] Host list request timed out with {limit=}; the next run halves the limit (not counted).")
        return last_run, True
    demisto.debug("[Assets] Host list request timed out and the limit is already 1; counting the timeout as a failure.")
    counted_run = count_assets_failure(last_run, "Host list detection request timed out with limit 1.")
    demisto.debug(f"[Assets] Keeping limit=1, next run starts immediately. {counted_run['consecutive_failures']=}")
    return schedule_next_assets_run_immediately(counted_run), False


def request_host_list_page(
    client: Client, last_run: dict[str, Any], since_datetime: str, next_page: str, limit: int
) -> tuple[Optional[requests.Response], Optional[tuple[dict[str, Any], bool]]]:
    """Requests one host list detection page, handling a timeout or concurrency-limit error the same way for both flows.

    Returns:
        tuple: (streamed response, failed_request_outcome).
            - On success: (response, None).
            - On a timeout or concurrency-limit error: (None, (last run to save, set_new_limit flag)). The page
              function returns this outcome as is, ending the run without streaming.
        Other request errors are raised.
    """
    try:
        raw_response, timed_out = client.get_host_list_detection(since_datetime, next_page, limit)
    except DemistoException as e:
        if not Client._is_concurrency_limit_error(getattr(e, "res", None)):
            raise
        demisto.debug("[Assets] Host list request hit the concurrency limit after retries; nothing was streamed or sent.")
        return None, handle_assets_page_error(e, last_run, committed_run=None)
    if timed_out:
        return None, handle_assets_request_timeout(last_run)
    return raw_response, None


def read_assets_page_state(last_run: dict[str, Any]) -> tuple[str, str, str, int]:
    """Reads the page fields shared by both assets flows from the last run, and logs the start of the page.

    A first run (no saved ``since_datetime`` / ``snapshot_id``) starts from ``ASSETS_FETCH_FROM`` with a new snapshot ID.

    Args:
        last_run (dict): Last assets run dictionary.
    Returns:
        tuple: (since_datetime, next_page, snapshot_id, limit).
    """
    since_datetime = last_run.get("since_datetime", "") or arg_to_datetime(ASSETS_FETCH_FROM).strftime(ASSETS_DATE_FORMAT)  # type: ignore[union-attr]
    next_page = last_run.get("next_page", "")
    snapshot_id = str(last_run.get("snapshot_id", str(round(time.time() * 1000))))
    limit = last_run.get("limit", HOST_LIMIT)
    demisto.debug(
        f"[Assets Page] Starting page fetch {snapshot_id=}, {since_datetime=}, {next_page=}, {limit=}, "
        f"consecutive_failures={last_run.get('consecutive_failures', 0)}"
    )
    return since_datetime, next_page, snapshot_id, limit


def iter_host_batches(hosts: Iterable[dict], max_hosts: int, max_rows: int) -> Iterator[tuple[list[dict], bool]]:
    """Groups hosts into batches of whole hosts, closing a batch at ``max_hosts`` hosts or ``max_rows`` asset rows.

    A host is never split between batches. If adding a host would take a non-empty batch over ``max_rows``, the batch
    is closed first. A single host with more than ``max_rows`` rows is therefore yielded as a batch of its own.

    Args:
        hosts (Iterable[dict]): The hosts, in the order they are streamed.
        max_hosts (int): The maximum number of hosts in a batch.
        max_rows (int): The number of asset rows at which a batch is closed.
    Yields:
        tuple: (hosts batch, closed_by_limit). closed_by_limit is False only for the last batch, which was closed by
        the end of the hosts rather than by a limit.
    """
    batch: list[dict] = []
    batch_rows = 0
    for host in hosts:
        host_rows = len(get_host_detections(host))
        if host_rows > max_rows:
            demisto.debug(
                f"[Fetch] Host ID={host.get('ID')} has {host_rows} detections, more than {max_rows} per batch; "
                "it is sent as a batch of its own."
            )
        if batch and batch_rows + host_rows > max_rows:
            yield batch, True
            batch, batch_rows = [], 0

        batch.append(host)
        batch_rows += host_rows
        if len(batch) >= max_hosts or batch_rows >= max_rows:
            yield batch, True
            batch, batch_rows = [], 0

    if batch:
        yield batch, False


def iter_committable_host_batches(
    raw_response: Optional[requests.Response], stream_state: dict
) -> Iterator[tuple[list[dict], Optional[str], bool]]:
    """Streams the page's hosts in batches of whole hosts and yields the asset rows of each batch.

    A batch closes at ``ASSETS_COMMIT_HOSTS_BATCH_SIZE`` hosts or ``ASSETS_COMMIT_DETECTIONS_BATCH_SIZE`` asset rows,
    whichever comes first (see ``iter_host_batches``), so peak memory is bounded by rows rather than by hosts.

    Args:
        raw_response (Optional[requests.Response]): The streamed host list detection response.
        stream_state (dict): Filled with ``next_url`` once the stream is fully consumed.
    Yields:
        tuple: (asset rows, next_page, is_full_batch).
            - next_page: the ``id_min`` the next run resumes from once this batch is committed; None for a partial batch.
            - is_full_batch: False only for the last batch, which the caller sends as the end-of-page remainder.
    """
    hosts = iter_host_list_detections(raw_response, stream_state)
    host_batches = iter_host_batches(hosts, ASSETS_COMMIT_HOSTS_BATCH_SIZE, ASSETS_COMMIT_DETECTIONS_BATCH_SIZE)
    for host_batch, closed_by_limit in host_batches:
        rows = list(iter_detections_from_hosts(host_batch))
        demisto.debug(
            f"[Fetch] Built asset rows batch: {len(host_batch)} hosts (IDs {host_batch[0].get('ID')}-"
            f"{host_batch[-1].get('ID')}), {len(rows)} rows, closed by {'limit' if closed_by_limit else 'end of page'}."
        )
        if not closed_by_limit:
            yield rows, None, False
            return
        # Assumes Qualys returns hosts in ascending ID order (observed behavior, not stated in the Qualys API docs).
        # `id_min` is inclusive, so the next run resumes right after the last host of this batch.
        yield rows, str(int(host_batch[-1]["ID"]) + 1), True


def fetch_and_send_assets_streamed(client: Client, last_run: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Fetches one assets page (host list detections) and sends it to XSIAM, committing every few hosts.

    For every batch of whole hosts (see ``iter_committable_host_batches``), their detections are sent into the same
    snapshot (``items_count=1``, unsealed) and the last run is saved with ``next_page`` set to the next host ID.
    Only the final send of the final page declares the cumulative ``total_assets`` to seal the snapshot.

    On any error mid-page (closed socket, parse error, failed send, etc.) the last commit is kept and the run ends
    normally, so the next fetch resumes from the first uncommitted host. If nothing was committed, the run is handled
    by ``handle_assets_page_error`` (concurrency-limit errors keep the limit, other errors return ``set_new_limit``).
    A request timeout is handled by ``handle_assets_request_timeout``.

    Args:
        client (Client): Qualys client.
        last_run (dict): Last assets run dictionary.
    Returns:
        tuple[dict, bool]: (the new last run to save, set_new_limit flag).
    """
    demisto.debug("[Assets] Starting streamed assets page (fetch by date flow).")
    since_datetime, next_page, snapshot_id, limit = read_assets_page_state(last_run)
    total_assets = last_run.get("total_assets", 0)

    raw_response, failed_request_outcome = request_host_list_page(client, last_run, since_datetime, next_page, limit)
    if failed_request_outcome is not None:
        demisto.debug("[Assets] Host list detection request failed; deferring to next fetch without sending.")
        return failed_request_outcome

    stream_state: dict = {}
    batch: list = []
    page_assets_count = 0
    committed_run: Optional[dict[str, Any]] = None
    try:
        for batch, batch_next_page, is_full_batch in iter_committable_host_batches(raw_response, stream_state):
            if not is_full_batch:
                break  # sent below as the end-of-page remainder

            send_assets_batch(batch, snapshot_id, items_count=1)
            page_assets_count += len(batch)
            batch = []

            committed_run = build_next_last_run(
                "assets", batch_next_page, total_assets + page_assets_count, since_datetime, snapshot_id, limit=limit
            )
            demisto.setAssetsLastRun(committed_run)
            demisto.debug(f"[Assets] Committed up to next_page={batch_next_page}. Cumulative: {committed_run['total_assets']}.")

        # The next-page URL and any API error are known only after the stream is fully consumed.
        next_run_page = get_next_page_from_url(stream_state.get("next_url", ""), "id_min")
        is_last_page = not next_run_page
        page_assets_count += len(batch)
        total_assets += page_assets_count

        # On the last page this is the single sealing send (cumulative total); an empty remainder still sends a
        # closing signal. Otherwise the remainder stays unsealed (items_count=1).
        if is_last_page:
            batch, seal_count = close_snapshot_if_empty(batch, total_assets, snapshot_id, "assets")
            send_assets_batch(batch, snapshot_id, items_count=seal_count)
        elif batch:
            send_assets_batch(batch, snapshot_id, items_count=1)
    except RECOVERABLE_PAGE_ERRORS as e:  # pylint: disable=catching-non-exception
        return handle_assets_page_error(e, last_run, committed_run)
    except Exception as e:
        log_unexpected_assets_error(e, committed_run)
        raise
    finally:
        if raw_response is not None:
            raw_response.close()

    # On the last page, move to the "vulnerabilities" stage while keeping `since_datetime`/`snapshot_id`;
    # otherwise continue paging the "assets" stage.
    stage = "assets" if next_run_page else "vulnerabilities"
    new_last_run = build_next_last_run(stage, next_run_page, total_assets, since_datetime, snapshot_id)

    if is_last_page:
        demisto.updateModuleHealth({"assetsPulled": total_assets})

    demisto.debug(
        f"[Assets] Finished streamed assets page. Page sent: {page_assets_count}, cumulative: {total_assets}, "
        f"last page: {is_last_page}."
    )
    return new_last_run, False


def fetch_and_send_assets_and_vulnerabilities_by_qids(client: Client, last_run: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Fetches one assets page and sends it with the vulnerabilities of its QIDs, committing every few hosts.

    For every batch of whole hosts (see ``iter_committable_host_batches``): build their asset rows, fetch the
    vulnerabilities of the QIDs not fetched yet in this run, send both into the same snapshot (unsealed), then save the
    last run with ``next_page`` set to the next host ID. On the last page, the final send seals both snapshots with the
    cumulative totals and the last run is reset.

    Errors are handled as in ``fetch_and_send_assets_streamed``, for both the host list and the knowledge-base
    requests: the last commit is kept; if nothing was committed, ``handle_assets_page_error`` decides (concurrency-limit
    errors keep the limit, other errors return ``set_new_limit``); a host list timeout is handled by
    ``handle_assets_request_timeout``.

    Args:
        client (Client): Qualys client.
        last_run (dict): Last assets run dictionary.
    Returns:
        tuple[dict, bool]: (the new last run to save, set_new_limit flag).
    """
    demisto.debug("[Assets By QIDs] Starting assets and vulnerabilities page (fetch by QIDs flow).")
    since_datetime, next_page, snapshot_id, limit = read_assets_page_state(last_run)
    total_assets = last_run.get("total_assets", 0)
    total_vulnerabilities = last_run.get("total_vulnerabilities", 0)

    raw_response, failed_request_outcome = request_host_list_page(client, last_run, since_datetime, next_page, limit)
    if failed_request_outcome is not None:
        demisto.debug("[Assets By QIDs] Host list detection request failed; deferring to next fetch.")
        return failed_request_outcome

    stream_state: dict = {}
    fetched_qids: set = set()
    assets: list = []
    vulnerabilities: list = []
    committed_run: Optional[dict[str, Any]] = None
    try:
        for assets, batch_next_page, is_full_batch in iter_committable_host_batches(raw_response, stream_state):
            vulnerabilities = fetch_vulnerabilities_of_new_qids(client, assets, fetched_qids)
            if not is_full_batch:
                break  # sent below as the end-of-page remainder

            total_assets += len(assets)
            total_vulnerabilities += len(vulnerabilities)
            publish_assets_and_vulnerabilities(
                assets, vulnerabilities, total_assets, total_vulnerabilities, has_next_page=True, snapshot_id=snapshot_id
            )
            assets, vulnerabilities = [], []

            committed_run = build_next_last_run(
                "assets",
                batch_next_page,
                total_assets,
                since_datetime,
                snapshot_id,
                limit=limit,
                total_vulnerabilities=total_vulnerabilities,
            )
            demisto.setAssetsLastRun(committed_run)
            demisto.debug(
                f"[Assets By QIDs] Committed up to next_page={batch_next_page}. {total_assets=}, {total_vulnerabilities=}."
            )

        # The next-page URL and any API error are known only after the stream is fully consumed.
        next_run_page = get_next_page_from_url(stream_state.get("next_url", ""), "id_min")
        total_assets += len(assets)
        total_vulnerabilities += len(vulnerabilities)
        # On the last page this seals both snapshots with the cumulative totals; otherwise they stay unsealed.
        publish_assets_and_vulnerabilities(
            assets,
            vulnerabilities,
            total_assets,
            total_vulnerabilities,
            has_next_page=bool(next_run_page),
            snapshot_id=snapshot_id,
        )
    except RECOVERABLE_PAGE_ERRORS as e:  # pylint: disable=catching-non-exception
        return handle_assets_page_error(e, last_run, committed_run)
    except Exception as e:
        log_unexpected_assets_error(e, committed_run)
        raise
    finally:
        if raw_response is not None:
            raw_response.close()

    demisto.debug(f"[Assets By QIDs] Finished page. {total_assets=}, {total_vulnerabilities=}, last page: {not next_run_page}.")
    if not next_run_page:
        demisto.updateModuleHealth({"assetsPulled": total_assets})
        return dict(DEFAULT_LAST_ASSETS_RUN), False
    return (
        build_next_last_run(
            "assets", next_run_page, total_assets, since_datetime, snapshot_id, total_vulnerabilities=total_vulnerabilities
        ),
        False,
    )


def get_qid_for_cve(client: Client, cve: str, cloud_agent_scan_type: str | None = None) -> CommandResults:
    """
    This function retrieves the Qualys QID (Qualys ID) associated with a specified CVE.
    """

    demisto.debug(f"Start getting qids for the given {cve=}")

    response = client.get_qid_for_cve(cve=cve, cloud_agent_scan_type=cloud_agent_scan_type)
    # Parse XML response
    root = ElementTree.fromstring(response.content)

    # Extract QID(s)
    qids = []
    for vuln in root.findall(".//VULN"):
        qid_elem = vuln.find("QID")
        if qid_elem is not None:
            qids.append(qid_elem.text)

    return CommandResults(
        readable_output=f"The QID: {qids=} from Qualys for the given {cve=}", outputs=qids, outputs_prefix="Qualys.QID"
    )


def fetch_events(
    client: Client,
    last_run,
    first_fetch_time,
    fetch_function,
    newest_event_field,
    next_page_field,
    previous_run_time_field,
    max_fetch: Optional[int] = 0,
):
    """Fetches activity logs and host list detections
    Args:
        client: Qualys client
        last_run: last fetch time
        first_fetch_time: when start to fetch from
        fetch_function: function that gets the events
        max_fetch: max number of items to return (0 to return all)
        newest_event_field
        next_page_field
        previous_run_time_field
    Return:
        next_last_run: where to fetch from next time
        event: events to push to xsiam
    """
    demisto.debug(f"Starting fetch for {fetch_function.__name__}, last run: {last_run}")
    newest_event_time = last_run.get(newest_event_field) if last_run else None
    next_page = last_run.get(next_page_field)
    previous_time_field = last_run.get(previous_run_time_field)

    if not newest_event_time:
        newest_event_time = first_fetch_time

    time_to_fetch = newest_event_time if not next_page else previous_time_field

    events, new_next_run = fetch_function(client, time_to_fetch, max_fetch, next_page)

    updated_next_run = {previous_run_time_field: time_to_fetch}
    new_next_page = new_next_run.get(next_page_field)

    # if the fetch is not during the pagination (fetched without next_page)
    if not next_page:
        # update the newest event
        updated_next_run[newest_event_field] = new_next_run.get(newest_event_field)

    # update if there is next page and this fetch is not over
    updated_next_run[next_page_field] = new_next_page

    if last_fetch_time := new_next_run.get(HOST_LAST_FETCH):
        updated_next_run[HOST_LAST_FETCH] = last_fetch_time

    demisto.info(f"Sending {len(events)} to XSIAM. updated_next_run={updated_next_run}.")
    return updated_next_run, events


def get_activity_logs_events_command(client: Client, args, first_fetch_time):
    """
    Args:
        client: Qualys client
        args: Demisto args for this command: limit and since_datetime
        first_fetch_time: first fetch time
    Retuns:
        Command results with activity logs

    """
    limit = arg_to_number(args.get("limit", 50))
    offset = arg_to_number(args.get("offset", 0))
    since_datetime = arg_to_datetime(args.get("since_datetime"))
    since_datetime = since_datetime.strftime(DATE_FORMAT) if since_datetime else first_fetch_time
    activity_logs_events, _ = get_activity_logs_events(
        client=client,
        since_datetime=since_datetime,
        max_fetch=0,
    )
    limited_activity_logs_events = activity_logs_events[offset : limit + offset]  # type: ignore[index,operator]
    activity_logs_hr = tableToMarkdown(name="Activity Logs", t=limited_activity_logs_events)
    results = CommandResults(
        readable_output=activity_logs_hr,
        raw_response=limited_activity_logs_events,
    )

    return limited_activity_logs_events, results


def test_module(client: Client, params: dict[str, Any], first_fetch_time: str) -> str:
    """
    Tests API connectivity and authentication'
    When 'ok' is returned it indicates the integration works like it is supposed to and connection to the service is
    successful.
    Raises exceptions if something goes wrong.
    Args:
        client (Client): HelloWorld client to use.
        params (Dict): Integration parameters.
        first_fetch_time (int): The first fetch time as configured in the integration params.
    Returns:
        str: 'ok' if test passed, anything else will raise an exception and will fail the test.
    """
    is_fetch_events = params.get("isFetchEvents") or False
    is_fetch_assets = params.get("isFetchAssets") or False

    if is_fetch_assets or is_fetch_events:
        if is_fetch_events:
            fetch_events(
                client=client,
                last_run={},
                first_fetch_time=first_fetch_time,
                max_fetch=1,
                fetch_function=get_activity_logs_events,
                newest_event_field=ACTIVITY_LOGS_NEWEST_EVENT_DATETIME,
                next_page_field=ACTIVITY_LOGS_NEXT_PAGE,
                previous_run_time_field=ACTIVITY_LOGS_SINCE_DATETIME_PREV_RUN,
            )
        if is_fetch_assets:
            since_datetime = arg_to_datetime("1 hour").strftime(ASSETS_DATE_FORMAT)  # type: ignore[union-attr]
            get_host_list_detections_events(client=client, since_datetime=since_datetime, limit=1, is_test=True)
    else:
        build_args_dict({"launched_after_datetime": TEST_FROM_DATE}, COMMANDS_ARGS_DATA["test-module"], False)
        client.command_http_request(COMMANDS_API_DATA["test-module"])

    return "ok"


@logger
def qualys_command_flow_manager(
    client: Client, args: dict[str, str], command_name: str, command_methods: dict[str, Callable]
) -> Optional[CommandResults]:
    """
    Args:
        client: Client object for making a http request
        args: Dictionary of the arguments entered by the user for the command
        command_name: string of the command name
        command_methods: Dictionary of handler and output builder of the specific command
    Returns:
        Results received by the command or None if it's a file download
    Raises:
        DemistoException: will be raised when request to Qualys API failed
    """

    # handle asset tag command parameters for HTTP request
    if command_name in TAG_ASSET_COMMANDS_API_DATA:
        handle_asset_tag_request_parameters(args, command_name)

        # args_values is passed in this code as 'params' in _http_request function (generated in build_args_dict function).
        # because asset tag requests pass their arguments through request body rather than parameters in the URL suffix,
        # args_values is Nulled in this case.
        result = client.command_http_request(TAG_ASSET_COMMANDS_API_DATA[command_name])
    else:
        # Build the API and internal arguments of the command
        build_args_dict(args, COMMANDS_ARGS_DATA[command_name], False)
        build_args_dict(args, COMMANDS_ARGS_DATA[command_name], True)

        # Validate input provided by the user
        input_validation(command_name)

        # Make an API request
        result = client.command_http_request(COMMANDS_API_DATA[command_name])

    # Call the command's handler
    handled_result = command_methods["result_handler"](result, command_name)

    if command_methods.get("output_builder"):
        if is_empty_result(handled_result):
            return CommandResults(raw_response=result, readable_output="No items found")

        # Call the command's output builder
        outputs, readable_output = command_methods["output_builder"](
            handled_result=handled_result, command_parse_and_output_data=COMMANDS_PARSE_AND_OUTPUT_DATA[command_name]
        )
        if not COMMANDS_CONTEXT_DATA[command_name]["context_prefix"]:
            outputs, result = None, None
        return CommandResults(
            outputs_prefix=COMMANDS_CONTEXT_DATA[command_name]["context_prefix"],
            outputs_key_field=COMMANDS_CONTEXT_DATA[command_name]["context_key"],
            outputs=outputs,
            raw_response=result,
            readable_output=readable_output,
        )
    else:
        # No need to build output
        return handled_result


def fetch_assets_and_vulnerabilities_by_date(client: Client, last_run: dict[str, Any]) -> None:
    """
    Fetches host detections (assets) by VM scan date and vulnerabilities by last modified date in two separate stages.

    Each run handles one stage, saved in ``last_run["stage"]``. A full cycle is: all assets pages, then vulnerabilities,
    then back to assets.

    Assets stage (``fetch_and_send_assets_streamed``), one page of up to ``limit`` hosts per run:
        - The page is streamed in batches of whole hosts, closed at ``ASSETS_COMMIT_HOSTS_BATCH_SIZE`` hosts or
          ``ASSETS_COMMIT_DETECTIONS_BATCH_SIZE`` detections (a host is never split). Each batch's rows are sent into
          the cycle's assets snapshot (unsealed) and the last run is saved right away with ``next_page`` = last host ID + 1.
          ``id_min`` is inclusive, so this cursor is the first unsent host. This relies on Qualys returning hosts in
          ascending ID order, which matches observed behavior but is not stated in the Qualys API documentation.
        - On any error mid-page (dropped connection, cut-off XML, failed send), the last commit is kept and the run ends
          normally. The next run resumes from that cursor with the same ``snapshot_id``, so committed hosts are not
          sent again. Hosts after the last commit are requested again; only a batch whose send failed partway can
          reach XSIAM twice.
        - If nothing was committed in a run, the next run starts immediately and:
            - Concurrency-limit error (HTTP 409, Error Code 1960, after the in-run retries): counts toward
              ``consecutive_failures``; the ``limit`` is kept, since the page size is not the cause.
            - Request timeout: the ``limit`` is halved without counting. Once the ``limit`` is already 1, the timeout
              counts toward ``consecutive_failures`` instead.
            - Any other recoverable error before the first commit: counts toward ``consecutive_failures`` and halves
              the ``limit``.
        - Only the errors in ``RECOVERABLE_PAGE_ERRORS`` are handled this way. Any other error (likely a code bug) is
          raised right away; commits made earlier in the run are kept.
        - Any commit resets ``consecutive_failures``. After ``ASSETS_MAX_CONSECUTIVE_FAILURES`` counted runs in a row,
          the fetch raises so the failure is visible.
        - On the last page, the final send seals the snapshot with the cumulative total and the stage moves to
          "vulnerabilities".

    Vulnerabilities stage (``fetch_and_send_vulnerabilities_streamed``), all vulnerabilities in one run:
        - One request for everything modified since ``since_datetime``, sent in batches of
          ``VULNERABILITIES_SEND_BATCH_SIZE`` into a new snapshot that is sealed on the last send.
        - This stage is not incremental. On an error the exception propagates and the last run is not updated, so the
          next run retries the whole stage with a new ``snapshot_id``. The partial snapshot is never sealed; this
          assumes XSIAM does not expose a snapshot that was never sealed.

    Args:
        client (Client): Qualys client.
        last_run (dict): Last assets run dictionary.
    """
    fetch_stage = last_run.get("stage", "assets")
    demisto.debug(
        f"[Fetch Assets By Date] Starting fetch by date: assets (host detections by VM scan date) page by page, then all "
        f"vulnerabilities by last modified date. {fetch_stage=}, next_page={last_run.get('next_page')}, "
        f"limit={last_run.get('limit', HOST_LIMIT)}, consecutive_failures={last_run.get('consecutive_failures', 0)}."
    )

    if fetch_stage == "assets":
        demisto.debug(f"Starting fetch for assets, {EXECUTION_START_TIME=}")

        # Fetch, parse, and send one page in bounded batches (peak memory ~O(batch), not O(page)).
        # The run is bounded by the request's connect/read timeouts, and progress is saved after every batch.
        new_last_run, set_new_limit = fetch_and_send_assets_streamed(client, last_run)
        demisto.debug("[Fetch Assets] Finished streamed fetch for assets.")

        # Nothing was committed in this run (request timeout or a failure before the first commit, other than a
        # concurrency-limit error); make the next API call smaller.
        if set_new_limit:
            demisto.debug(
                f"[Fetch Assets] Reducing limit for assets next run since nothing was committed in this run. "
                f"Elapsed time: {time.time() - EXECUTION_START_TIME}."
            )
            new_last_run = set_assets_last_run_with_new_limit(new_last_run, new_last_run.get("limit", HOST_LIMIT))

        demisto.setAssetsLastRun(new_last_run)

    elif fetch_stage == "vulnerabilities":
        new_last_run = fetch_and_send_vulnerabilities_streamed(client, last_run)
        demisto.setAssetsLastRun(new_last_run)

    demisto.debug(f"Finished fetch assets and vulnerabilities run (by date). Set last assets run: {new_last_run}")


def fetch_assets_and_vulnerabilities_by_qids(client: Client, last_run: dict[str, Any]) -> None:
    """
    Fetches host detections (assets) by VM scan date and the vulnerabilities of their Qualys IDs (QIDs) in one stage.

    Each run handles one page of up to ``limit`` hosts (``fetch_and_send_assets_and_vulnerabilities_by_qids``). A full
    cycle is all assets pages; assets and vulnerabilities share one ``snapshot_id`` per cycle.

    Per page:
        - The page is streamed in batches of whole hosts, closed at ``ASSETS_COMMIT_HOSTS_BATCH_SIZE`` hosts or
          ``ASSETS_COMMIT_DETECTIONS_BATCH_SIZE`` detections (a host is never split). For every batch:
            1. Their asset rows are built (one row per detection).
            2. Their QIDs that were not fetched yet in this run are fetched from the knowledge base (in chunks of
               ``QIDS_BATCH_SIZE``). This happens before any send, so a failed fetch sends nothing for the batch.
            3. The asset rows and the vulnerabilities are sent into their snapshots (unsealed, ``items_count=1``).
            4. The last run is saved right away with ``next_page`` = last host ID + 1 and the cumulative
               ``total_assets`` / ``total_vulnerabilities``. ``id_min`` is inclusive, so this cursor is the first
               unsent host. This relies on Qualys returning hosts in ascending ID order, which matches observed
               behavior but is not stated in the Qualys API documentation.
        - The remaining hosts of the page are sent the same way at the end of the page.

    Vulnerabilities duplication:
        - The fetched QIDs are kept in memory for the current run only. Within a page each QID is sent once; a QID
          that appears on several pages is sent again on each of them, and ``total_vulnerabilities`` counts every
          row sent.
        - A run that resumes mid-page (after a failure) starts with an empty set, so it can re-send vulnerabilities
          already sent earlier on that page.

    End of cycle:
        - On the last page, the final send seals both snapshots with the cumulative totals. If a final list is empty,
          ``close_snapshot_if_empty`` sends an empty row (``[{}]``) and counts it, so the snapshot still seals. This is
          common for vulnerabilities, since the last hosts of a cycle often bring no new QIDs.
        - Module health reports the cycle's total assets, and the last run is reset to ``DEFAULT_LAST_ASSETS_RUN``.

    Failure handling (same as the by-date assets stage):
        - On any error mid-page (dropped connection, cut-off XML, failed knowledge-base request, failed send), the last
          commit is kept and the run ends normally. The next run resumes from that cursor with the same
          ``snapshot_id``. Hosts after the last commit are requested again; only a batch whose send failed partway can
          reach XSIAM twice.
        - If nothing was committed in a run, the next run starts immediately and:
            - Concurrency-limit error (HTTP 409, Error Code 1960, after the in-run retries) on the host list or the
              knowledge-base request: counts toward ``consecutive_failures``; the ``limit`` is kept.
            - Host list request timeout: the ``limit`` is halved without counting. Once the ``limit`` is already 1,
              the timeout counts toward ``consecutive_failures`` instead.
            - Any other recoverable error before the first commit: counts toward ``consecutive_failures`` and halves
              the ``limit``.
        - Any commit resets ``consecutive_failures``. After ``ASSETS_MAX_CONSECUTIVE_FAILURES`` counted runs in a row,
          the fetch raises so the failure is visible.
        - Only the errors in ``RECOVERABLE_PAGE_ERRORS`` are handled this way. Any other error (likely a code bug) is
          raised right away; commits made earlier in the run are kept.
        - The run is bounded by the request's connect/read timeouts, and progress is saved after every batch.

    Args:
        client (Client): Qualys client.
        last_run (dict): Last assets run dictionary.
    """
    demisto.debug(
        f"[Fetch Assets By QIDs] Starting fetch by QIDs: one page of assets (host detections by VM scan date) with the "
        f"vulnerabilities of their QIDs. next_page={last_run.get('next_page')}, limit={last_run.get('limit', HOST_LIMIT)}, "
        f"consecutive_failures={last_run.get('consecutive_failures', 0)}, {EXECUTION_START_TIME=}."
    )

    new_last_run, set_new_limit = fetch_and_send_assets_and_vulnerabilities_by_qids(client, last_run)

    # Nothing was committed in this run (request timeout or a failure before the first commit, other than a
    # concurrency-limit error); make the next API call smaller.
    if set_new_limit:
        demisto.debug("[Fetch Assets By QIDs] Reducing limit for assets next run since nothing was committed in this run.")
        new_last_run = set_assets_last_run_with_new_limit(new_last_run, new_last_run.get("limit", HOST_LIMIT))

    demisto.setAssetsLastRun(new_last_run)
    demisto.debug(f"Finished fetch assets and vulnerabilities run (by QIDs). Set last assets run: {new_last_run}")


""" MAIN FUNCTION """


def main():  # pragma: no cover
    params = demisto.params()
    args = demisto.args()
    command = demisto.command()

    base_url = params.get("url")
    verify_certificate = not params.get("insecure", False)
    proxy = params.get("proxy", False)
    username = params.get("credentials").get("identifier")
    password = params.get("credentials").get("password")
    fetch_vulnerabilities_behavior = params["fetch_vulnerabilities_behavior"]

    commands_methods: dict[str, dict[str, Callable]] = {
        # *** Commands with unparsed response as output ***
        "qualys-purge-scan-host-data": {
            "result_handler": handle_general_result,
            "output_builder": build_unparsed_output,
        },
        "qualys-pc-scan-launch": {
            "result_handler": handle_general_result,
            "output_builder": build_multiple_values_parsed_output,
        },
        "qualys-pc-scan-manage": {
            "result_handler": handle_general_result,
            "output_builder": build_unparsed_output,
        },
        "qualys-ip-restricted-list": {
            "result_handler": handle_general_result,
            "output_builder": build_ip_list_output,
        },
        "qualys-host-excluded-manage": {
            "result_handler": handle_general_result,
            "output_builder": build_ip_list_from_single_value,
        },
        "qualys-report-template-list": {
            "result_handler": handle_general_result,
            "output_builder": build_unparsed_output,
        },
        "qualys-virtual-host-manage": {
            "result_handler": handle_general_result,
            "output_builder": build_unparsed_output,
        },
        # *** Commands with key value pair as output ***
        "qualys-report-cancel": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-report-delete": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-scorecard-launch": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-scheduled-report-launch": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-report-launch-map": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-report-launch-scan-based-findings": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-report-launch-host-based-findings": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-report-launch-patch": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-report-launch-remediation": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-report-launch-compliance": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-report-launch-compliance-policy": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-asset-group-add": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-asset-group-edit": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-asset-group-delete": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-schedule-scan-create": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-schedule-scan-update": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        "qualys-schedule-scan-delete": {
            "result_handler": handle_general_result,
            "output_builder": build_one_value_parsed_output,
        },
        # *** Commands which need parsing with multiple values ***
        "qualys-report-list": {
            "result_handler": handle_report_list_result,
            "output_builder": build_multiple_values_parsed_output,
        },
        "qualys-vm-scan-list": {
            "result_handler": handle_general_result,
            "output_builder": build_multiple_values_parsed_output,
        },
        "qualys-vm-scan-launch": {
            "result_handler": handle_general_result,
            "output_builder": build_multiple_values_parsed_output,
        },
        "qualys-scap-scan-list": {
            "result_handler": handle_general_result,
            "output_builder": build_multiple_values_parsed_output,
        },
        "qualys-pc-scan-list": {
            "result_handler": handle_general_result,
            "output_builder": build_multiple_values_parsed_output,
        },
        "qualys-schedule-scan-list": {
            "result_handler": handle_general_result,
            "output_builder": build_multiple_values_parsed_output,
        },
        "qualys-host-list": {
            "result_handler": handle_general_result,
            "output_builder": build_multiple_values_parsed_output,
        },
        "qualys-virtual-host-list": {
            "result_handler": handle_general_result,
            "output_builder": build_multiple_values_parsed_output,
        },
        "qualys-vulnerability-list": {
            "result_handler": handle_general_result,
            "output_builder": build_multiple_values_parsed_output,
        },
        "qualys-group-list": {
            "result_handler": handle_general_result,
            "output_builder": build_multiple_values_parsed_output,
        },
        "qualys-scheduled-report-list": {
            "result_handler": handle_general_result,
            "output_builder": build_multiple_values_parsed_output,
        },
        "qualys-time-zone-code": {
            "result_handler": handle_general_result,
            "output_builder": build_multiple_values_parsed_output,
        },
        # *** Commands with no output ***
        "qualys-report-fetch": {
            "result_handler": handle_fetch_result,
        },
        # *** Commands with a single text as output ***
        "qualys-ip-restricted-manage": {
            "result_handler": handle_general_result,
            "output_builder": build_single_text_output,
        },
        "qualys-ip-add": {
            "result_handler": handle_general_result,
            "output_builder": build_single_text_output,
        },
        "qualys-ip-update": {
            "result_handler": handle_general_result,
            "output_builder": build_single_text_output,
        },
        "qualys-host-update": {
            "result_handler": handle_general_result,
            "output_builder": build_single_text_output,
        },
        "qualys-update-unix-record": {
            "result_handler": handle_general_result,
            "output_builder": build_single_text_output,
        },
        # *** Commands that have lists of ips as outputs ***
        "qualys-ip-list": {
            "result_handler": handle_general_result,
            "output_builder": build_ip_list_output,
        },
        "qualys-host-excluded-list": {
            "result_handler": handle_general_result,
            "output_builder": build_ip_list_output,
        },
        # *** Commands with multiple @value and #text as output ***
        "qualys-pc-scan-fetch": {
            "result_handler": handle_general_result,
            "output_builder": build_text_value_pairs_parsed_output,
        },
        # *** Commands with multiple pre-made text options as output ***
        "qualys-vm-scan-action": {
            "result_handler": handle_general_result,
            "output_builder": build_multiple_text_options_output,
        },
        # *** Commands that need a change of the key names ***
        "qualys-vm-scan-fetch": {
            "result_handler": handle_general_result,
            "output_builder": build_changed_names_output,
        },
        # *** Host List Detection
        "qualys-host-list-detection": {
            "result_handler": handle_general_result,
            "output_builder": build_host_list_detection_outputs,
        },
        # *** Tag related commands ***
        "qualys-asset-tag-list": {
            "result_handler": handle_asset_tag_result,
            "output_builder": build_tag_asset_output,
        },
        "qualys-asset-tag-create": {
            "result_handler": handle_asset_tag_result,
            "output_builder": build_tag_asset_output,
        },
        "qualys-asset-tag-update": {
            "result_handler": handle_asset_tag_result,
            "output_builder": build_tag_asset_output,
        },
        "qualys-asset-tag-delete": {
            "result_handler": handle_asset_tag_result,
            "output_builder": build_tag_asset_output,
        },
        "qualys-update-vmware-record": {
            "result_handler": handle_asset_tag_result,
            "output_builder": build_single_text_output,
        },
        "qualys-update-vcenter-record": {
            "result_handler": handle_asset_tag_result,
            "output_builder": build_single_text_output,
        },
        "qualys-vcenter-esxi-mapped-record-list": {
            "result_handler": handle_general_result,
            "output_builder": build_unparsed_output,
        },
        "qualys-vcenter-esxi-mapped-record-import": {
            "result_handler": handle_asset_tag_result,
            "output_builder": build_single_text_output,
        },
        "qualys-vcenter-esxi-mapped-record-purge": {
            "result_handler": handle_asset_tag_result,
            "output_builder": build_single_text_output,
        },
    }

    demisto.debug(f"Command being called is {command}")
    try:
        headers: dict = {"X-Requested-With": "Cortex"}
        client = Client(
            base_url=base_url, username=username, password=password, verify=verify_certificate, headers=headers, proxy=proxy
        )

        first_fetch_datetime: datetime = arg_to_datetime(  # type: ignore[assignment]
            arg=params.get("first_fetch", "3 days"), arg_name="First fetch time", required=True
        )
        first_fetch_str = first_fetch_datetime.strftime(DATE_FORMAT)

        if command == "test-module":
            text_res = test_module(client, params, first_fetch_str)
            return_results(text_res)

        elif command == "qualys-get-events":
            should_push_events = argToBoolean(args.get("should_push_events", False))
            events, results = get_activity_logs_events_command(client, args, first_fetch_str)
            return_results(results)
            if should_push_events:
                send_events_to_xsiam(events, vendor=VENDOR, product=PRODUCT)

        elif command == "qualys-get-assets":
            should_push_events = argToBoolean(args.get("should_push_assets", False))
            qid = args.get("qid")
            since_datetime = arg_to_datetime("1 hour").strftime(ASSETS_DATE_FORMAT)  # type: ignore[union-attr]
            assets, _, _ = get_host_list_detections_events(client=client, since_datetime=since_datetime, limit=1, qid=qid)
            if should_push_events:
                # The streaming send clears the list it is given; send a copy so `assets` stays intact for the output.
                send_assets_and_vulnerabilities_to_xsiam(list(assets), vendor=VENDOR, product="host_detections")

            readable_output = tableToMarkdown(name="Assets from Qualys:", t=assets)

            return_results(
                CommandResults(
                    readable_output=readable_output,
                    outputs=assets,
                    outputs_prefix="Qualys.Assets",
                    outputs_key_field="ID",
                )
            )

        elif command == "qualys-get-quid-by-cve":
            return_results(
                get_qid_for_cve(client=client, cve=args["cve"], cloud_agent_scan_type=args.get("cloud_agent_scan_type"))
            )

        elif command == "fetch-events":
            last_run = demisto.getLastRun()
            max_fetch_activity_logs = arg_to_number(params.get("max_fetch_activity_logs", 0))
            logs_next_run, activity_logs_events = fetch_events(
                client=client,
                last_run=last_run,
                newest_event_field=ACTIVITY_LOGS_NEWEST_EVENT_DATETIME,
                next_page_field=ACTIVITY_LOGS_NEXT_PAGE,
                previous_run_time_field=ACTIVITY_LOGS_SINCE_DATETIME_PREV_RUN,
                fetch_function=get_activity_logs_events,
                first_fetch_time=first_fetch_str,
                max_fetch=max_fetch_activity_logs,
            )
            send_events_to_xsiam(activity_logs_events, vendor=VENDOR, product=PRODUCT)

            # saves next_run for the time fetch-events is invoked
            demisto.setLastRun(logs_next_run)

        elif command == "fetch-assets":
            last_run = demisto.getAssetsLastRun()
            demisto.debug(f"Got last assets run: {last_run}")
            demisto.debug(f"Fetch vulnerabilites behavior is set to: {fetch_vulnerabilities_behavior}")
            if fetch_vulnerabilities_behavior == "Fetch by unique QIDs of assets":
                fetch_assets_and_vulnerabilities_by_qids(client, last_run)
            else:
                fetch_assets_and_vulnerabilities_by_date(client, last_run)

        elif command in commands_methods:
            return_results(qualys_command_flow_manager(client, args, command, commands_methods[command]))

        else:
            raise NotImplementedError(f"Unknown command {command}")

    except Exception as e:
        demisto.error(traceback.format_exc())  # print the traceback
        return_error(f"Failed to execute {command} command.\nError:\n{str(e)}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
