import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
from CommonServerUserPython import *  # noqa: F401

import json
import re
import traceback
import urllib3
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

urllib3.disable_warnings()

MAX_RETRIES = 5
BACKOFF_FACTOR = 1.0

# POST /investigation/{id} honors pageSize but IGNORES page. Verified against XSOAR 6,
# XSOAR 8 and XSIAM: at pageSize=2, page=0 and page=1 return the same two entries on all
# three. Looping over page would re-read the same batch and duplicate entries, so this is a
# single request. pageSize returns the NEWEST n entries (XSOAR 6 investigation 681618 has
# 19 entries; pageSize=2 returned entries 18 and 19), so the value must stay high enough to
# cover the whole War Room. An empty body returned every entry on all three, making this a
# guard against a server-side default rather than a fix for observed truncation.
WAR_ROOM_PAGE_SIZE = 1000

# The XSOAR incident ID is only present in the alert description, which is not filterable,
# so find_alert_by_xsoar_id has to page and match client-side. This is the XSIAM
# get_alerts_multi_events API, which pages properly via search_from/search_to.
ALERT_SEARCH_PAGE_SIZE = 100
ALERT_SEARCH_MAX_PAGES = 20


def fetch_investigation_entries(http_request: Callable, url_suffix: str) -> list:
    """Read every entry from POST /investigation/{id}."""
    try:
        response = http_request(
            method="POST",
            url_suffix=url_suffix,
            json_data={"pageSize": WAR_ROOM_PAGE_SIZE},
        )
    except Exception as e:
        # An incident that was never investigated has no War Room at all, and the server
        # answers 400 {"id":"noInv"}. That is an empty War Room, not a sync failure.
        message = str(e)
        if "noInv" in message or "Could not find investigation" in message:
            demisto.debug(f"No investigation exists for {url_suffix}; treating as an empty War Room.")
            return []
        raise
    entries = (response or {}).get("entries") or []
    if len(entries) >= WAR_ROOM_PAGE_SIZE:
        # page is not supported, so there is no way to fetch the remainder.
        demisto.info(
            f"{url_suffix} returned {len(entries)} entries, at or above the {WAR_ROOM_PAGE_SIZE} "
            "page size; the War Room may be truncated."
        )
    return entries


SEVERITY_MAP = {
    0: "Low",
    1: "Low",
    2: "Medium",
    3: "High",
    4: "Critical",
}

XSIAM_RESOLUTION_MAP = {
    "resolved": "resolved_true_positive",
    "false positive": "resolved_false_positive",
    "duplicate": "resolved_duplicate",
    "other": "resolved_other",
}


ENTRY_TYPE_MAP = {1: "Standard", 3: "File", 4: "Error", 12: "Widget", 15: "Map"}

# War Room entries that carry an attachment. Their "contents" is empty, so they have to be
# matched on type rather than on having text.
FILE_ENTRY_TYPE = 3


class XSIAMClient(BaseClient):
    def __init__(self, base_url: str, api_key: str, api_key_id: str, verify: bool, proxy: bool):
        headers = {
            "x-xdr-auth-id": api_key_id,
            "Authorization": api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        super().__init__(base_url=base_url, verify=verify, proxy=proxy, headers=headers)

    def _http_request(self, *args, **kwargs) -> Any:  # type: ignore[override]
        kwargs.setdefault("retries", MAX_RETRIES)
        kwargs.setdefault("backoff_factor", BACKOFF_FACTOR)
        kwargs.setdefault("status_list_to_retry", [429])
        return super()._http_request(*args, **kwargs)

    def insert_parsed_alerts(self, alerts: list) -> dict:
        body = {"request_data": {"alerts": alerts}}
        demisto.debug(f"Inserting {len(alerts)} parsed alert(s) into XSIAM")
        return self._http_request(
            method="POST",
            url_suffix="/public_api/v1/alerts/insert_parsed_alerts",
            json_data=body,
        )

    def find_alert_by_xsoar_id(self, xsoar_incident_id: str) -> dict | None:
        # The XSOAR incident ID lives inside the alert description, which is not a filterable
        # field, so the match has to happen client-side. Page rather than scanning only the
        # newest ALERT_SEARCH_PAGE_SIZE alerts, or any older incident is unreachable.
        for page in range(ALERT_SEARCH_MAX_PAGES):
            search_from = page * ALERT_SEARCH_PAGE_SIZE
            body = {
                "request_data": {
                    "filters": [
                        {
                            "field": "alert_source",
                            "operator": "in",
                            "value": ["Palo Alto Networks - XSOAR"],
                        },
                    ],
                    "search_from": search_from,
                    "search_to": search_from + ALERT_SEARCH_PAGE_SIZE,
                    "sort": {
                        "field": "creation_time",
                        "keyword": "desc",
                    },
                }
            }
            response = self._http_request(
                method="POST",
                url_suffix="/public_api/v1/alerts/get_alerts_multi_events",
                json_data=body,
            )
            alerts = response.get("reply", {}).get("alerts", [])
            for alert in alerts:
                description = alert.get("description", "")
                if not description:
                    events = alert.get("events", [])
                    if events:
                        description = events[0].get("alert_description", "")
                if extract_alert_field(description, "XSOAR Incident ID") == str(xsoar_incident_id):
                    return alert
            if len(alerts) < ALERT_SEARCH_PAGE_SIZE:
                return None
        demisto.info(f"Reached the {ALERT_SEARCH_MAX_PAGES}-page cap searching for XSOAR incident {xsoar_incident_id}.")
        return None

    def insert_war_room_entry(self, investigation_id: str, data: str) -> dict:
        return self._http_request(
            method="POST",
            url_suffix="/xsoar/entry",
            json_data={"investigationId": investigation_id, "data": data},
        )

    def upload_war_room_file(self, investigation_id: str, filename: str, content: bytes) -> dict:
        # The investigation ID goes in the path; posting to a bare /xsoar/entry/upload is a 405.
        # Content-Type is dropped so requests can set multipart/form-data with its own boundary.
        headers = {k: v for k, v in (self._headers or {}).items() if k.lower() != "content-type"}
        return self._http_request(
            method="POST",
            url_suffix=f"/xsoar/entry/upload/{investigation_id}",
            headers=headers,
            files={"file": (filename, content)},
        )

    def get_war_room_entries(self, investigation_id: str) -> list:
        return fetch_investigation_entries(self._http_request, f"/xsoar/investigation/{investigation_id}")

    def get_alerts(self, search_from: int = 0, search_to: int = 100) -> dict:
        body = {
            "request_data": {
                "filters": [
                    {
                        "field": "alert_source",
                        "operator": "in",
                        "value": ["Palo Alto Networks - XSOAR"],
                    },
                    {
                        "field": "resolution_status",
                        "operator": "in",
                        "value": ["STATUS_010_NEW", "STATUS_020_UNDER_INVESTIGATION"],
                    },
                ],
                "search_from": search_from,
                "search_to": search_to,
                "sort": {
                    "field": "creation_time",
                    "keyword": "asc",
                },
            }
        }
        return self._http_request(
            method="POST",
            url_suffix="/public_api/v1/alerts/get_alerts_multi_events",
            json_data=body,
        )

    def update_alerts(self, alert_ids: list, resolution_status: str, comment: str = "") -> dict:
        update_data: dict[str, str] = {"status": resolution_status}
        if comment:
            update_data["comment"] = comment
        body = {
            "request_data": {
                "alert_id_list": alert_ids,
                "update_data": update_data,
            }
        }
        return self._http_request(
            method="POST",
            url_suffix="/public_api/v1/alerts/update_alerts",
            json_data=body,
        )


class XSOARClient(BaseClient):
    def __init__(
        self,
        base_url: str,
        api_key: str,
        verify: bool,
        proxy: bool,
        api_key_id: str = "",
    ):
        headers: dict[str, str] = {
            "Authorization": api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if api_key_id:
            headers["x-xdr-auth-id"] = api_key_id
        self._is_xsoar8 = bool(api_key_id)
        super().__init__(base_url=base_url, verify=verify, proxy=proxy, headers=headers)

    def _incident_url_suffix(self, path: str) -> str:
        if self._is_xsoar8:
            return f"/xsoar/public/v1{path}"
        return path

    def get_war_room_entries(self, incident_id: str) -> list:
        url_suffix = self._incident_url_suffix(f"/investigation/{incident_id}")
        return fetch_investigation_entries(self._http_request, url_suffix)

    def download_entry_file(self, entry_id: str) -> bytes:
        # entry_id is the composite "<n>@<investigation>" form carried on the entry itself.
        return self._http_request(
            method="GET",
            url_suffix=self._incident_url_suffix(f"/entry/download/{entry_id}"),
            resp_type="content",
        )

    def search_incidents(
        self,
        query: str = "",
        size: int = 100,
        page: int = 0,
        from_date: str | None = None,
        to_date: str | None = None,
    ) -> list:
        filter_body: dict[str, Any] = {}
        if query:
            filter_body["query"] = query
        if from_date:
            filter_body["fromDate"] = from_date
        if to_date:
            filter_body["toDate"] = to_date

        body: dict[str, Any] = {
            "filter": filter_body,
            "page": page,
            "size": size,
            "sort": [{"field": "created", "asc": True}],
        }
        response = self._http_request(
            method="POST",
            url_suffix=self._incident_url_suffix("/incidents/search"),
            json_data=body,
        )
        return response.get("data") or []


def map_severity(xsoar_severity: int, elevate_low: bool = False) -> str:
    severity = SEVERITY_MAP.get(xsoar_severity, "Low")
    if elevate_low and severity == "Low":
        return "Medium"
    return severity


def parse_date_to_epoch_ms(date_str: str | None) -> int:
    if not date_str:
        return int(datetime.now(tz=UTC).timestamp() * 1000)
    try:
        dt = arg_to_datetime(date_str)
        if dt:
            return int(dt.timestamp() * 1000)
    except Exception:
        demisto.debug(f"Failed to parse date string: {date_str}")
    return int(datetime.now(tz=UTC).timestamp() * 1000)


def build_description(incident: dict) -> str:
    # Mirrors CommonServerPython IncidentStatus: PENDING=0, ACTIVE=1, DONE=2, ARCHIVE=3.
    status_names = {0: "Pending", 1: "Active", 2: "Done", 3: "Archive"}
    severity_names = {0: "Unknown", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
    lines: list[str] = []

    lines.append(f"XSOAR Incident ID: {incident.get('id', '')}")
    lines.append(f"Name: {incident.get('name', '')}")
    lines.append(f"Type: {incident.get('type', '')}")
    status_val: int = incident.get("status", 0)
    lines.append(f"Status: {status_names.get(status_val, str(status_val))}")
    sev: int = incident.get("severity", 0)
    lines.append(f"Severity: {severity_names.get(sev, str(sev))}")
    lines.append(f"Owner: {incident.get('owner', '')}")
    lines.append(f"Occurred: {incident.get('occurred', '')}")
    lines.append(f"Created: {incident.get('created', '')}")
    lines.append(f"Modified: {incident.get('modified', '')}")
    lines.append(f"Closed: {incident.get('closed', '')}")
    lines.append(f"Close Reason: {incident.get('closeReason', '')}")
    lines.append(f"Close Notes: {incident.get('closeNotes', '')}")
    lines.append(f"Phase: {incident.get('phase', '')}")
    lines.append(f"Playbook ID: {incident.get('playbookId', '')}")
    lines.append(f"Source Brand: {incident.get('sourceBrand', '')}")
    lines.append(f"Source Instance: {incident.get('sourceInstance', '')}")

    details = incident.get("details", "")
    if details:
        lines.append(f"Details: {details}")
    description = incident.get("description", "")
    if description:
        lines.append(f"Description: {description}")

    labels = incident.get("labels", [])
    if labels:
        lines.append("")
        lines.append("--- Labels ---")
        for label in labels:
            lines.append(f"  {label.get('type', '')}: {label.get('value', '')}")

    custom_fields = incident.get("CustomFields") or {}
    if custom_fields:
        lines.append("")
        lines.append("--- Custom Fields ---")
        for key, val in sorted(custom_fields.items()):
            if val is not None and val != "" and val != [] and val != {}:
                if isinstance(val, (dict, list)):
                    lines.append(f"  {key}: {json.dumps(val, default=str)}")
                else:
                    lines.append(f"  {key}: {val}")

    return "\n".join(lines)


def build_raw_context(incident: dict) -> str:
    skip_keys = {
        "ShardID",
        "allRead",
        "allReadWrite",
        "hasRole",
        "previousAllRead",
        "previousAllReadWrite",
        "previousRoles",
        "dbotCreatedBy",
        "isPlayground",
        "notifyTime",
    }
    filtered = {k: v for k, v in incident.items() if k not in skip_keys and v is not None and v != "" and v != [] and v != {}}
    return json.dumps(filtered, default=str)


def map_incident_to_alert(incident: dict, elevate_low: bool = False, timestamp_offset: int = 0) -> dict:
    event_timestamp = parse_date_to_epoch_ms(incident.get("occurred") or incident.get("created"))
    if timestamp_offset:
        event_timestamp += timestamp_offset * 60 * 1000
    severity = map_severity(incident.get("severity", 0), elevate_low)
    return {
        "product": "XSOAR",
        "vendor": "Palo Alto Networks",
        "local_ip": "0.0.0.0",
        "local_port": 1,
        "remote_ip": "0.0.0.0",
        "remote_port": 1,
        "event_timestamp": event_timestamp,
        "severity": severity,
        "alert_name": incident.get("name", ""),
        "alert_description": build_description(incident),
        "xsoar_incident_id": str(incident.get("id", "")),
        "xsoar_incident_type": incident.get("type", ""),
        "xsoar_incident_owner": incident.get("owner", ""),
        "xsoar_incident_status": str(incident.get("status", "")),
        "xsoar_occurred": incident.get("occurred", ""),
        "xsoar_created": incident.get("created", ""),
        "xsoar_closed": incident.get("closed", ""),
        "xsoar_close_reason": incident.get("closeReason", ""),
        "xsoar_source_brand": incident.get("sourceBrand", ""),
        "xsoar_source_instance": incident.get("sourceInstance", ""),
        "xsoar_raw_context": build_raw_context(incident),
    }


def search_incidents(
    xsoar_client: XSOARClient,
    query: str | None,
    max_incidents: int,
    from_date: str | None = None,
    to_date: str | None = None,
) -> list[dict]:
    all_incidents: list[dict] = []
    page = 0
    while len(all_incidents) < max_incidents:
        batch_size = min(max_incidents - len(all_incidents), 100)
        demisto.debug(f"Searching incidents: page={page}, size={batch_size}, query={query}")
        data = xsoar_client.search_incidents(
            query=query or "",
            size=batch_size,
            page=page,
            from_date=from_date,
            to_date=to_date,
        )
        if not data:
            break
        all_incidents.extend(data)
        if len(data) < batch_size:
            break
        page += 1
    return all_incidents[:max_incidents]


def push_incidents_command(
    xsiam_client: XSIAMClient,
    xsoar_client: XSOARClient,
    args: dict,
    default_query: str | None,
    default_max: int,
    elevate_low: bool = False,
    timestamp_offset: int = 0,
    sync_war_room: bool = False,
) -> CommandResults:
    query = args.get("query") or default_query
    max_incidents = arg_to_number(args.get("max_incidents")) or default_max
    from_date = args.get("from_date")
    to_date = args.get("to_date")

    incidents = search_incidents(xsoar_client, query, max_incidents, from_date, to_date)
    if not incidents:
        return CommandResults(
            readable_output="No incidents found matching the query.",
            outputs_prefix="XSOARExporter.Push",
            outputs={"PushedCount": 0, "Incidents": []},
        )

    alerts = [map_incident_to_alert(inc, elevate_low, timestamp_offset) for inc in incidents]
    xsiam_client.insert_parsed_alerts(alerts)

    pushed_summary = [{"ID": inc.get("id", ""), "Name": inc.get("name", "")} for inc in incidents]
    parts = [
        tableToMarkdown(
            f"Successfully pushed {len(alerts)} incident(s) to XSIAM",
            pushed_summary,
            headers=["ID", "Name"],
        )
    ]

    war_room_total = 0
    war_room_issues: list[dict] = []
    if sync_war_room:
        for inc in incidents:
            inc_id = str(inc.get("id", ""))
            wr = sync_war_room_for_incident(xsiam_client, xsoar_client, inc_id)
            war_room_total += wr["synced"]
            if wr["status"] != "ok" or wr["errors"]:
                war_room_issues.append(
                    {
                        "IncidentID": inc_id,
                        "Status": wr["status"],
                        "Synced": wr["synced"],
                        "Errors": wr["errors"],
                    }
                )
        if war_room_total:
            parts.append(f"\nSynced {war_room_total} War Room entries across {len(incidents)} incident(s).")
        if war_room_issues:
            parts.append(
                tableToMarkdown(
                    "Incidents with incomplete War Room sync",
                    war_room_issues,
                    headers=["IncidentID", "Status", "Synced", "Errors"],
                )
            )

    return CommandResults(
        readable_output="\n".join(parts),
        outputs_prefix="XSOARExporter.Push",
        outputs={
            "PushedCount": len(alerts),
            "Incidents": pushed_summary,
            "WarRoomSynced": war_room_total,
            "WarRoomIssues": war_room_issues,
        },
    )


def push_single_incident_command(
    xsiam_client: XSIAMClient,
    xsoar_client: XSOARClient,
    args: dict,
    elevate_low: bool = False,
    timestamp_offset: int = 0,
    sync_war_room: bool = False,
) -> CommandResults:
    incident_id = args.get("incident_id")
    if not incident_id:
        raise DemistoException("incident_id argument is required.")

    data = xsoar_client.search_incidents(query=f"id:{incident_id}", size=1)
    if not data:
        raise DemistoException(f"Incident {incident_id} not found.")

    incident = data[0]
    alert = map_incident_to_alert(incident, elevate_low, timestamp_offset)
    xsiam_client.insert_parsed_alerts([alert])

    pushed_info = {
        "ID": incident.get("id", ""),
        "Name": incident.get("name", ""),
        "Severity": alert["severity"],
        "AlertName": alert["alert_name"],
    }
    parts = [
        tableToMarkdown(
            f"Successfully pushed incident {incident_id} to XSIAM",
            pushed_info,
            headers=["ID", "Name", "Severity", "AlertName"],
        )
    ]

    war_room_synced = 0
    war_room_status = "ok"
    war_room_errors = 0
    if sync_war_room:
        wr = sync_war_room_for_incident(xsiam_client, xsoar_client, str(incident_id))
        war_room_synced = wr["synced"]
        war_room_status = wr["status"]
        war_room_errors = wr["errors"]
        if war_room_synced:
            parts.append(f"\nSynced {war_room_synced} War Room entries.")
        if war_room_status == "alert_not_found":
            parts.append("\nWar Room sync incomplete: alert not yet available in XSIAM (ingestion delay).")
        elif war_room_status == "war_room_read_failed":
            parts.append("\nWar Room sync incomplete: failed to read War Room entries from XSOAR.")
        if war_room_errors:
            parts.append(f"\nWar Room sync incomplete: {war_room_errors} entries failed to push.")

    pushed_info["WarRoomSynced"] = war_room_synced
    pushed_info["WarRoomStatus"] = war_room_status
    pushed_info["WarRoomErrors"] = war_room_errors
    return CommandResults(
        readable_output="\n".join(parts),
        outputs_prefix="XSOARExporter.Push",
        outputs={"PushedIncident": pushed_info},
    )


def sync_new_incidents_command(
    xsiam_client: XSIAMClient,
    xsoar_client: XSOARClient,
    args: dict,
    default_query: str | None,
    default_max: int,
    elevate_low: bool = False,
    timestamp_offset: int = 0,
    sync_war_room: bool = False,
) -> CommandResults:
    max_incidents = arg_to_number(args.get("max_incidents")) or default_max
    query = args.get("query") or default_query

    ctx = demisto.getIntegrationContext() or {}
    last_id = ctx.get("last_synced_id", 0)
    last_time = ctx.get("last_synced_time", "")

    from_date = args.get("from_date") or last_time or None

    incidents = search_incidents(xsoar_client, query, max_incidents, from_date=from_date)
    if not incidents:
        return CommandResults(
            readable_output=f"No new incidents found (last synced ID: {last_id}).",
            outputs_prefix="XSOARExporter.Sync",
            outputs={"SyncedCount": 0, "Incidents": [], "LastSyncedID": last_id},
        )

    new_incidents = [inc for inc in incidents if int(inc.get("id", 0)) > last_id]

    if not new_incidents:
        return CommandResults(
            readable_output=f"All incidents already synced (last synced ID: {last_id}).",
            outputs_prefix="XSOARExporter.Sync",
            outputs={"SyncedCount": 0, "Incidents": [], "LastSyncedID": last_id},
        )

    alerts = [map_incident_to_alert(inc, elevate_low, timestamp_offset) for inc in new_incidents]
    xsiam_client.insert_parsed_alerts(alerts)

    new_last_id = max(int(inc.get("id", 0)) for inc in new_incidents)
    new_last_time = max(inc.get("created", "") for inc in new_incidents)
    ctx["last_synced_id"] = new_last_id
    ctx["last_synced_time"] = new_last_time
    demisto.setIntegrationContext(ctx)

    pushed_summary = [{"ID": inc.get("id", ""), "Name": inc.get("name", "")} for inc in new_incidents]
    parts = [
        tableToMarkdown(
            f"Synced {len(new_incidents)} new incident(s) to XSIAM (last ID: {new_last_id})",
            pushed_summary,
            headers=["ID", "Name"],
        )
    ]

    war_room_total = 0
    war_room_issues: list[dict] = []
    if sync_war_room:
        for inc in new_incidents:
            inc_id = str(inc.get("id", ""))
            wr = sync_war_room_for_incident(xsiam_client, xsoar_client, inc_id)
            war_room_total += wr["synced"]
            if wr["status"] != "ok" or wr["errors"]:
                war_room_issues.append(
                    {
                        "IncidentID": inc_id,
                        "Status": wr["status"],
                        "Synced": wr["synced"],
                        "Errors": wr["errors"],
                    }
                )
        if war_room_total:
            parts.append(f"\nSynced {war_room_total} War Room entries across {len(new_incidents)} incident(s).")
        if war_room_issues:
            parts.append(
                tableToMarkdown(
                    "Incidents with incomplete War Room sync",
                    war_room_issues,
                    headers=["IncidentID", "Status", "Synced", "Errors"],
                )
            )

    return CommandResults(
        readable_output="\n".join(parts),
        outputs_prefix="XSOARExporter.Sync",
        outputs={
            "SyncedCount": len(new_incidents),
            "Incidents": pushed_summary,
            "LastSyncedID": new_last_id,
            "WarRoomSynced": war_room_total,
            "WarRoomIssues": war_room_issues,
        },
    )


def reset_sync_command() -> CommandResults:
    demisto.setIntegrationContext({})
    return CommandResults(readable_output="Sync state has been reset. Next sync will send all incidents.")


def extract_alert_field(description: str, field_name: str) -> str:
    pattern = rf"^{re.escape(field_name)}:\s*(.+?)(?:\n|$)"
    match = re.search(pattern, description, re.MULTILINE)
    return match.group(1).strip() if match else ""


def map_xsiam_resolution(xsoar_reason: str) -> str:
    if not xsoar_reason:
        return "resolved_other"
    return XSIAM_RESOLUTION_MAP.get(xsoar_reason.lower(), "resolved_other")


def sync_close_status_command(xsiam_client: XSIAMClient, args: dict) -> CommandResults:
    max_alerts = arg_to_number(args.get("max_alerts")) or 100

    response = xsiam_client.get_alerts(search_from=0, search_to=max_alerts)
    alerts = response.get("reply", {}).get("alerts", [])
    total = response.get("reply", {}).get("total_count", 0)

    if not alerts:
        return CommandResults(
            readable_output=f"No open Cortex XSOAR-sourced alerts found ({total} total).",
        )

    to_close: dict[str, list] = {}
    skipped: list[dict] = []

    for alert in alerts:
        alert_id = alert.get("alert_id", "")
        alert_name = alert.get("name", "")
        description = alert.get("description", "")

        if not description:
            events = alert.get("events", [])
            if events:
                description = events[0].get("alert_description", "")

        status = extract_alert_field(description, "Status")
        close_reason = extract_alert_field(description, "Close Reason")
        close_notes = extract_alert_field(description, "Close Notes")
        xsoar_id = extract_alert_field(description, "XSOAR Incident ID")

        if status in ("Done", "Archive"):
            resolution = map_xsiam_resolution(close_reason)
            comment = f"Closed in XSOAR as: {close_reason}"
            if close_notes:
                comment += f" | Notes: {close_notes}"

            key = f"{resolution}||{comment}"
            if key not in to_close:
                to_close[key] = []
            to_close[key].append(
                {
                    "alert_id": alert_id,
                    "alert_name": alert_name,
                    "xsoar_id": xsoar_id,
                    "close_reason": close_reason,
                    "close_notes": close_notes,
                }
            )
        else:
            skipped.append(
                {
                    "alert_id": alert_id,
                    "alert_name": alert_name,
                    "xsoar_id": xsoar_id,
                    "status": status,
                }
            )

    closed_summary: list[dict] = []
    for key, alert_group in to_close.items():
        resolution, comment = key.split("||", 1)
        alert_ids = [int(a["alert_id"]) for a in alert_group]
        try:
            xsiam_client.update_alerts(alert_ids, resolution, comment)
            for a in alert_group:
                a["result"] = "Closed"
                closed_summary.append(a)
        except Exception as e:
            demisto.debug(traceback.format_exc())
            for a in alert_group:
                a["result"] = f"Failed: {str(e)}"
                closed_summary.append(a)

    output_parts: list[str] = []
    if closed_summary:
        table = tableToMarkdown(
            f"Closed {len(closed_summary)} Cortex XSIAM Alert(s)",
            closed_summary,
            headers=[
                "alert_id",
                "alert_name",
                "xsoar_id",
                "close_reason",
                "close_notes",
                "result",
            ],
        )
        output_parts.append(table)

    if skipped:
        table = tableToMarkdown(
            f"Skipped {len(skipped)} Open Alert(s)",
            skipped,
            headers=["alert_id", "alert_name", "xsoar_id", "status"],
        )
        output_parts.append(table)

    if not closed_summary and not skipped:
        output_parts.append("No alerts processed.")

    return CommandResults(
        readable_output="\n".join(output_parts),
        outputs_prefix="XSOARExporter.CloseSync",
        outputs={
            "ClosedCount": len(closed_summary),
            "SkippedCount": len(skipped),
            "ClosedAlerts": closed_summary,
        },
    )


def sync_war_room_for_incident(xsiam_client: XSIAMClient, xsoar_client: XSOARClient, incident_id: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "incident_id": incident_id,
        "synced": 0,
        "skipped": 0,
        "errors": 0,
        "error_details": [],
        "status": "ok",
    }

    try:
        alert = xsiam_client.find_alert_by_xsoar_id(incident_id)
    except Exception as e:
        demisto.debug(f"War Room sync: failed to find XSIAM alert for incident {incident_id}: {e}\n{traceback.format_exc()}")
        alert = None
    if not alert:
        demisto.info(f"War Room sync incomplete for incident {incident_id}: XSIAM alert not found (ingestion delay)")
        result["status"] = "alert_not_found"
        return result

    xsiam_alert_id = alert.get("external_id", "")
    if not xsiam_alert_id:
        demisto.info(f"War Room sync incomplete for incident {incident_id}: XSIAM alert missing external_id")
        result["status"] = "missing_external_id"
        return result

    try:
        entries = xsoar_client.get_war_room_entries(incident_id)
    except Exception as e:
        demisto.info(f"War Room sync incomplete for incident {incident_id}: failed to read War Room entries: {e}")
        demisto.debug(traceback.format_exc())
        result["status"] = "war_room_read_failed"
        return result

    meaningful = [e for e in entries if is_syncable_entry(e)]
    if not meaningful:
        return result

    already_synced: set[str] = set()
    synced_file_md5s: set[str] = set()
    dedup_available = True
    try:
        existing = xsiam_client.get_war_room_entries(xsiam_alert_id)
        synced_file_md5s = collect_synced_file_md5s(existing)
        marker = "**[XSOAR War Room]** "
        for ex in existing:
            content = str(ex.get("contents", ""))
            if marker in content:
                after_marker = content[content.index(marker) + len(marker) :]
                entry_id_part = after_marker.split(" |")[0].strip()
                if entry_id_part:
                    already_synced.add(entry_id_part)
    except Exception as e:
        # Without this read we cannot tell which entries are already in XSIAM, so pushing would
        # duplicate the whole War Room on every run. Skip the push and report it instead.
        dedup_available = False
        demisto.info(
            f"War Room sync incomplete for incident {incident_id}: could not read existing XSIAM entries "
            f"for dedup on alert {xsiam_alert_id}, skipping push to avoid duplicates: {e}"
        )
        demisto.debug(traceback.format_exc())

    if not dedup_available:
        result["status"] = "dedup_read_failed"
        return result

    for entry in meaningful:
        entry_id = str(entry.get("id", ""))
        md5 = entry_file_md5(entry) if is_file_entry(entry) else ""
        if entry_id in already_synced or (md5 and md5 in synced_file_md5s):
            result["skipped"] += 1
            continue
        try:
            push_war_room_entry(xsiam_client, xsoar_client, xsiam_alert_id, entry)
            result["synced"] += 1
            if md5:
                synced_file_md5s.add(md5)
        except Exception as e:
            result["errors"] += 1
            result["error_details"].append({"entry_id": entry_id, "error": str(e)})
            demisto.debug(
                f"War Room sync: failed to push entry {entry_id} for incident {incident_id}: {e}\n{traceback.format_exc()}"
            )

    if result["errors"]:
        demisto.info(
            f"War Room sync incomplete for incident {incident_id}: "
            f"{result['synced']} synced, {result['errors']} failed, {result['skipped']} skipped"
        )
    return result


def is_file_entry(entry: dict) -> bool:
    return entry.get("type") == FILE_ENTRY_TYPE and bool(entry.get("file"))


def entry_file_md5(entry: dict) -> str:
    return str((entry.get("fileMetadata") or {}).get("md5") or "")


def is_syncable_entry(entry: dict) -> bool:
    # File entries carry their payload out of band and have no contents, so they would be
    # dropped by a text-only filter.
    return bool(str(entry.get("contents", "")).strip()) or is_file_entry(entry)


def collect_synced_file_md5s(existing_entries: list) -> set[str]:
    """MD5s of attachments already on the XSIAM side.

    Uploaded files cannot carry the "[XSOAR War Room]" text marker the way text entries do,
    so attachments are deduplicated on content hash instead. XSIAM recomputes the same MD5
    that XSOAR reports, which makes the comparison exact.
    """
    return {md5 for ex in existing_entries if (md5 := entry_file_md5(ex))}


def push_war_room_entry(
    xsiam_client: XSIAMClient,
    xsoar_client: XSOARClient,
    xsiam_alert_id: str,
    entry: dict,
) -> None:
    """Send one War Room entry to XSIAM, as an upload for attachments and text otherwise."""
    if is_file_entry(entry):
        entry_id = str(entry.get("id", ""))
        filename = str(entry.get("file"))
        content = xsoar_client.download_entry_file(entry_id)
        xsiam_client.upload_war_room_file(xsiam_alert_id, filename, content)
        return
    xsiam_client.insert_war_room_entry(xsiam_alert_id, format_war_room_entry(entry))


def format_war_room_entry(entry: dict) -> str:
    entry_id = entry.get("id", "")
    entry_type = ENTRY_TYPE_MAP.get(entry.get("type", 1), "Unknown")
    user = entry.get("user", "") or "system"
    category = entry.get("category", "")
    created = entry.get("created", "")
    contents = str(entry.get("contents", ""))
    return f"**[XSOAR War Room]** {entry_id} | {entry_type} | {category} | by {user} | {created}\n\n{contents}"


def sync_war_room_command(xsiam_client: XSIAMClient, xsoar_client: XSOARClient, args: dict) -> CommandResults:
    incident_id = args.get("incident_id")
    if not incident_id:
        raise DemistoException("incident_id argument is required.")

    xsiam_alert_id = args.get("xsiam_alert_id")
    if not xsiam_alert_id:
        alert = xsiam_client.find_alert_by_xsoar_id(incident_id)
        if not alert:
            raise DemistoException(
                f"No XSIAM alert found for XSOAR incident {incident_id}. "
                "Push the incident first with xsoar-exporter-push-incident, "
                "or provide the xsiam_alert_id argument."
            )
        xsiam_alert_id = alert.get("external_id", "")
        if not xsiam_alert_id:
            raise DemistoException(
                f"XSIAM alert for XSOAR incident {incident_id} has no external_id, so War Room entries "
                "cannot be addressed. Provide the xsiam_alert_id argument explicitly."
            )

    categories = argToList(args.get("categories"))

    def empty_summary(total: int, filtered: int) -> dict[str, Any]:
        # Always emit the full documented output set so playbooks never read a stale value
        # left in context by a previous run of this command.
        return {
            "IncidentID": incident_id,
            "XSIAMAlertID": xsiam_alert_id,
            "SyncedCount": 0,
            "SkippedCount": 0,
            "ErrorCount": 0,
            "TotalEntries": total,
            "FilteredEntries": filtered,
        }

    entries = xsoar_client.get_war_room_entries(incident_id)
    if not entries:
        return CommandResults(
            readable_output=f"No War Room entries found for XSOAR incident {incident_id}.",
            outputs_prefix="XSOARExporter.WarRoom",
            outputs=empty_summary(0, 0),
        )

    meaningful = []
    for e in entries:
        if not is_syncable_entry(e):
            continue
        if categories and e.get("category", "") not in categories:
            continue
        meaningful.append(e)

    if not meaningful:
        return CommandResults(
            readable_output=f"No matching War Room entries to sync for XSOAR incident {incident_id}.",
            outputs_prefix="XSOARExporter.WarRoom",
            outputs=empty_summary(len(entries), 0),
        )

    already_synced: set[str] = set()
    synced_file_md5s: set[str] = set()
    try:
        existing = xsiam_client.get_war_room_entries(xsiam_alert_id)
        synced_file_md5s = collect_synced_file_md5s(existing)
        for ex in existing:
            content = str(ex.get("contents", ""))
            marker = "**[XSOAR War Room]** "
            if marker in content:
                after_marker = content[content.index(marker) + len(marker) :]
                entry_id_part = after_marker.split(" |")[0].strip()
                if entry_id_part:
                    already_synced.add(entry_id_part)
    except Exception as e:
        # Pushing without a dedup baseline would duplicate every entry already in XSIAM.
        demisto.debug(traceback.format_exc())
        raise DemistoException(
            f"Could not read existing XSIAM War Room entries for alert {xsiam_alert_id}, so entries cannot be "
            f"deduplicated. Refusing to push to avoid creating duplicates. Underlying error: {e}"
        ) from e

    synced = 0
    skipped = 0
    errors = []
    for entry in meaningful:
        entry_id = str(entry.get("id", ""))
        md5 = entry_file_md5(entry) if is_file_entry(entry) else ""
        if entry_id in already_synced or (md5 and md5 in synced_file_md5s):
            skipped += 1
            continue
        try:
            push_war_room_entry(xsiam_client, xsoar_client, xsiam_alert_id, entry)
            synced += 1
            if md5:
                synced_file_md5s.add(md5)
        except Exception as e:
            errors.append({"entry_id": entry_id, "error": str(e)})
            demisto.debug(f"War Room sync: failed to push entry {entry_id}: {e}\n{traceback.format_exc()}")

    summary = {
        "IncidentID": incident_id,
        "XSIAMAlertID": xsiam_alert_id,
        "SyncedCount": synced,
        "SkippedCount": skipped,
        "ErrorCount": len(errors),
        "TotalEntries": len(entries),
        "FilteredEntries": len(meaningful),
    }

    parts = []
    if skipped:
        parts.append(f"### Synced {synced} War Room entries, skipped {skipped} already synced")
    else:
        parts.append(f"### Synced {synced} War Room entries from XSOAR incident {incident_id} to XSIAM alert {xsiam_alert_id}")
    if errors:
        parts.append(tableToMarkdown("Errors", errors, headers=["entry_id", "error"]))

    return CommandResults(
        readable_output="\n".join(parts),
        outputs_prefix="XSOARExporter.WarRoom",
        outputs=summary,
    )


def test_module(xsiam_client: XSIAMClient, xsoar_client: XSOARClient) -> str:
    xsoar_client.search_incidents(size=1)
    xsiam_client.insert_parsed_alerts([])
    return "ok"


def main() -> None:  # pragma: no cover
    params = demisto.params()
    command = demisto.command()
    args = demisto.args()

    xsiam_url = params.get("xsiam_url", "").rstrip("/")
    xsiam_api_key = (params.get("xsiam_api_key") or {}).get("password", "")
    xsiam_api_key_id = params.get("xsiam_api_key_id", "")
    xsoar_url = params.get("xsoar_url", "").rstrip("/")
    xsoar_api_key = (params.get("xsoar_api_key") or {}).get("password", "")
    xsoar_api_key_id = params.get("xsoar_api_key_id", "")
    verify = not argToBoolean(params.get("insecure", False))
    proxy = argToBoolean(params.get("proxy", False))
    default_max = arg_to_number(params.get("max_incidents")) or 100
    default_query = params.get("query")
    elevate_low = argToBoolean(params.get("elevate_low", False))
    timestamp_offset = arg_to_number(params.get("timestamp_offset")) or 0
    sync_war_room = argToBoolean(params.get("sync_war_room", False))

    demisto.debug(f"Command being called is {command}")

    try:
        xsiam_client = XSIAMClient(
            base_url=xsiam_url,
            api_key=xsiam_api_key,
            api_key_id=xsiam_api_key_id,
            verify=verify,
            proxy=proxy,
        )
        xsoar_client = XSOARClient(
            base_url=xsoar_url,
            api_key=xsoar_api_key,
            verify=verify,
            proxy=proxy,
            api_key_id=xsoar_api_key_id,
        )

        if command == "test-module":
            return_results(test_module(xsiam_client, xsoar_client))
        elif command == "xsoar-exporter-push-incidents":
            result = push_incidents_command(
                xsiam_client,
                xsoar_client,
                args,
                default_query,
                default_max,
                elevate_low,
                timestamp_offset,
                sync_war_room,
            )
            return_results(result)
        elif command == "xsoar-exporter-push-incident":
            result = push_single_incident_command(
                xsiam_client,
                xsoar_client,
                args,
                elevate_low,
                timestamp_offset,
                sync_war_room,
            )
            return_results(result)
        elif command == "xsoar-exporter-sync-new-incidents":
            result = sync_new_incidents_command(
                xsiam_client,
                xsoar_client,
                args,
                default_query,
                default_max,
                elevate_low,
                timestamp_offset,
                sync_war_room,
            )
            return_results(result)
        elif command == "xsoar-exporter-reset-sync":
            result = reset_sync_command()
            return_results(result)
        elif command == "xsoar-exporter-sync-close-status":
            result = sync_close_status_command(xsiam_client, args)
            return_results(result)
        elif command == "xsoar-exporter-sync-war-room":
            result = sync_war_room_command(xsiam_client, xsoar_client, args)
            return_results(result)
        else:
            raise NotImplementedError(f"Command {command} is not implemented.")

    except Exception as e:
        return_error(f"Failed to execute {command} command.\nError:\n{str(e)}", e)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
