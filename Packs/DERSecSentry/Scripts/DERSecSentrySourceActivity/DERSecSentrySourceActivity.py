from datetime import UTC, datetime, timedelta

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401

# Check whether the source address of the current DERSec Sentry issue has sent unsafe commands to
# several DER devices recently.
#
# The script searches DERSec Sentry Alert issues from the same source address created in the window
# before the current issue, counts the ones at or above a minimum severity, and counts the distinct
# target devices. The window ends at the current issue's creation time, so running the script again
# on an older issue counts the same detections as the run when the issue arrived. When both
# counts reach their thresholds, the source is likely a compromised engineering workstation or a
# scanning host rather than a single misbehaving device, and the script can raise the current issue
# to High.

ISSUE_TYPE = "DERSec Sentry Alert"

# Platform fields that can hold the source address, in order of preference.
# Cortex XSIAM stores the Issues API xdm.source.ipv4 in localip.
SOURCE_IP_FIELDS = ("dersecsentrysourceip", "sourceip", "src", "srcip", "localip")

# Fields that identify the target device, in order of preference.
DEVICE_FIELDS = ("dersecsentrydeviceid", "dersecsentrydevicename", "dersecsentrydestinationip", "remoteip")

SEVERITY_BY_NAME = {"informational": 0.5, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_NAMES = {0: "Unknown", 0.5: "Informational", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
HIGH = 3

TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

# The number of issues read per search page, and the most pages read in one check.
SEARCH_SIZE = 500
MAX_SEARCH_PAGES = 20

EMPTY_VALUES = ("", "null", "none", "n/a")


def field_value(issue: dict, name: str) -> str:
    """Return a field of an issue as text, reading custom fields first. Return "" when the field is empty."""
    for source in (issue.get("CustomFields") or {}, issue):
        value = source.get(name)
        if isinstance(value, list):
            value = value[0] if value else None
        if value is not None and str(value).strip().lower() not in EMPTY_VALUES:
            return str(value).strip()
    return ""


def first_field(issue: dict, names: tuple[str, ...]) -> str:
    """Return the first non-empty field of an issue from a list of field names."""
    for name in names:
        value = field_value(issue, name)
        if value:
            return value
    return ""


def severity_number(value: Any) -> float:
    """Return a severity as the platform's number. Return 0 when the severity cannot be read."""
    if isinstance(value, int | float) and not isinstance(value, bool):
        return float(value)
    text = str(value or "").strip().lower()
    if text in SEVERITY_BY_NAME:
        return SEVERITY_BY_NAME[text]
    try:
        return float(text)
    except ValueError:
        return 0.0


def build_query(source_ip: str) -> str:
    """Return the issue search query for DERSec Sentry issues from one source address."""
    escaped = source_ip.replace("\\", "\\\\").replace('"', '\\"')
    return f'type:"{ISSUE_TYPE}" and dersecsentrysourceip:"{escaped}"'


def search_issues(query: str, from_date: str, to_date: str) -> list[dict]:
    """Return the issues that match a query and were created between two times.

    Read every page of results, up to MAX_SEARCH_PAGES pages.
    """
    issues: list[dict] = []
    for page in range(MAX_SEARCH_PAGES):
        response = demisto.executeCommand(
            "getIncidents",
            {"query": query, "fromdate": from_date, "todate": to_date, "size": SEARCH_SIZE, "page": page},
        )
        if is_error(response):
            raise DemistoException(f"The issue search failed: {get_error(response)}")
        contents = (response[0].get("Contents") or {}) if response else {}
        data = contents.get("data") or []
        issues.extend(data)
        total = arg_to_number(contents.get("total")) or 0
        if len(data) < SEARCH_SIZE or len(issues) >= total:
            break
    return issues


def window_end(current: dict, now: datetime) -> datetime:
    """Return the creation time of the current issue, or now when the issue has no valid creation time."""
    try:
        created = arg_to_datetime(current.get("created")) if current.get("created") else None
    except ValueError:
        created = None
    if created is None or created.year < 2000:
        return now
    if created.tzinfo is None:
        created = created.replace(tzinfo=UTC)
    return min(created, now)


def summarize(issues: list[dict], current: dict | None, min_severity: float) -> dict:
    """Return the detections, devices, sites and protocols of the issues at or above a minimum severity.

    The current issue is counted when given, because the search can run before the platform indexes it.
    """
    counted: dict[str, dict] = {}
    for issue in [current, *issues] if current else issues:
        issue_id = str(issue.get("id") or "")
        if severity_number(issue.get("severity")) < min_severity:
            continue
        counted[issue_id or f"unindexed-{len(counted)}"] = issue
    devices = sorted({first_field(issue, DEVICE_FIELDS) for issue in counted.values()} - {""})
    sites = sorted({field_value(issue, "dersecsentrysite") for issue in counted.values()} - {""})
    protocols = sorted({field_value(issue, "dersecsentryprotocol") for issue in counted.values()} - {""})
    return {
        "Detections": len(counted),
        "Devices": devices,
        "Sites": sites,
        "Protocols": protocols,
        "IssueIDs": sorted(key for key in counted if not key.startswith("unindexed-")),
    }


def source_activity(args: dict, current: dict, now: datetime | None = None) -> CommandResults:
    """Check the recent activity of the current issue's source address and raise the issue when it crosses the thresholds."""
    source_ip = str(args.get("source_ip") or "").strip() or first_field(current, SOURCE_IP_FIELDS)
    if not source_ip:
        return CommandResults(readable_output="The issue has no source address, so the source activity check was skipped.")

    window = arg_to_number(args.get("window_minutes")) or 60
    min_detections = arg_to_number(args.get("min_detections")) or 5
    min_devices = arg_to_number(args.get("min_devices")) or 2
    min_severity = severity_number(args.get("min_severity") or "Medium")
    raise_severity = argToBoolean(args.get("raise_severity", "true"))

    end = window_end(current, now or datetime.now(UTC))
    start = end - timedelta(minutes=window)
    issues = search_issues(build_query(source_ip), start.strftime(TIME_FORMAT), end.strftime(TIME_FORMAT))
    # Count the current issue only when it comes from the checked address, or its address is unknown.
    current_source = first_field(current, SOURCE_IP_FIELDS)
    counted_current = current if not current_source or current_source == source_ip else None
    summary = summarize(issues, counted_current, min_severity)
    threshold_met = summary["Detections"] >= min_detections and len(summary["Devices"]) >= min_devices

    raised = False
    current_severity = severity_number(current.get("severity"))
    if threshold_met and raise_severity and current_severity < HIGH:
        result = demisto.executeCommand("setIncident", {"severity": HIGH})
        if is_error(result):
            demisto.debug(f"Raising the issue severity failed: {get_error(result)}")
        else:
            raised = True

    output = {
        "SourceIP": source_ip,
        "WindowMinutes": window,
        "ThresholdMet": threshold_met,
        "SeverityRaised": raised,
        **summary,
    }
    if threshold_met:
        headline = (
            f"Source {source_ip} has {summary['Detections']} DERSec Sentry detections against "
            f"{len(summary['Devices'])} devices in the {window} minutes before this issue."
        )
        if raised:
            headline += f" The issue severity was raised from {SEVERITY_NAMES.get(current_severity, current_severity)} to High."
    else:
        headline = (
            f"Source {source_ip} has {summary['Detections']} DERSec Sentry detections against "
            f"{len(summary['Devices'])} devices in the {window} minutes before this issue, below the thresholds of "
            f"{min_detections} detections and {min_devices} devices."
        )
    table = tableToMarkdown(
        "DERSec Sentry source activity",
        {
            "Source IP": source_ip,
            "Detections": summary["Detections"],
            "Devices": ", ".join(summary["Devices"]),
            "Sites": ", ".join(summary["Sites"]),
            "Protocols": ", ".join(summary["Protocols"]),
            "Issue IDs": ", ".join(summary["IssueIDs"]),
        },
        headers=["Source IP", "Detections", "Devices", "Sites", "Protocols", "Issue IDs"],
    )
    return CommandResults(
        outputs_prefix="DERSecSentry.SourceActivity",
        outputs_key_field="SourceIP",
        outputs=output,
        readable_output=f"{headline}\n\n{table}",
    )


def main() -> None:  # pragma: no cover
    try:
        return_results(source_activity(demisto.args(), demisto.incident() or {}))
    except Exception as error:
        return_error(f"Failed to check the DERSec Sentry source activity: {error}")


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
