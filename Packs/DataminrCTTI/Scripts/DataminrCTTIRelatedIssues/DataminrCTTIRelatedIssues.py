"""Dataminr CTTI Related Issues.

Dynamic layout section: lists the other issues that share this issue's CTTI event id.
XSIAM layouts cannot show the linked-incidents section (validator LO107), so this
script fills that card instead.
"""

import traceback

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F403
from CommonServerUserPython import *  # noqa: F401,F403

MAX_ISSUES = 50
# getIncidents returns numbers; the issue page shows these labels (4 = Critical, 1 = In Progress seen on the tenant).
SEVERITY_LABELS = {0: "Unknown", 0.5: "Informational", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
STATUS_LABELS = {0: "New", 1: "In Progress", 2: "Resolved", 3: "Archived"}


def related_issues(incident: dict) -> list[dict]:
    """The other issues with the same ``eventid`` (the issue's Event ID, set by the incoming mapper)."""
    event_id = incident.get("eventid") or (incident.get("CustomFields") or {}).get("eventid")
    if not event_id:
        return []
    escaped = str(event_id).replace("\\", "\\\\").replace('"', '\\"')
    result = demisto.executeCommand("getIncidents", {"query": f'eventid:"{escaped}"', "size": MAX_ISSUES})
    if is_error(result):  # noqa: F405
        raise DemistoException(get_error(result))  # noqa: F405
    found = ((result[0].get("Contents") or {}).get("data") or []) if result else []
    return [
        {
            "ID": issue.get("id"),
            "Name": issue.get("name"),
            "Severity": SEVERITY_LABELS.get(issue.get("severity"), issue.get("severity")),
            "Status": STATUS_LABELS.get(issue.get("status"), issue.get("status")),
            "Created": issue.get("created"),
        }
        for issue in found
        if str(issue.get("id")) != str(incident.get("id"))
    ]


def main() -> None:  # pragma: no cover
    try:
        rows = related_issues(demisto.incident())
        text = (
            tableToMarkdown("Related issues (same CTTI event)", rows, headers=["ID", "Name", "Severity", "Status", "Created"])  # noqa: F405
            if rows
            else "No other issues share this CTTI event."
        )
        return_results(CommandResults(readable_output=text))  # noqa: F405
    except Exception as exc:
        demisto.error(traceback.format_exc())
        return_results(CommandResults(readable_output=f"Could not look up related issues: {exc}"))  # noqa: F405


if __name__ in ("__main__", "__builtin__", "builtins"):  # pragma: no cover
    main()
