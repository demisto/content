import demistomock as demisto
from CommonServerPython import *


def get_pending_links(context: dict, job_uuid: str) -> list:
    """Returns the link_tracker items of the matching job that have no response yet."""
    pending_links: list = []
    for action_status in argToList((context or {}).get("WS-ActionStatus")):
        if isinstance(action_status, dict) and action_status.get("job_uuid") == job_uuid:
            pending_links.extend(
                link
                for link in argToList(action_status.get("link_tracker"))
                if isinstance(link, dict) and link.get("response_received") is False
            )
    return pending_links


job_uuid = demisto.args().get("uuid")
emailsubject = demisto.args().get("emailsubject")
attachIDs = demisto.args().get("attachIDs", "")
context = demisto.context()
dt = get_pending_links(context, job_uuid)
for item in dt:
    demisto.executeCommand(
        "send-mail", {"subject": emailsubject, "to": item["email"], "attachIDs": attachIDs, "htmlBody": item["emailhtml"]}
    )
