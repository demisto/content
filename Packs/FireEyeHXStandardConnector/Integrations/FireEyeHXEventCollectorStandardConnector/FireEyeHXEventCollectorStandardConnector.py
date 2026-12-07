import copy
from datetime import datetime, timezone

import demistomock as demisto
from CommonServerPython import *  # noqa # pylint: disable=unused-wildcard-import

from CommonServerUserPython import *  # noqa

""" CONSTANTS """

VENDOR = "FireEye"
PRODUCT = "HX"
DATE_FORMAT = "%Y-%m-%dT%H:%M:%S.000Z"

# The single source of truth for the origin marker carried by every synthetic event.
INTEGRATION_ORIGIN = "managed"

EVENTS_PER_FETCH = 2
LAST_RUN_INDEX_KEY = "synthetic_event_index"
SYNTHETIC_SUBTYPE = "synthetic"
SYNTHETIC_APPLIANCE_ID = "SYNTHETIC-HX-APPLIANCE"
SYNTHETIC_RESOLUTION = "ALERT"
SYNTHETIC_MD5 = "44d88612fea8a8f36de82e1278abb02f"

# Fixed event templates, cycled in order. The first 8 types are mapped by the Modeling Rule
# (event_values keys match the "<type>/<field>" keys the xif reads); the last 2 are generic.
SYNTHETIC_EVENT_TYPES: list[dict] = [
    {
        "event_type": "addressNotificationEvent",
        "indicator": {"display_name": "Synthetic Address Notification", "name": "SYNTHETIC ADDRESS", "category": "Custom"},
        "event_values": {
            "addressNotificationEvent/address": "10.0.0.15",
        },
    },
    {
        "event_type": "dnsLookupEvent",
        "indicator": {"display_name": "Synthetic DNS Lookup", "name": "SYNTHETIC DNS", "category": "Custom"},
        "event_values": {
            "dnsLookupEvent/hostname": "malicious.example.com",
            "dnsLookupEvent/pid": 4120,
            "dnsLookupEvent/ppath": "C:\\Windows\\System32\\svchost.exe",
            "dnsLookupEvent/process": "svchost.exe",
            "dnsLookupEvent/processPath": "C:\\Windows\\System32",
            "dnsLookupEvent/username": "CORP\\jdoe",
        },
    },
    {
        "event_type": "fileWriteEvent",
        "indicator": {"display_name": "Synthetic File Write", "name": "SYNTHETIC FILE WRITE", "category": "Custom"},
        "event_values": {
            "fileWriteEvent/eventReason": "File closed",
            "fileWriteEvent/fileExtension": "exe",
            "fileWriteEvent/fileName": "payload.exe",
            "fileWriteEvent/filePath": "C:\\Users\\jdoe\\AppData\\Local\\Temp",
            "fileWriteEvent/parentPid": 3020,
            "fileWriteEvent/size": 102400,
            "fileWriteEvent/pid": 5012,
            "fileWriteEvent/username": "CORP\\jdoe",
            "fileWriteEvent/md5": "e99a18c428cb38d5f260853678922e03",
            "fileWriteEvent/process": "powershell.exe",
            "fileWriteEvent/processPath": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0",
            "fileWriteEvent/devicePath": "\\Device\\HarddiskVolume2",
            "fileWriteEvent/ppath": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        },
    },
    {
        "event_type": "imageLoadEvent",
        "indicator": {"display_name": "Synthetic Image Load", "name": "SYNTHETIC IMAGE LOAD", "category": "Custom"},
        "event_values": {
            "imageLoadEvent/fileExtension": "dll",
            "imageLoadEvent/filename": "evil.dll",
            "imageLoadEvent/filePath": "C:\\ProgramData\\evil.dll",
            "imageLoadEvent/fullPath": "C:\\ProgramData",
            "imageLoadEvent/devicePath": "\\Device\\HarddiskVolume2",
            "imageLoadEvent/ppath": "C:\\Windows\\System32\\rundll32.exe",
            "imageLoadEvent/processPath": "C:\\Windows\\System32",
            "imageLoadEvent/process": "rundll32.exe",
            "imageLoadEvent/username": "CORP\\jdoe",
            "imageLoadEvent/pid": 6044,
        },
    },
    {
        "event_type": "networkEvent",
        "indicator": {"display_name": "Synthetic Network Connection", "name": "SYNTHETIC NETWORK", "category": "Custom"},
        "event_values": {
            "networkEvent/localIP": "10.0.0.15",
            "networkEvent/protocol": "TCP",
            "networkEvent/remoteIP": "203.0.113.10",
            "networkEvent/pid": 7088,
            "networkEvent/remotePort": 443,
            "networkEvent/localPort": 49712,
            "networkEvent/ppath": "C:\\Program Files\\Internet Explorer\\iexplore.exe",
            "networkEvent/processPath": "C:\\Program Files\\Internet Explorer",
            "networkEvent/process": "iexplore.exe",
        },
    },
    {
        "event_type": "urlMonitorEvent",
        "indicator": {"display_name": "Synthetic URL Monitor", "name": "SYNTHETIC URL", "category": "Custom"},
        "event_values": {
            "urlMonitorEvent/requestUrl": "http://malicious.example.com/download",
            "urlMonitorEvent/urlMethod": "GET",
            "urlMonitorEvent/userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "urlMonitorEvent/pid": 8016,
            "urlMonitorEvent/username": "CORP\\jdoe",
            "urlMonitorEvent/process": "chrome.exe",
            "urlMonitorEvent/processPath": "C:\\Program Files\\Google\\Chrome\\Application",
            "urlMonitorEvent/ppath": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
            "urlMonitorEvent/localPort": 49820,
            "urlMonitorEvent/remotePort": 80,
        },
    },
    {
        "event_type": "processEvent",
        "indicator": {"display_name": "Synthetic Process Start", "name": "SYNTHETIC PROCESS", "category": "Custom"},
        "event_values": {
            "processEvent/pid": 9104,
            "processEvent/process": "cmd.exe",
            "processEvent/processPath": "C:\\Windows\\System32\\cmd.exe",
            "processEvent/processCmdLine": "cmd.exe /c whoami",
            "processEvent/parentPid": 3020,
            "processEvent/parentProcess": "explorer.exe",
            "processEvent/username": "CORP\\jdoe",
            # The Modeling Rule reads processEvent fields from urlMonitorEvent/* keys (known xif bug).
            "urlMonitorEvent/pid": 9104,
            "urlMonitorEvent/process": "cmd.exe",
            "urlMonitorEvent/ppath": "C:\\Windows\\System32\\cmd.exe",
        },
    },
    {
        "event_type": "registryEvent",
        "indicator": {"display_name": "Synthetic Registry Change", "name": "SYNTHETIC REGISTRY", "category": "Custom"},
        "event_values": {
            "registryEvent/pid": 10220,
            "registryEvent/process": "reg.exe",
            "registryEvent/processPath": "C:\\Windows\\System32",
            "registryEvent/ppath": "C:\\Windows\\System32\\reg.exe",
            "registryEvent/keyPath": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "registryEvent/valueName": "Updater",
        },
    },
    {
        "event_type": "regKeyEvent",
        "indicator": {"display_name": "Synthetic Registry Key", "name": "SYNTHETIC REGKEY", "category": "Custom"},
        "event_values": {
            "regKeyEvent/path": "HKLM\\Software\\Classes\\CLSID\\{00000000-0000-0000-0000-000000000000}",
            "regKeyEvent/valueName": "InprocServer32",
            "regKeyEvent/value": "C:\\ProgramData\\evil.dll",
            "regKeyEvent/pid": 10344,
            "regKeyEvent/process": "regsvr32.exe",
        },
    },
    {
        "event_type": "ipv4NetworkEvent",
        "indicator": {"display_name": "Synthetic IPv4 Network", "name": "SYNTHETIC IPV4", "category": "Custom"},
        "event_values": {
            "ipv4NetworkEvent/localIP": "10.0.0.15",
            "ipv4NetworkEvent/remoteIP": "198.51.100.20",
            "ipv4NetworkEvent/localPort": 50112,
            "ipv4NetworkEvent/remotePort": 8080,
            "ipv4NetworkEvent/protocol": "TCP",
        },
    },
]


""" HELPER FUNCTIONS """


def get_current_event_time() -> str:
    """Returns the current UTC time as an RFC 3339 string accepted by the Parsing Rule."""
    return datetime.now(timezone.utc).strftime(DATE_FORMAT)


def build_synthetic_event(index: int, event_time: str) -> dict:
    """
    Builds a single deterministic synthetic event (only event_at varies).

    Args:
        index: The 0-based global event counter. Selects the event type and sets the event ids.
        event_time: The event_at value.
    """
    template = SYNTHETIC_EVENT_TYPES[index % len(SYNTHETIC_EVENT_TYPES)]
    event_number = index + 1
    return {
        "_id": event_number,
        "event_id": event_number,
        "event_type": template["event_type"],
        "event_at": event_time,
        "event_values": copy.deepcopy(template["event_values"]),
        "appliance": {"_id": SYNTHETIC_APPLIANCE_ID},
        "indicator": copy.deepcopy(template["indicator"]),
        "resolution": SYNTHETIC_RESOLUTION,
        "md5values": [SYNTHETIC_MD5],
        "source": INTEGRATION_ORIGIN,
        "subtype": SYNTHETIC_SUBTYPE,
        "integration_origin": INTEGRATION_ORIGIN,
    }


def generate_synthetic_events(start_index: int, count: int) -> list[dict]:
    """Generates `count` synthetic events starting at the given global index, ready for ingestion."""
    event_time = get_current_event_time()
    events = [build_synthetic_event(index, event_time) for index in range(start_index, start_index + count)]
    populate_modeling_rule_fields(events)
    return events


def get_start_index(last_run: dict) -> int:
    return int(last_run.get(LAST_RUN_INDEX_KEY, 0))


def populate_modeling_rule_fields(events: list) -> None:
    for event in events:
        try:
            # remove the _id field from the alert and set the id value instead
            event["id"] = event["_id"]
            del event["_id"]

        except TypeError:
            # modeling rule will default on ingestion time if _time is missing
            pass


""" COMMAND FUNCTIONS """


def test_module() -> str:
    """The collector generates synthetic events, so no connectivity check is needed."""
    return "ok"


def fetch_events(last_run: dict) -> tuple[list[dict], dict]:
    """
    Generates the next batch of synthetic events.

    Returns:
        The events and the next lastRun object.
    """
    start_index = get_start_index(last_run)
    events = generate_synthetic_events(start_index, EVENTS_PER_FETCH)
    next_run = {LAST_RUN_INDEX_KEY: start_index + len(events)}
    return events, next_run


def fetch_events_command() -> None:
    events, next_run = fetch_events(demisto.getLastRun() or {})
    demisto.info(f"sending the following amount of synthetic events into XSIAM: {len(events)}")
    send_events_to_xsiam(events=events, vendor=VENDOR, product=PRODUCT)
    demisto.setLastRun(next_run)


def get_events_command(limit: int, should_push_events: bool) -> CommandResults:
    """
    Generates synthetic events and returns them to the war-room. Does not modify lastRun.
    """
    start_index = get_start_index(demisto.getLastRun() or {})
    events = generate_synthetic_events(start_index, limit)

    if should_push_events:
        send_events_to_xsiam(events=events, vendor=VENDOR, product=PRODUCT)

    return CommandResults(
        readable_output=tableToMarkdown("FireEye HX events", events, headerTransform=underscoreToCamelCase, removeNull=True),
        raw_response=events,
        outputs=events,
        outputs_prefix="FireEyeHX.Event",
    )


def main() -> None:  # pragma: no cover
    args = demisto.args()
    command = demisto.command()
    demisto.info(f"Command being called is {command}")
    try:
        if command == "test-module":
            return_results(test_module())
        elif command == "fetch-events":
            fetch_events_command()
        elif command == "fireeye-hx-get-events":
            limit = arg_to_number(args.get("limit")) or EVENTS_PER_FETCH
            should_push_events = argToBoolean(args.get("should_push_events", False))
            return_results(get_events_command(limit=limit, should_push_events=should_push_events))
        else:
            raise NotImplementedError(f"Command {command} is not implemented.")
    except Exception as e:
        return_error(f"Failed to execute {command} command. Error in FireEye HX Event Collector Integration [{e}].")


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
